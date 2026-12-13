//! `andromeda state export` (T10 §4.6.9, F07 §5.3; T10-18).

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};

use andromeda_core::{AuditRecord, Principal};
use andromeda_harness::store::{GenerationStore, StoreLock};
use andromeda_runtime::audit_offline::{OfflineAudit, VolumeLock};
use andromeda_runtime::usage::{LedgerCheck, verify_ledger};
use andromeda_runtime::volume::{self, CURRENT_VOLUME_VERSION, Phase};
use andromeda_runtime::{AuditEvent, AuditSettings, OnBrokenChain, verify_all};
use chrono::{DateTime, Utc};
use rustix::fs::FileType;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::fsx;
use crate::{
    Accounts, Area, AuditInfo, EXPORT_JSON, Excluded, ExportInfo, FORMAT, FORMAT_VERSION,
    GenerationsInfo, Include, Role, StateError, TOP, UsageInfo, lisa_exclusion, scratch,
};

/// What to export and how: the command's flags.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct ExportOptions {
    /// `--include sessions`: LISA's conversations.
    pub include_sessions: bool,
    /// `--include workspace`.
    pub include_workspace: bool,
    /// `--no-audit`: the audit log stays out of the archive (the export is
    /// still recorded in it).
    pub no_audit: bool,
    /// `--without-audit`: go on when `state.exported` cannot be written;
    /// the record goes to `logs/rescue.log`.
    pub without_audit: bool,
    /// The real uid the tool was started as, for the record.
    pub invoker: u32,
    /// `SUDO_USER`, sanitized by the caller, for the record.
    pub sudo_user: Option<String>,
    pub andromeda_version: String,
    pub now: DateTime<Utc>,
}

/// How the export was recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Audited {
    /// `state.exported` at this seq.
    Record(u64),
    /// Could not be written: with `--without-audit`, the line went to
    /// `logs/rescue.log`.
    Unaudited { error: String },
}

/// What an export wrote.
#[derive(Debug, Clone)]
pub struct ExportSummary {
    pub info: ExportInfo,
    pub audited: Audited,
    /// Archive bytes written.
    pub archive_bytes: u64,
}

/// One planned entry, below [`TOP`].
#[derive(Debug, Clone)]
pub(crate) struct Item {
    pub(crate) rel: String,
    pub(crate) dir: bool,
    pub(crate) mode: u32,
    pub(crate) role: Role,
    /// Bytes taken (a ledger file's verified length).
    pub(crate) len: u64,
    pub(crate) ino: u64,
    pub(crate) dev: u64,
    pub(crate) sha: String,
}

/// Export the volume `lock` holds to `out` (F07 §5.3): as root by
/// descriptor only, `state.exported` appended first.
///
/// # Errors
/// [`StateError`]: a pending import or migration, a newer volume, a broken
/// audit chain, ledger or store, a link or a file of an unknown owner on
/// the volume, the audit record (without `--without-audit`), I/O.
pub fn export(
    lock: &VolumeLock,
    accounts: &Accounts,
    options: &ExportOptions,
    out: &mut dyn Write,
) -> Result<ExportSummary, StateError> {
    let paths = lock.paths();
    refuse_pending(lock)?;
    let schema = volume::read_version(paths)
        .map_err(|e| StateError::Refused(e.to_string()))?
        .ok_or_else(|| StateError::Refused("the volume has no VERSION".into()))?;
    if schema > CURRENT_VOLUME_VERSION {
        return Err(StateError::Version(format!(
            "the volume is schema {schema}; this release reads up to {CURRENT_VOLUME_VERSION}"
        )));
    }
    let includes = includes(options);
    // The generation store, verified and held until the archive is written.
    let (store_lock, generations) = on_kernel(lock, || store_check(&paths.generations_dir()))??;
    let ledger = on_kernel(lock, || verify_ledger(&paths.usage_dir()))?
        .map_err(|e| StateError::Verify(format!("the usage ledger: {e}")))?;
    let mut walk = Walk {
        home: fsx::open_dir(paths.home()).map_err(StateError::io(&paths.home().display()))?,
        accounts,
        include_sessions: options.include_sessions,
        ledger: ledger_lengths(&ledger),
        items: Vec::new(),
        excluded: BTreeMap::new(),
    };
    walk.file("VERSION", Area::Version)?;
    walk.root("generations", Area::Generations, true)?;
    walk.dir_item("kernel", 0o700, Role::Kernel);
    walk.root("kernel/usage", Area::Usage, false)?;
    walk.root("kernel/tasks", Area::Tasks, false)?;
    walk.root("lisa", Area::Lisa, false)?;
    if options.include_workspace && !walk.root("workspace", Area::Workspace, false)? {
        return Err(StateError::Refused(
            "--include workspace: the workspace is not on the state volume".into(),
        ));
    }
    let export_id = uuid::Uuid::new_v4();
    let counts = json!({
        "generations": generations,
        "usage_records": ledger.records,
        "files": walk.items.iter().filter(|i| !i.dir).count(),
        "excluded": walk.excluded,
    });
    let audited = record(lock, accounts, options, export_id, &includes, &counts)?;
    let audit = if options.no_audit {
        None
    } else {
        walk.root("kernel/audit", Area::Audit, true)?;
        let report = on_kernel(lock, || verify_all(&paths.audit_dir()))?
            .map_err(|e| StateError::Verify(format!("the audit log: {e}")))?;
        Some(report)
    };
    let posture = on_kernel(lock, || last_posture(&paths.audit_dir()))?;
    let secret_names = secret_names(&walk.home)?;
    walk.items.sort_by(|a, b| a.rel.cmp(&b.rel));
    walk.hash()?;
    let audit_records = match &audit {
        Some(_) => walk.audit_records()?,
        None => 0,
    };
    let (files, bytes) = totals(&walk.items);
    let info = ExportInfo {
        format: FORMAT.into(),
        format_version: FORMAT_VERSION,
        export_id,
        created_at: options.now,
        andromeda_version: options.andromeda_version.clone(),
        volume_schema: schema,
        includes,
        generations,
        audit: audit.map(|r| AuditInfo {
            records: audit_records,
            first_seq: r.first_seq,
            last_seq: r.last_seq,
            tail_sha256: r.last_hash,
        }),
        usage: UsageInfo {
            records: ledger.records,
            last_seq: ledger.head.0,
        },
        posture,
        secret_names,
        excluded: walk.excluded.clone(),
        files,
        bytes,
        tree_sha256: tree_sha256(&walk.items),
    };
    let archive_bytes = walk.write(&info, out)?;
    drop(store_lock);
    Ok(ExportSummary {
        info,
        audited,
        archive_bytes,
    })
}

/// What the archive holds, sorted (F07 §5.3's defaults and the flags).
fn includes(options: &ExportOptions) -> Vec<Include> {
    let mut includes = vec![
        Include::Generations,
        Include::Usage,
        Include::Tasks,
        Include::Lisa,
    ];
    if !options.no_audit {
        includes.push(Include::Audit);
    }
    if options.include_sessions {
        includes.push(Include::Sessions);
    }
    if options.include_workspace {
        includes.push(Include::Workspace);
    }
    includes.sort();
    includes
}

/// Regular files and their bytes.
fn totals(items: &[Item]) -> (u64, u64) {
    items
        .iter()
        .filter(|i| !i.dir)
        .fold((0, 0), |(n, b), i| (n + 1, b + i.len))
}

/// Run `f` as the kernel account (`VolumeLock::as_owner`).
fn on_kernel<T: Send>(lock: &VolumeLock, f: impl FnOnce() -> T + Send) -> Result<T, StateError> {
    lock.as_owner(f)
        .map_err(|e| StateError::Refused(format!("cannot work as the kernel account: {e}")))
}

/// Neither an import nor a migration may be in progress (F07 §5.3 rules,
/// T10-18 decision 8).
pub(crate) fn refuse_pending(lock: &VolumeLock) -> Result<(), StateError> {
    let paths = lock.paths();
    if let Some(staging) =
        volume::import_pending(paths).map_err(|e| StateError::Refused(e.to_string()))?
    {
        return Err(StateError::Pending(format!(
            "{} holds an import in progress or interrupted; run `sudo andromeda state import --resume` first",
            staging.display()
        )));
    }
    // As the kernel account: its directory, read by path.
    let journal = paths.migrations_dir().join("journal.json");
    let read = on_kernel(lock, || std::fs::read(&journal))?;
    match read {
        Ok(bytes) => {
            let phase = serde_json::from_slice::<volume::Journal>(&bytes)
                .map_or(Phase::Unknown, |j| j.phase);
            if phase != Phase::DonePendingAudit {
                return Err(StateError::Pending(format!(
                    "a volume migration is in progress (phase {phase}); start andromedad to finish it, or undo it with `rescue restore-backup`"
                )));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(StateError::io(&journal.display())(e)),
    }
    Ok(())
}

/// Open the store, take its lock, and check that it would open as
/// andromedad opens it: the pointers name complete, intact generations, and
/// every generation's metadata, manifest and objects check (T08 §4.4,
/// T10-18 decision 2).
pub(crate) fn store_check(
    root: &std::path::Path,
) -> Result<(StoreLock, GenerationsInfo), StateError> {
    let verify = |e: andromeda_harness::store::StoreError| {
        StateError::Verify(format!("the generation store: {e}"))
    };
    let store = GenerationStore::open(root).map_err(verify)?;
    let held = store.lock().map_err(verify)?;
    let info = check_generations(&store).map_err(verify)?;
    Ok((held, info))
}

pub(crate) fn check_generations(
    store: &GenerationStore,
) -> Result<GenerationsInfo, andromeda_harness::store::StoreError> {
    let pointers = store.pointers()?;
    let list = store.list()?;
    for generation in &list {
        store.check(*generation)?;
    }
    let named = pointers
        .current
        .iter()
        .chain(pointers.good.iter())
        .chain(pointers.pinned.iter());
    for generation in named {
        if !list.contains(generation) {
            return Err(andromeda_harness::store::StoreError::Invalid(format!(
                "a pointer names generation {generation}, which is not in the store"
            )));
        }
    }
    Ok(GenerationsInfo {
        count: list.len() as u64,
        current: pointers.current.map(andromeda_core::GenerationId::get),
        good: pointers.good.map(andromeda_core::GenerationId::get),
    })
}

fn ledger_lengths(check: &LedgerCheck) -> BTreeMap<String, u64> {
    check
        .files
        .iter()
        .filter_map(|(path, len)| Some((path.file_name()?.to_str()?.to_owned(), *len)))
        .collect()
}

/// `state.exported`, appended and synced before anything is read into the
/// archive: the export ID, what it includes, the counts and its own seq
/// (T10-18 decision 5); refused when it cannot be written, unless
/// `--without-audit` (then `logs/rescue.log`).
fn record(
    lock: &VolumeLock,
    accounts: &Accounts,
    options: &ExportOptions,
    export_id: uuid::Uuid,
    includes: &[Include],
    counts: &Value,
) -> Result<Audited, StateError> {
    let mut data = json!({
        "export_id": export_id,
        "includes": includes,
        "counts": counts,
        "uid": options.invoker,
        "sudo_user": options.sudo_user,
        "without_audit": options.without_audit,
    });
    let appended = on_kernel(lock, || {
        append(lock, "state.exported", "state export", &mut data)
    })?;
    finish_record(lock, accounts, options.without_audit, &data, appended)
}

/// Append one offline record as the kernel account (T03-15): opening
/// repairs as startup step 6 does, a broken chain is refused; the record's
/// own seq goes into `data.seq`.
pub(crate) fn append(
    lock: &VolumeLock,
    kind: &'static str,
    summary: &str,
    data: &mut Value,
) -> Result<u64, String> {
    let now = Utc::now();
    let settings = AuditSettings {
        on_broken_chain: OnBrokenChain::Refuse,
        ..AuditSettings::default()
    };
    let mut audit = OfflineAudit::open(lock, &settings, now).map_err(|e| e.to_string())?;
    let truncated = match audit.recovery() {
        andromeda_runtime::chain::Recovery::TornTail { dropped_bytes, .. } => *dropped_bytes,
        andromeda_runtime::chain::Recovery::Clean => 0,
    };
    data["recovered"] = json!({
        "audit_truncated_bytes": truncated,
        "audit_pruned_leftovers": audit.pruned_leftovers(),
    });
    data["seq"] = json!(audit.tail_seq() + 1);
    let mut event = AuditEvent::new(kind, Principal::Operator, summary.to_owned());
    event.data = data.clone();
    audit.append(event, now).map_err(|e| e.to_string())
}

pub(crate) fn finish_record(
    lock: &VolumeLock,
    accounts: &Accounts,
    without_audit: bool,
    data: &Value,
    appended: Result<u64, String>,
) -> Result<Audited, StateError> {
    match appended {
        Ok(seq) => Ok(Audited::Record(seq)),
        Err(error) if !without_audit => Err(StateError::Audit(format!(
            "the audit record cannot be written: {error}"
        ))),
        Err(error) => {
            let line = format!(
                "{} unaudited {} error={}\n",
                Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                data,
                json!(error)
            );
            unaudited(lock, accounts, &line)?;
            Ok(Audited::Unaudited { error })
        }
    }
}

/// `logs/rescue.log`, as rescue writes it: an existing file must be the
/// kernel account's own with no other name; a new one is created
/// exclusively and given to it.
fn unaudited(lock: &VolumeLock, accounts: &Accounts, line: &str) -> Result<(), StateError> {
    use rustix::fs::{Mode, OFlags};
    let paths = lock.paths();
    let fail = StateError::io(&paths.logs_dir().join("rescue.log").display());
    let home = fsx::open_dir(paths.home()).map_err(StateError::io(&paths.home().display()))?;
    let logs = fsx::open_dir_at(home.as_fd(), "logs")
        .map_err(StateError::io(&paths.logs_dir().display()))?;
    let flags =
        OFlags::WRONLY | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let (fd, created) = match rustix::fs::openat(&logs, "rescue.log", flags, Mode::empty()) {
        Ok(fd) => (fd, false),
        Err(rustix::io::Errno::NOENT) => (
            rustix::fs::openat(
                &logs,
                "rescue.log",
                flags | OFlags::CREATE | OFlags::EXCL,
                Mode::RUSR | Mode::WUSR | Mode::RGRP,
            )
            .map_err(|e| fail(e.into()))?,
            true,
        ),
        Err(e) => return Err(fail(e.into())),
    };
    let st = rustix::fs::fstat(&fd).map_err(|e| StateError::Refused(e.to_string()))?;
    if fsx::kind(&st) != FileType::RegularFile || st.st_nlink != 1 {
        return Err(StateError::Refused(
            "logs/rescue.log is not a regular file with one name".into(),
        ));
    }
    if created {
        rustix::fs::fchown(
            &fd,
            Some(rustix::process::Uid::from_raw(accounts.kernel.uid)),
            Some(rustix::process::Gid::from_raw(accounts.kernel.gid)),
        )
        .map_err(|e| StateError::Refused(e.to_string()))?;
    } else if st.st_uid != accounts.kernel.uid {
        return Err(StateError::Refused(format!(
            "logs/rescue.log belongs to uid {}, not the kernel account",
            st.st_uid
        )));
    }
    let mut file = std::fs::File::from(fd);
    file.write_all(line.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| StateError::Refused(e.to_string()))
}

/// The newest `posture.determined` record's data, for `EXPORT.json`.
fn last_posture(dir: &std::path::Path) -> Option<Value> {
    let segments = andromeda_runtime::audit::list_segments(dir).ok()?;
    for (_, path) in segments.iter().rev() {
        let bytes = std::fs::read(path).ok()?;
        let found = bytes
            .split(|b| *b == b'\n')
            .filter(|l| l.windows(18).any(|w| w == b"posture.determined"))
            .filter_map(|l| serde_json::from_slice::<AuditRecord>(l).ok())
            .rfind(|r| r.kind == "posture.determined");
        if let Some(record) = found {
            return Some(record.data);
        }
    }
    None
}

/// The names of the stored secrets (`kernel/secrets/meta/<name>.json`,
/// T05 §4.2.1); no value file is ever opened.
fn secret_names(home: &OwnedFd) -> Result<Vec<String>, StateError> {
    let meta = match fsx::open_dir_path(home.as_fd(), "kernel/secrets/meta") {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(StateError::io(&"kernel/secrets/meta")(e)),
    };
    Ok(fsx::list(meta.as_fd())
        .map_err(StateError::io(&"kernel/secrets/meta"))?
        .into_iter()
        .filter(|n| !n.starts_with('.'))
        .filter_map(|n| n.strip_suffix(".json").map(str::to_owned))
        .collect())
}

/// F07 §5.2's tree digest over the regular files.
pub(crate) fn tree_sha256<'a>(items: impl IntoIterator<Item = &'a Item>) -> String {
    let mut hasher = Sha256::new();
    for item in items.into_iter().filter(|i| !i.dir) {
        hasher.update(
            format!(
                "{}  {:04o}  {}  {}\n",
                item.sha, item.mode, item.len, item.rel
            )
            .as_bytes(),
        );
    }
    hex(&hasher.finalize())
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// `generations/objects/ab/cdef…`'s name, as a digest.
pub(crate) fn object_name(rel: &str) -> Option<String> {
    let rest = rel.strip_prefix("generations/objects/")?;
    let (prefix, tail) = rest.split_once('/')?;
    (prefix.len() == 2 && !tail.contains('/')).then(|| format!("{prefix}{tail}"))
}

struct Walk<'a> {
    home: OwnedFd,
    accounts: &'a Accounts,
    include_sessions: bool,
    /// Ledger day files and their verified lengths.
    ledger: BTreeMap<String, u64>,
    items: Vec<Item>,
    excluded: BTreeMap<Excluded, u64>,
}

impl Walk<'_> {
    fn dir_item(&mut self, rel: &str, mode: u32, role: Role) {
        self.items.push(Item {
            rel: rel.to_owned(),
            dir: true,
            mode,
            role,
            len: 0,
            ino: 0,
            dev: 0,
            sha: String::new(),
        });
    }

    fn role_of(&self, area: Area, uid: u32, rel: &str) -> Result<Role, StateError> {
        [Role::Kernel, Role::Harness, Role::Tool]
            .into_iter()
            .find(|r| {
                let id = match r {
                    Role::Kernel => self.accounts.kernel,
                    Role::Harness => self.accounts.harness,
                    Role::Tool => self.accounts.tool,
                };
                area.allows(*r) && id.uid == uid
            })
            .ok_or_else(|| {
                StateError::Refused(format!(
                    "{rel} belongs to uid {uid}, which may not own files there; run `andromeda rescue fix-perms` first"
                ))
            })
    }

    /// Modes wider than an import accepts there are refused now rather
    /// than in an archive that could not be imported.
    fn mode_ok(
        area: Area,
        stat: &rustix::fs::Stat,
        dir: bool,
        rel: &str,
    ) -> Result<(), StateError> {
        Self::mode_ok_with(area, stat, dir, rel, 0)
    }

    /// [`Self::mode_ok`], `masked` bits allowed (they are left out of the
    /// archive rather than refused).
    fn mode_ok_with(
        area: Area,
        stat: &rustix::fs::Stat,
        dir: bool,
        rel: &str,
        masked: u32,
    ) -> Result<(), StateError> {
        let mode = fsx::mode(stat);
        if mode & !(area.max_mode(dir) | masked) != 0 {
            return Err(StateError::Refused(format!(
                "{rel} has mode {mode:o}, wider than {:o}; run `andromeda rescue fix-perms` first",
                area.max_mode(dir)
            )));
        }
        Ok(())
    }

    /// A top-level file (`VERSION`).
    fn file(&mut self, rel: &str, area: Area) -> Result<(), StateError> {
        let (file, stat) = fsx::open_file_at(self.home.as_fd(), rel)
            .map_err(|e| StateError::Refused(format!("{rel}: {e}")))?;
        drop(file);
        Self::mode_ok(area, &stat, false, rel)?;
        let role = self.role_of(area, stat.st_uid, rel)?;
        self.push_file(rel, &stat, role, u64::try_from(stat.st_size).unwrap_or(0));
        Ok(())
    }

    fn push_file(&mut self, rel: &str, stat: &rustix::fs::Stat, role: Role, len: u64) {
        self.push_file_mode(rel, stat, fsx::mode(stat), role, len);
    }

    fn push_file_mode(
        &mut self,
        rel: &str,
        stat: &rustix::fs::Stat,
        mode: u32,
        role: Role,
        len: u64,
    ) {
        self.items.push(Item {
            rel: rel.to_owned(),
            dir: false,
            mode,
            role,
            len,
            ino: stat.st_ino,
            dev: fsx::dev(stat),
            sha: String::new(),
        });
    }

    /// An area's root directory and everything below it; `false` when it
    /// is absent (refused when `required`).
    fn root(&mut self, rel: &str, area: Area, required: bool) -> Result<bool, StateError> {
        let fd = match fsx::open_dir_path(self.home.as_fd(), rel) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !required => return Ok(false),
            Err(e) => return Err(StateError::Refused(format!("{rel}: {e}"))),
        };
        let stat = rustix::fs::fstat(&fd).map_err(|e| StateError::Refused(e.to_string()))?;
        // The area roots' owners and modes come from 00 §3.3 on import.
        let role = if area == Area::Workspace {
            Role::Tool
        } else {
            Role::Kernel
        };
        self.dir_item(rel, fsx::mode(&stat) & area.max_mode(true), role);
        self.walk(&fd, rel, area, "")?;
        Ok(true)
    }

    fn walk(
        &mut self,
        dir: &OwnedFd,
        rel: &str,
        area: Area,
        inner: &str,
    ) -> Result<(), StateError> {
        let names =
            fsx::list(dir.as_fd()).map_err(|e| StateError::Refused(format!("{rel}: {e}")))?;
        for name in names {
            let path = format!("{rel}/{name}");
            let within = if inner.is_empty() {
                name.clone()
            } else {
                format!("{inner}/{name}")
            };
            if let Some(class) = scratch(area, &within) {
                *self.excluded.entry(class).or_default() += 1;
                continue;
            }
            if area == Area::Lisa
                && let Some(class) = lisa_exclusion(&within, self.include_sessions)
            {
                // Counted, never named, and never looked at (a link there
                // is not followed either).
                *self.excluded.entry(class).or_default() += 1;
                continue;
            }
            let stat = fsx::stat_at(dir.as_fd(), &name)
                .map_err(|e| StateError::Refused(format!("{path}: {e}")))?
                .ok_or_else(|| StateError::Refused(format!("{path} disappeared")))?;
            // LISA's files and the workspace are the agent's to shape: a
            // link there (symbolic or hard) or a special file is skipped
            // and counted, never followed (#424 review). Under `kernel/`
            // and in the store one refuses the export below.
            let kind = fsx::kind(&stat);
            if matches!(area, Area::Lisa | Area::Workspace)
                && (!matches!(kind, FileType::Directory | FileType::RegularFile)
                    || (kind == FileType::RegularFile && stat.st_nlink != 1))
            {
                *self.excluded.entry(Excluded::Link).or_default() += 1;
                continue;
            }
            // Nothing in the workspace is written as writable by others.
            let others = if area == Area::Workspace { 0o002 } else { 0 };
            match kind {
                FileType::Directory => {
                    Self::mode_ok_with(area, &stat, true, &path, others)?;
                    let role = self.role_of(area, stat.st_uid, &path)?;
                    self.dir_item(&path, fsx::mode(&stat) & area.max_mode(true), role);
                    let sub = fsx::open_dir_at(dir.as_fd(), &name)
                        .map_err(|e| StateError::Refused(format!("{path}: {e}")))?;
                    self.walk(&sub, &path, area, &within)?;
                }
                FileType::RegularFile => {
                    let (file, stat) = fsx::open_file_at(dir.as_fd(), &name)
                        .map_err(|e| StateError::Refused(format!("{path}: {e}")))?;
                    drop(file);
                    Self::mode_ok_with(area, &stat, false, &path, others)?;
                    let role = self.role_of(area, stat.st_uid, &path)?;
                    let size = u64::try_from(stat.st_size).unwrap_or(0);
                    let len = if area == Area::Usage && fsx::has_ext(&name, "jsonl") {
                        let Some(len) = self.ledger.get(&name) else {
                            *self.excluded.entry(Excluded::LedgerFolded).or_default() += 1;
                            continue;
                        };
                        *len
                    } else {
                        size
                    };
                    self.push_file_mode(
                        &path,
                        &stat,
                        fsx::mode(&stat) & area.max_mode(false),
                        role,
                        len,
                    );
                }
                other => {
                    return Err(StateError::Refused(format!(
                        "{path} is a {other:?}, which an export never holds (links are never followed)"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Open a planned file again, by descriptor from the volume's root, and
    /// check it is the same file.
    fn reopen(&self, item: &Item) -> Result<std::fs::File, StateError> {
        let (parent, name) = item.rel.rsplit_once('/').unwrap_or(("", item.rel.as_str()));
        let opened = if parent.is_empty() {
            fsx::open_file_at(self.home.as_fd(), name)
        } else {
            fsx::open_dir_path(self.home.as_fd(), parent)
                .and_then(|dir| fsx::open_file_at(dir.as_fd(), name))
        };
        let (file, stat) = opened.map_err(|e| StateError::Refused(format!("{}: {e}", item.rel)))?;
        if stat.st_ino != item.ino
            || fsx::dev(&stat) != item.dev
            || u64::try_from(stat.st_size).unwrap_or(0) < item.len
        {
            return Err(StateError::Refused(format!(
                "{} changed during the export",
                item.rel
            )));
        }
        Ok(file)
    }

    /// Every file's digest; an object whose name is not its digest is
    /// refused.
    fn hash(&mut self) -> Result<(), StateError> {
        for i in 0..self.items.len() {
            if self.items[i].dir {
                continue;
            }
            let file = self.reopen(&self.items[i])?;
            let item = &self.items[i];
            let mut hasher = Sha256::new();
            let copied = io::copy(&mut file.take(item.len), &mut HashWriter(&mut hasher))
                .map_err(StateError::io(&&item.rel))?;
            if copied != item.len {
                return Err(StateError::Refused(format!(
                    "{} changed during the export",
                    item.rel
                )));
            }
            let sha = hex(&hasher.finalize());
            if let Some(name) = object_name(&item.rel)
                && name != sha
            {
                return Err(StateError::Verify(format!(
                    "the generation store: object {name} holds content of digest {sha}"
                )));
            }
            self.items[i].sha = sha;
        }
        Ok(())
    }

    /// Records in the exported audit segments.
    fn audit_records(&self) -> Result<u64, StateError> {
        let mut records = 0;
        for item in self.items.iter().filter(|i| {
            !i.dir
                && i.rel.starts_with("kernel/audit/")
                && fsx::has_ext(&i.rel, "jsonl")
                && !i.rel["kernel/audit/".len()..].contains('/')
                && i.rel != "kernel/audit/anchors.jsonl"
        }) {
            let mut text = Vec::new();
            self.reopen(item)?
                .take(item.len)
                .read_to_end(&mut text)
                .map_err(StateError::io(&&item.rel))?;
            records += text
                .split(|b| *b == b'\n')
                .filter(|l| !l.is_empty())
                .count() as u64;
        }
        Ok(records)
    }

    fn write(&self, info: &ExportInfo, out: &mut dyn Write) -> Result<u64, StateError> {
        let pax = |e: andromeda_pax::PaxError| match e {
            andromeda_pax::PaxError::Io(e) => StateError::io(&"the archive")(e),
            andromeda_pax::PaxError::Refused { reason, .. } => StateError::Refused(reason),
        };
        let mut json =
            serde_json::to_vec_pretty(info).map_err(|e| StateError::Refused(e.to_string()))?;
        json.push(b'\n');
        let mut writer = andromeda_pax::Writer::new(out);
        writer.dir(TOP, 0o700, Role::Kernel.name()).map_err(pax)?;
        writer
            .file(
                &format!("{TOP}/{EXPORT_JSON}"),
                0o600,
                Role::Kernel.name(),
                json.len() as u64,
                &mut &json[..],
            )
            .map_err(pax)?;
        for item in &self.items {
            let path = format!("{TOP}/{}", item.rel);
            if item.dir {
                writer
                    .dir(&path, item.mode, item.role.name())
                    .map_err(pax)?;
                continue;
            }
            let file = self.reopen(item)?;
            let mut hasher = Sha256::new();
            let mut reader = HashReader {
                inner: file.take(item.len),
                hasher: &mut hasher,
            };
            writer
                .file(&path, item.mode, item.role.name(), item.len, &mut reader)
                .map_err(pax)?;
            if hex(&hasher.finalize()) != item.sha {
                return Err(StateError::Refused(format!(
                    "{} changed during the export",
                    item.rel
                )));
            }
        }
        let written = writer.written();
        writer.finish().map_err(pax)?;
        Ok(written + 1024)
    }
}

struct HashWriter<'a>(&'a mut Sha256);

impl Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct HashReader<'a, R> {
    inner: R,
    hasher: &'a mut Sha256,
}

impl<R: Read> Read for HashReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}
