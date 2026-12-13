//! `andromeda state import` (T10 §4.6.9, F07 §5.3; T10-18).
//!
//! Stage, verify, record, then go live:
//! 1. [`lock_volume`] takes `kernel/.lock` (on a never-started volume it
//!    first makes `kernel/` and the lock, the kernel account's) and holds it
//!    for the whole run, so andromedad cannot start mid-import.
//! 2. [`resume`] finishes or rolls back an earlier import's journal.
//! 3. [`check_target`]: the volume must be empty or fresh (T10-18 (c)).
//! 4. [`stage`] reads the archive strictly into `.import-<id>/` and verifies
//!    it there; nothing outside it changes. [`abandon`] throws it away.
//! 5. [`go_live`] appends `state.imported`, then moves the staged trees into
//!    place under the journal; a rerun repeats only what is left.

use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use andromeda_core::paths::Paths;
use andromeda_harness::store::{GenerationStore, Source};
use andromeda_runtime::FileTaskStore;
use andromeda_runtime::audit_offline::{LockError, VolumeLock};
use andromeda_runtime::usage::verify_ledger;
use andromeda_runtime::verify_all;
use andromeda_runtime::volume::{CURRENT_VOLUME_VERSION, IMPORT_STAGING_PREFIX};
use chrono::{DateTime, Utc};
use rustix::fs::FileType;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::export::{
    Audited, Item, append, check_generations, finish_record, hex, object_name, refuse_pending,
    tree_sha256,
};
use crate::fsx;
use crate::{
    Accounts, Area, EXPORT_JSON, ExportInfo, FORMAT, FORMAT_VERSION, Include, Role, StateError,
    TOP, lisa_exclusion, scratch,
};

/// The largest `EXPORT.json` read.
const MAX_EXPORT_JSON: u64 = 1 << 20;
const JOURNAL: &str = "journal.json";
const OLD: &str = "old";
const DONE_SUFFIX: &str = ".done";

/// How the import is recorded.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// `--without-audit`: go on when `state.imported` cannot be written;
    /// the record goes to `logs/rescue.log`.
    pub without_audit: bool,
    pub invoker: u32,
    pub sudo_user: Option<String>,
    /// This release, `X.Y.Z`: an archive from a newer one is refused.
    pub andromeda_version: String,
    pub now: DateTime<Utc>,
}

/// Take `kernel/.lock` for an import, held until it is dropped. On a
/// never-started volume (no lock file) `kernel/` and `.lock` are made
/// first, by descriptor and given to the kernel account (never root's: the
/// daemon could not open them, #319), as andromedad's first start would
/// make them. Returns whether they were made.
///
/// # Errors
/// [`StateError::Lock`] (held: andromedad or another tool runs), I/O.
pub fn lock_volume(paths: &Paths, accounts: &Accounts) -> Result<(VolumeLock, bool), StateError> {
    match VolumeLock::take(paths) {
        Ok(lock) => return Ok((lock, false)),
        // No lock file, or no `kernel/` at all: never started.
        Err(LockError::Missing { .. }) => {}
        Err(LockError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let kernel = (accounts.kernel.uid, accounts.kernel.gid);
    let home = fsx::open_dir(paths.home()).map_err(StateError::io(&paths.home().display()))?;
    let dir = match fsx::open_dir_at(home.as_fd(), "kernel") {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fsx::mkdir_at(home.as_fd(), "kernel", 0o700, kernel)
                .map_err(StateError::io(&paths.kernel_dir().display()))?
        }
        Err(e) => return Err(StateError::io(&paths.kernel_dir().display())(e)),
    };
    match fsx::create_at(dir.as_fd(), ".lock", 0o600, kernel) {
        Ok(file) => file
            .sync_all()
            .map_err(StateError::io(&paths.kernel_lock().display()))?,
        // Made meanwhile by andromedad's first start: take it as it is.
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(StateError::io(&paths.kernel_lock().display())(e)),
    }
    fsx::sync(dir.as_fd()).map_err(StateError::io(&paths.kernel_dir().display()))?;
    Ok((VolumeLock::take(paths)?, true))
}

/// The journal of an import, in its staging directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    v: u32,
    export_id: uuid::Uuid,
    phase: JournalPhase,
    /// `state.imported`'s seq, once written.
    #[serde(default)]
    audit_seq: Option<u64>,
    /// The archive held these.
    includes: Vec<Include>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum JournalPhase {
    /// Being read and verified: a rerun throws it away.
    Staging,
    /// Verified and recorded; being moved into place: a rerun finishes it.
    Placing,
}

/// What [`resume`] found and did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resumed {
    Nothing,
    /// A staging that had not gone live was removed.
    RolledBack(String),
    /// An import that had begun going live was finished.
    Finished(String),
    /// A finished import's leftovers were removed.
    Cleaned(String),
}

/// Finish or roll back an earlier import (T10-18 decision: a rerun finishes
/// or rolls back).
///
/// # Errors
/// I/O; a journal this release cannot read.
pub fn resume(lock: &VolumeLock, accounts: &Accounts) -> Result<Resumed, StateError> {
    let paths = lock.paths();
    let home = fsx::open_dir(paths.home()).map_err(StateError::io(&paths.home().display()))?;
    let pending = fsx::list(home.as_fd())
        .map_err(StateError::io(&paths.home().display()))?
        .into_iter()
        .find(|n| n.starts_with(IMPORT_STAGING_PREFIX));
    let Some(name) = pending else {
        return Ok(Resumed::Nothing);
    };
    if name.ends_with(DONE_SUFFIX) {
        remove(&home, &name)?;
        return Ok(Resumed::Cleaned(name));
    }
    let staging = fsx::open_dir_at(home.as_fd(), &name).map_err(StateError::io(&name))?;
    let journal = read_journal(&staging);
    match journal {
        Some(j) if j.phase == JournalPhase::Placing => {
            place(accounts, &home, &name, &j, None)?;
            Ok(Resumed::Finished(name))
        }
        _ => {
            remove(&home, &name)?;
            Ok(Resumed::RolledBack(name))
        }
    }
}

fn read_journal(staging: &OwnedFd) -> Option<Journal> {
    let (mut file, _) = fsx::open_file_at(staging.as_fd(), JOURNAL).ok()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_journal(
    staging: &OwnedFd,
    accounts: &Accounts,
    journal: &Journal,
) -> Result<(), StateError> {
    let tmp = format!(".{JOURNAL}.tmp");
    let _ = fsx::remove_tree_at(staging.as_fd(), &tmp);
    let mut file = fsx::create_at(staging.as_fd(), &tmp, 0o600, kernel_owner(accounts))
        .map_err(StateError::io(&JOURNAL))?;
    let bytes = serde_json::to_vec(journal).map_err(|e| StateError::Refused(e.to_string()))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(StateError::io(&JOURNAL))?;
    fsx::rename_at(staging.as_fd(), &tmp, staging.as_fd(), JOURNAL)
        .map_err(StateError::io(&JOURNAL))?;
    fsx::sync(staging.as_fd()).map_err(StateError::io(&JOURNAL))
}

fn remove(home: &OwnedFd, name: &str) -> Result<(), StateError> {
    fsx::remove_tree_at(home.as_fd(), name).map_err(StateError::io(&name))?;
    fsx::sync(home.as_fd()).map_err(StateError::io(&name))
}

fn kernel_owner(accounts: &Accounts) -> (u32, u32) {
    (accounts.kernel.uid, accounts.kernel.gid)
}

/// What the target volume is, when an import may replace it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// No `VERSION` and no store: andromedad never ran here.
    pub never_started: bool,
    /// The target's audit log has records (it is kept; the archive's goes
    /// to `kernel/audit/imported/<id>/`).
    pub has_audit: bool,
}

/// The target may be replaced (T10-18 (c)): `generations/`, `kernel/usage/`
/// and `kernel/tasks/` are each absent or what a first start leaves (the
/// factory generation alone, current and good, nothing pinned; a ledger
/// without records or snapshot; no task records), and the schema is not
/// newer than this release. They, `lisa/` and `VERSION` are replaced whole;
/// the audit log is kept.
///
/// # Errors
/// [`StateError::Target`] for a volume with history; I/O.
pub fn check_target(lock: &VolumeLock) -> Result<Target, StateError> {
    let paths = lock.paths();
    refuse_pending(lock)?;
    let version = andromeda_runtime::volume::read_version(paths)
        .map_err(|e| StateError::Target(e.to_string()))?;
    if version.is_some_and(|v| v > CURRENT_VOLUME_VERSION) {
        return Err(StateError::Target(format!(
            "the target volume's schema is newer than this release reads ({CURRENT_VOLUME_VERSION})"
        )));
    }
    let history = |what: &str| {
        StateError::Target(format!(
            "the target volume has {what}; import only into an empty volume or one reset with `andromeda rescue factory-reset --level all`"
        ))
    };
    let generations = paths.generations_dir();
    let store_present = generations.exists();
    if store_present {
        let fresh = lock
            .as_owner(|| fresh_store(&generations))
            .map_err(|e| StateError::Refused(e.to_string()))?;
        if !fresh {
            return Err(history("generations beyond the factory one"));
        }
    }
    let usage = paths.usage_dir();
    if usage.exists() {
        let check = lock
            .as_owner(|| verify_ledger(&usage))
            .map_err(|e| StateError::Refused(e.to_string()))?
            .map_err(|e| StateError::Target(format!("the target's usage ledger: {e}")))?;
        if check.records > 0 || check.snapshot.is_some() {
            return Err(history("usage records"));
        }
    }
    let tasks = paths.tasks_dir();
    if tasks.exists() {
        // As the kernel account: its directory, listed by path.
        let listed = lock
            .as_owner(|| {
                std::fs::read_dir(&tasks).map(|r| r.filter_map(Result::ok).collect::<Vec<_>>())
            })
            .map_err(|e| StateError::Refused(e.to_string()))?;
        let any = listed
            .map_err(StateError::io(&tasks.display()))?
            .into_iter()
            .any(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| fsx::has_ext(n, "json") && !n.starts_with('.'))
            });
        if any {
            return Err(history("task records"));
        }
    }
    let has_audit =
        andromeda_runtime::audit::list_segments(&paths.audit_dir()).is_ok_and(|s| !s.is_empty());
    Ok(Target {
        never_started: version.is_none() && !store_present,
        has_audit,
    })
}

/// A store holding only the factory generation, current and good.
fn fresh_store(root: &Path) -> bool {
    let Ok(store) = GenerationStore::open(root) else {
        return false;
    };
    let (Ok(list), Ok(pointers)) = (store.list(), store.pointers()) else {
        return false;
    };
    match list.as_slice() {
        [] => pointers.current.is_none() && pointers.good.is_none() && pointers.pinned.is_empty(),
        [only] => {
            store
                .meta(*only)
                .is_ok_and(|m| matches!(m.source, Source::Factory {}))
                && pointers.current == Some(*only)
                && pointers.good.is_none_or(|g| g == *only)
                && pointers.pinned.is_empty()
        }
        _ => false,
    }
}

/// A verified, staged import, ready to go live.
#[derive(Debug, Clone)]
pub struct Staged {
    pub info: ExportInfo,
    staging: String,
}

/// Read `input` strictly into `.import-<id>/` and verify everything there
/// (F07 §5.3 step 2, T10-18 decisions 2, 4, 6, 10): the archive layout,
/// paths, owners and modes; every object's name; the tree digest and
/// counts; the generation store; the audit archive's chain; the ledger's
/// chain; the task records; the versions. The current generation is marked
/// pending review in the staging copy. Nothing outside the staging
/// directory changes, and a refusal removes it.
///
/// # Errors
/// [`StateError::Version`], [`StateError::Verify`], I/O.
pub fn stage(
    lock: &VolumeLock,
    accounts: &Accounts,
    input: &mut dyn Read,
    options: &ImportOptions,
) -> Result<Staged, StateError> {
    let paths = lock.paths();
    let home = fsx::open_dir(paths.home()).map_err(StateError::io(&paths.home().display()))?;
    let mut reader = andromeda_pax::Reader::new(input);
    let info = read_info(&mut reader, options)?;
    let name = format!("{IMPORT_STAGING_PREFIX}{}", info.export_id);
    let staging = fsx::mkdir_at(home.as_fd(), &name, 0o700, kernel_owner(accounts))
        .map_err(StateError::io(&name))?;
    let staged = Staged {
        info,
        staging: name.clone(),
    };
    let result = (|| {
        write_journal(
            &staging,
            accounts,
            &Journal {
                v: 1,
                export_id: staged.info.export_id,
                phase: JournalPhase::Staging,
                audit_seq: None,
                includes: staged.info.includes.clone(),
            },
        )?;
        unpack(&mut reader, &staging, accounts, &staged.info)?;
        verify_staged(lock, &paths.home().join(&name), &staged.info)
    })();
    if let Err(e) = result {
        let _ = remove(&home, &name);
        return Err(e);
    }
    Ok(staged)
}

/// Remove a staged import that will not go live (a refused confirmation).
///
/// # Errors
/// I/O.
pub fn abandon(lock: &VolumeLock, staged: Staged) -> Result<(), StateError> {
    let Staged { staging, .. } = staged;
    let paths = lock.paths();
    let home = fsx::open_dir(paths.home()).map_err(StateError::io(&paths.home().display()))?;
    remove(&home, &staging)
}

/// The archive's first two entries: the top directory, then `EXPORT.json`,
/// checked against this release (T10-18 decision 10).
fn read_info<R: Read>(
    reader: &mut andromeda_pax::Reader<R>,
    options: &ImportOptions,
) -> Result<ExportInfo, StateError> {
    let refused = |e: andromeda_pax::PaxError| match e {
        andromeda_pax::PaxError::Io(e) => StateError::io(&"the archive")(e),
        andromeda_pax::PaxError::Refused { offset, reason } => {
            StateError::Verify(format!("the archive, at byte {offset}: {reason}"))
        }
    };
    let top = reader.next_entry().map_err(refused)?;
    if !top
        .as_ref()
        .is_some_and(|e| e.path == TOP && e.kind == andromeda_pax::Kind::Dir)
    {
        return Err(StateError::Verify(format!(
            "the archive does not begin with the directory {TOP}/"
        )));
    }
    let entry = reader.next_entry().map_err(refused)?;
    let Some(entry) = entry.filter(|e| {
        e.path == format!("{TOP}/{EXPORT_JSON}") && e.kind == andromeda_pax::Kind::File
    }) else {
        return Err(StateError::Verify(format!(
            "{EXPORT_JSON} is not the archive's first file"
        )));
    };
    if entry.size > MAX_EXPORT_JSON {
        return Err(StateError::Verify(format!(
            "{EXPORT_JSON} of {} bytes",
            entry.size
        )));
    }
    let mut bytes = Vec::new();
    reader.copy_data(&mut bytes).map_err(refused)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| StateError::Verify(format!("{EXPORT_JSON}: {e}")))?;
    if value["format"] != FORMAT {
        return Err(StateError::Version(format!(
            "not a state export ({EXPORT_JSON} format {})",
            value["format"]
        )));
    }
    if value["format_version"] != FORMAT_VERSION {
        return Err(StateError::Version(format!(
            "export format {} (this release reads {FORMAT_VERSION})",
            value["format_version"]
        )));
    }
    let info: ExportInfo = serde_json::from_value(value)
        .map_err(|e| StateError::Verify(format!("{EXPORT_JSON}: {e}")))?;
    if newer(&info.andromeda_version, &options.andromeda_version) {
        return Err(StateError::Version(format!(
            "the archive was written by andromeda {}, newer than this release ({})",
            info.andromeda_version, options.andromeda_version
        )));
    }
    if info.volume_schema > CURRENT_VOLUME_VERSION {
        return Err(StateError::Version(format!(
            "the archive's volume schema {} is newer than this release reads ({CURRENT_VOLUME_VERSION})",
            info.volume_schema
        )));
    }
    if !info.includes.contains(&Include::Generations) {
        return Err(StateError::Verify(
            "the archive does not include the generation store".into(),
        ));
    }
    Ok(info)
}

/// `theirs` is a newer release than `ours` (`X.Y.Z`, a suffix after `-`
/// ignored). One that does not parse is taken as newer.
fn newer(theirs: &str, ours: &str) -> bool {
    let parse = |v: &str| -> Option<(u64, u64, u64)> {
        let core = v.split(['-', '+']).next()?;
        let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
        let version = (parts.next()??, parts.next()??, parts.next()??);
        parts.next().is_none().then_some(version)
    };
    match (parse(theirs), parse(ours)) {
        (Some(t), Some(o)) => t > o,
        _ => true,
    }
}

/// Every entry after `EXPORT.json`, into the staging directory.
fn unpack<R: Read>(
    reader: &mut andromeda_pax::Reader<R>,
    staging: &OwnedFd,
    accounts: &Accounts,
    info: &ExportInfo,
) -> Result<(), StateError> {
    let refused = |e: andromeda_pax::PaxError| match e {
        andromeda_pax::PaxError::Io(e) => StateError::io(&"the archive")(e),
        andromeda_pax::PaxError::Refused { offset, reason } => {
            StateError::Verify(format!("the archive, at byte {offset}: {reason}"))
        }
    };
    let sessions = info.includes.contains(&Include::Sessions);
    let mut files: Vec<Item> = Vec::new();
    while let Some(entry) = reader.next_entry().map_err(refused)? {
        let bad = |why: &str| StateError::Verify(format!("the archive's {}: {why}", entry.path));
        let dir = entry.kind == andromeda_pax::Kind::Dir;
        let Placed {
            rel,
            area,
            mode,
            role,
        } = placed(&entry, info, sessions)?;
        let owner = owner_of(accounts, area, role);
        let (parent, name) = rel.rsplit_once('/').unwrap_or(("", rel));
        let parent_fd = if parent.is_empty() {
            staging.try_clone()
        } else {
            fsx::open_dir_path(staging.as_fd(), parent)
        }
        .map_err(|e| bad(&format!("its directory comes later or is missing ({e})")))?;
        if dir {
            fsx::mkdir_at(parent_fd.as_fd(), name, mode, owner).map_err(|e| bad(&e.to_string()))?;
            continue;
        }
        let file = fsx::create_at(parent_fd.as_fd(), name, mode, owner)
            .map_err(|e| bad(&e.to_string()))?;
        let mut hasher = Sha256::new();
        let mut out = HashingFile {
            file,
            hasher: &mut hasher,
        };
        reader.copy_data(&mut out).map_err(refused)?;
        out.file.sync_all().map_err(|e| bad(&e.to_string()))?;
        let sha = hex(&hasher.finalize());
        if let Some(expected) = object_name(rel)
            && expected != sha
        {
            return Err(StateError::Verify(format!(
                "object {expected} holds content of digest {sha}"
            )));
        }
        files.push(Item {
            rel: rel.to_owned(),
            dir: false,
            mode: entry.mode,
            role,
            len: entry.size,
            ino: 0,
            dev: 0,
            sha,
        });
    }
    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    let bytes: u64 = files.iter().map(|f| f.len).sum();
    if files.len() as u64 != info.files || bytes != info.bytes {
        return Err(StateError::Verify(format!(
            "the archive holds {} files of {bytes} bytes; EXPORT.json says {} of {}",
            files.len(),
            info.files,
            info.bytes
        )));
    }
    let digest = tree_sha256(&files);
    if digest != info.tree_sha256 {
        return Err(StateError::Verify(format!(
            "the tree digest is {digest}; EXPORT.json says {}",
            info.tree_sha256
        )));
    }
    fsx::sync(staging.as_fd()).map_err(StateError::io(&"the staging directory"))
}

/// Where an archive entry goes: its path below [`TOP`], area, mode and
/// owner role, after every check an entry must pass (F07 §5.3 step 2).
struct Placed<'a> {
    rel: &'a str,
    area: Area,
    mode: u32,
    role: Role,
}

fn placed<'a>(
    entry: &'a andromeda_pax::Entry,
    info: &ExportInfo,
    sessions: bool,
) -> Result<Placed<'a>, StateError> {
    let bad = |why: &str| StateError::Verify(format!("the archive's {}: {why}", entry.path));
    let rel = entry
        .path
        .strip_prefix(TOP)
        .and_then(|r| r.strip_prefix('/'))
        .ok_or_else(|| bad("outside the top directory"))?;
    let dir = entry.kind == andromeda_pax::Kind::Dir;
    if rel == "kernel" {
        if !dir {
            return Err(bad("kernel must be a directory"));
        }
        return Ok(Placed {
            rel,
            area: Area::Usage,
            mode: 0o700,
            role: Role::Kernel,
        });
    }
    let (area, inner) = Area::of(rel).ok_or_else(|| bad("not a path an export holds"))?;
    if !area.included(&info.includes) {
        return Err(bad("in an area EXPORT.json does not include"));
    }
    if scratch(area, inner).is_some() {
        return Err(bad("scratch an export never holds"));
    }
    if area == Area::Lisa && lisa_exclusion(inner, sessions).is_some() {
        return Err(bad("a LISA file an export never holds"));
    }
    let root = inner.is_empty();
    if root && (area == Area::Version) == dir {
        return Err(bad("of the wrong kind"));
    }
    if entry.mode & !area.max_mode(dir) != 0 {
        return Err(bad(&format!(
            "mode {:o} is wider than allowed there",
            entry.mode
        )));
    }
    let role = Role::parse(&entry.owner).ok_or_else(|| bad(&format!("owner {:?}", entry.owner)))?;
    // The area roots get 00 §3.3's owners and modes.
    let (mode, role) = match (root, area) {
        (true, Area::Lisa) => (0o3770, Role::Kernel),
        (true, Area::Workspace) => (0o2775, Role::Tool),
        (true, Area::Version) => (0o644, Role::Kernel),
        (true, _) => (0o700, Role::Kernel),
        (false, _) => (entry.mode, role),
    };
    if !area.allows(role) {
        return Err(bad(&format!(
            "owned by {} where it may not be",
            role.name()
        )));
    }
    Ok(Placed {
        rel,
        area,
        mode,
        role,
    })
}

fn owner_of(accounts: &Accounts, area: Area, role: Role) -> (u32, u32) {
    let uid = match role {
        Role::Kernel => accounts.kernel.uid,
        Role::Harness => accounts.harness.uid,
        Role::Tool => accounts.tool.uid,
    };
    let gid = match area {
        Area::Lisa => accounts.harness.gid,
        Area::Workspace => accounts.workspace_gid,
        _ => accounts.kernel.gid,
    };
    (uid, gid)
}

struct HashingFile<'a> {
    file: std::fs::File,
    hasher: &'a mut Sha256,
}

impl Write for HashingFile<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// The staged trees, read with this release's types as the kernel account
/// (T10-18 decisions 2, 4, 6, 10), and the current generation marked
/// pending review (F07 §5.3 step 5).
fn verify_staged(lock: &VolumeLock, root: &Path, info: &ExportInfo) -> Result<(), StateError> {
    let root = root.to_owned();
    let info = info.clone();
    lock.as_owner(move || verify_as_kernel(&root, &info))
        .map_err(|e| StateError::Refused(format!("cannot work as the kernel account: {e}")))?
}

fn verify_as_kernel(root: &Path, info: &ExportInfo) -> Result<(), StateError> {
    let verify = |what: &str, e: &dyn std::fmt::Display| StateError::Verify(format!("{what}: {e}"));
    let version =
        std::fs::read_to_string(root.join("VERSION")).map_err(|e| verify("VERSION", &e))?;
    if version.trim().parse::<u32>().ok() != Some(info.volume_schema) {
        return Err(StateError::Verify(format!(
            "VERSION says {:?}; EXPORT.json says schema {}",
            version.trim(),
            info.volume_schema
        )));
    }
    let store = GenerationStore::open(&root.join("generations"))
        .map_err(|e| verify("the generation store", &e))?;
    let held = store
        .lock()
        .map_err(|e| verify("the generation store", &e))?;
    let generations = check_generations(&store).map_err(|e| verify("the generation store", &e))?;
    if generations != info.generations {
        return Err(StateError::Verify(format!(
            "the generation store holds {generations:?}; EXPORT.json says {:?}",
            info.generations
        )));
    }
    if let Some(current) = store.pointers().ok().and_then(|p| p.current) {
        let mut meta = store
            .meta(current)
            .map_err(|e| verify("the generation store", &e))?;
        meta.tainted = true;
        store
            .update_meta(&held, &meta)
            .map_err(|e| verify("the generation store", &e))?;
    }
    drop(held);
    match (&info.audit, info.includes.contains(&Include::Audit)) {
        (Some(expected), true) => {
            let dir = root.join("kernel/audit");
            let report = verify_all(&dir).map_err(|e| verify("the audit archive", &e))?;
            let records = andromeda_runtime::audit::list_segments(&dir)
                .map_err(|e| verify("the audit archive", &e))?
                .iter()
                .map(|(_, p)| {
                    std::fs::read(p)
                        .map(|b| b.split(|c| *c == b'\n').filter(|l| !l.is_empty()).count() as u64)
                })
                .sum::<io::Result<u64>>()
                .map_err(|e| verify("the audit archive", &e))?;
            if report.first_seq != expected.first_seq
                || report.last_seq != expected.last_seq
                || report.last_hash != expected.tail_sha256
                || records != expected.records
            {
                return Err(StateError::Verify(format!(
                    "the audit archive runs {}..{} ({records} records, tail {}); EXPORT.json says {}..{} ({} records, tail {})",
                    report.first_seq,
                    report.last_seq,
                    report.last_hash,
                    expected.first_seq,
                    expected.last_seq,
                    expected.records,
                    expected.tail_sha256
                )));
            }
        }
        (None, false) => {}
        _ => {
            return Err(StateError::Verify(
                "EXPORT.json's audit and includes disagree".into(),
            ));
        }
    }
    let ledger =
        verify_ledger(&root.join("kernel/usage")).map_err(|e| verify("the usage ledger", &e))?;
    if ledger.torn_tail
        || ledger.records != info.usage.records
        || ledger.head.0 != info.usage.last_seq
    {
        return Err(StateError::Verify(format!(
            "the usage ledger holds {} records to seq {}{}; EXPORT.json says {} to seq {}",
            ledger.records,
            ledger.head.0,
            if ledger.torn_tail {
                " and a torn record"
            } else {
                ""
            },
            info.usage.records,
            info.usage.last_seq
        )));
    }
    let tasks = root.join("kernel/tasks");
    if tasks.exists() {
        let listing = FileTaskStore::open(&tasks)
            .and_then(|s| s.list())
            .map_err(|e| verify("the task records", &e))?;
        if let Some(warning) = listing.warnings.first() {
            return Err(StateError::Verify(format!("the task records: {warning:?}")));
        }
    }
    Ok(())
}

/// What an import did.
#[derive(Debug, Clone)]
pub struct ImportSummary {
    pub info: ExportInfo,
    pub audited: Audited,
    /// Where the archive's audit log went, below `kernel/audit/`.
    pub audit_archive: Option<String>,
}

/// Record the import, then put it in place (F07 §5.3 steps 3-6):
/// `state.imported` is appended first (the first record of a new chain on
/// a never-started volume), then the journal turns to placing and each
/// staged tree replaces the live one.
///
/// # Errors
/// [`StateError::Audit`] (without `--without-audit`), I/O.
pub fn go_live(
    lock: &VolumeLock,
    accounts: &Accounts,
    staged: Staged,
    options: &ImportOptions,
) -> Result<ImportSummary, StateError> {
    go_live_until(lock, accounts, staged, options, None)
}

/// [`go_live`] that stops after `steps` moves into place, as a crash there
/// would (`fault-injection`, tests): the journal says placing, andromedad
/// refuses to start, and [`resume`] finishes it.
///
/// # Errors
/// As [`go_live`]; [`StateError::Refused`] where it stopped.
#[cfg(feature = "fault-injection")]
pub fn go_live_stopping_after(
    lock: &VolumeLock,
    accounts: &Accounts,
    staged: Staged,
    options: &ImportOptions,
    steps: usize,
) -> Result<ImportSummary, StateError> {
    go_live_until(lock, accounts, staged, options, Some(steps))
}

fn go_live_until(
    lock: &VolumeLock,
    accounts: &Accounts,
    staged: Staged,
    options: &ImportOptions,
    stop: Option<usize>,
) -> Result<ImportSummary, StateError> {
    let paths = lock.paths();
    let home = fsx::open_dir(paths.home()).map_err(StateError::io(&paths.home().display()))?;
    let Staged {
        info,
        staging: name,
    } = staged;
    let staging = fsx::open_dir_at(home.as_fd(), &name).map_err(StateError::io(&name))?;
    ensure_audit_dir(&home, accounts)?;
    let mut data = json!({
        "export_id": info.export_id,
        "includes": info.includes,
        "created_at": info.created_at,
        "andromeda_version": info.andromeda_version,
        "volume_schema": info.volume_schema,
        "generations": info.generations,
        "audit_archive": info.audit.as_ref().map(|_| format!("imported/{}", info.export_id)),
        "uid": options.invoker,
        "sudo_user": options.sudo_user,
        "without_audit": options.without_audit,
    });
    let appended = lock
        .as_owner(|| append(lock, "state.imported", "state import", &mut data))
        .map_err(|e| StateError::Refused(format!("cannot work as the kernel account: {e}")))?;
    let audited = finish_record(lock, accounts, options.without_audit, &data, appended)?;
    let journal = Journal {
        v: 1,
        export_id: info.export_id,
        phase: JournalPhase::Placing,
        audit_seq: match audited {
            Audited::Record(seq) => Some(seq),
            Audited::Unaudited { .. } => None,
        },
        includes: info.includes.clone(),
    };
    write_journal(&staging, accounts, &journal)?;
    place(accounts, &home, &name, &journal, stop)?;
    let audit_archive = info
        .audit
        .as_ref()
        .map(|_| format!("imported/{}", info.export_id));
    Ok(ImportSummary {
        info,
        audited,
        audit_archive,
    })
}

/// `kernel/audit/` and `kernel/audit/imported/`, the kernel account's.
fn ensure_audit_dir(home: &OwnedFd, accounts: &Accounts) -> Result<(), StateError> {
    let kernel = fsx::open_dir_at(home.as_fd(), "kernel").map_err(StateError::io(&"kernel"))?;
    let audit = open_or_make(&kernel, "audit", 0o700, kernel_owner(accounts))?;
    open_or_make(&audit, "imported", 0o700, kernel_owner(accounts))?;
    Ok(())
}

fn open_or_make(
    dir: &OwnedFd,
    name: &str,
    mode: u32,
    owner: (u32, u32),
) -> Result<OwnedFd, StateError> {
    match fsx::open_dir_at(dir.as_fd(), name) {
        Ok(fd) => Ok(fd),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fsx::mkdir_at(dir.as_fd(), name, mode, owner).map_err(StateError::io(&name))
        }
        Err(e) => Err(StateError::io(&name)(e)),
    }
}

/// One move into place: `staged` (below the staging directory) replaces
/// `live` (below `$ANDROMEDA_HOME`), the old one going to `old/<n>`.
struct Step {
    staged: (&'static str, &'static str),
    live: (&'static str, String),
}

fn steps(journal: &Journal) -> Vec<Step> {
    let mut steps = vec![
        Step {
            staged: ("", "generations"),
            live: ("", "generations".into()),
        },
        Step {
            staged: ("kernel", "usage"),
            live: ("kernel", "usage".into()),
        },
        Step {
            staged: ("kernel", "tasks"),
            live: ("kernel", "tasks".into()),
        },
        Step {
            staged: ("", "lisa"),
            live: ("", "lisa".into()),
        },
    ];
    if journal.includes.contains(&Include::Workspace) {
        steps.push(Step {
            staged: ("", "workspace"),
            live: ("", "workspace".into()),
        });
    }
    if journal.includes.contains(&Include::Audit) {
        steps.push(Step {
            staged: ("kernel", "audit"),
            live: ("kernel/audit/imported", journal.export_id.to_string()),
        });
    }
    steps.push(Step {
        staged: ("", "VERSION"),
        live: ("", "VERSION".into()),
    });
    steps
}

/// Put every staged tree in place; each step repeats safely after a crash
/// (a staged tree still there has not moved; a live one goes to `old/<n>`
/// first). Then the staging directory is renamed `….done` (andromedad still
/// refuses to start) and removed.
fn place(
    accounts: &Accounts,
    home: &OwnedFd,
    name: &str,
    journal: &Journal,
    stop: Option<usize>,
) -> Result<(), StateError> {
    let staging = fsx::open_dir_at(home.as_fd(), name).map_err(StateError::io(&name))?;
    let old = open_or_make(&staging, OLD, 0o700, kernel_owner(accounts))?;
    let open = |root: BorrowedFd<'_>, rel: &str| -> Result<OwnedFd, StateError> {
        if rel.is_empty() {
            root.try_clone_to_owned()
                .map_err(StateError::io(&"a directory"))
        } else {
            fsx::open_dir_path(root, rel).map_err(StateError::io(&rel))
        }
    };
    if journal.includes.contains(&Include::Workspace)
        && fsx::stat_at(staging.as_fd(), "workspace")
            .ok()
            .flatten()
            .is_some()
        && let Some(stat) =
            fsx::stat_at(home.as_fd(), "workspace").map_err(StateError::io(&"workspace"))?
        && fsx::kind(&stat) == FileType::Directory
    {
        let live =
            fsx::open_dir_at(home.as_fd(), "workspace").map_err(StateError::io(&"workspace"))?;
        if !fsx::list(live.as_fd())
            .map_err(StateError::io(&"workspace"))?
            .is_empty()
        {
            return Err(StateError::Target(
                "the target's workspace is not empty".into(),
            ));
        }
    }
    for (n, step) in steps(journal).iter().enumerate() {
        if stop == Some(n) {
            return Err(StateError::Refused(format!(
                "stopped after {n} steps (a test)"
            )));
        }
        let from = open(staging.as_fd(), step.staged.0)?;
        if fsx::stat_at(from.as_fd(), step.staged.1)
            .map_err(StateError::io(&step.staged.1))?
            .is_none()
        {
            continue;
        }
        let to = open(home.as_fd(), step.live.0)?;
        let aside = n.to_string();
        if fsx::stat_at(to.as_fd(), &step.live.1)
            .map_err(StateError::io(&step.live.1))?
            .is_some()
        {
            if fsx::stat_at(old.as_fd(), &aside)
                .map_err(StateError::io(&aside))?
                .is_some()
            {
                return Err(StateError::Refused(format!(
                    "{} and its earlier copy both exist; the journal cannot be followed",
                    step.live.1
                )));
            }
            fsx::rename_at(to.as_fd(), &step.live.1, old.as_fd(), &aside)
                .map_err(StateError::io(&step.live.1))?;
        }
        fsx::rename_at(from.as_fd(), step.staged.1, to.as_fd(), &step.live.1)
            .map_err(StateError::io(&step.live.1))?;
        fsx::sync(to.as_fd()).map_err(StateError::io(&step.live.1))?;
        fsx::sync(from.as_fd()).map_err(StateError::io(&step.staged.1))?;
    }
    let done = format!("{name}{DONE_SUFFIX}");
    fsx::rename_at(home.as_fd(), name, home.as_fd(), &done).map_err(StateError::io(&name))?;
    fsx::sync(home.as_fd()).map_err(StateError::io(&name))?;
    remove(home, &done)
}

/// Where staging lives, for tests and messages.
#[must_use]
pub fn staging_dir(paths: &Paths, staged: &Staged) -> PathBuf {
    paths.home().join(&staged.staging)
}
