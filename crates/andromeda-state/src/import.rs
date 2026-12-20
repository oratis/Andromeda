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
//! 5. [`go_live`] checks everything that can be known first (the
//!    workspace, mount points, one filesystem for every rename), then
//!    records `state.imported` once (keyed by the import's id), then moves
//!    the staged trees into place under the journal. A rerun finishes what
//!    is left; a move that fails rolls every step back, so the target is
//!    either the import or what it was (#424 review).

use std::collections::BTreeMap;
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
    Accounts, Area, EXPORT_JSON, ExportInfo, FORMAT, FORMAT_VERSION, Include, LisaClass, Role,
    StateError, TOP, lisa_exclusion, scratch,
};

/// The largest `EXPORT.json` read.
const MAX_EXPORT_JSON: u64 = 1 << 20;
const JOURNAL: &str = "journal.json";
const OLD: &str = "old";
const DONE_SUFFIX: &str = ".done";
/// The file renamed into each live directory and back before going live:
/// a rename that would fail (another filesystem, a bind mount: EXDEV) fails
/// here, before anything is recorded.
const PROBE: &str = ".andromeda-import-probe";
/// Directories an archive may hold beyond twice its files (an export's
/// own: the store's object fan-out, LISA's and the workspace's trees).
const EXTRA_DIRS: u64 = 65_536;
/// Free space kept beyond the archive's bytes when staging it.
const SPACE_MARGIN: u64 = 64 << 20;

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
    /// The steps ([`steps`]) with something staged, fixed before going live:
    /// a rollback undoes only these.
    #[serde(default)]
    planned: Vec<usize>,
    /// Why a move failed, once rolling back: the rollback record's `error`.
    #[serde(default)]
    failure: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum JournalPhase {
    /// Being read and verified: a rerun throws it away.
    Staging,
    /// Verified and checked; `state.imported` being written: a rerun looks
    /// for it (keyed by the import's id) and finishes, or throws the
    /// staging away when it is not there. Never recorded twice.
    Recording,
    /// Recorded; being moved into place: a rerun finishes it.
    Placing,
    /// A move failed: every step is being undone. A rerun finishes that.
    RollingBack,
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
/// or rolls back). A staging with no journal never got past its first
/// write and is removed; one whose journal cannot be read is refused and
/// left as it is (ADR 0007: what cannot be read is never deleted).
///
/// # Errors
/// I/O; a journal this release cannot read; a move into place that failed
/// (every step is then undone and the target is as it was).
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
        remove(&home, &name).map_err(|e| leftover(lock, &name, &e))?;
        return Ok(Resumed::Cleaned(name));
    }
    let staging = fsx::open_dir_at(home.as_fd(), &name).map_err(StateError::io(&name))?;
    let Some(mut journal) = read_journal(&staging, &paths.home().join(&name))? else {
        remove(&home, &name)?;
        return Ok(Resumed::RolledBack(name));
    };
    match journal.phase {
        JournalPhase::Staging => {
            remove(&home, &name)?;
            Ok(Resumed::RolledBack(name))
        }
        JournalPhase::Recording => match recorded(lock, journal.export_id)? {
            None => {
                remove(&home, &name)?;
                Ok(Resumed::RolledBack(name))
            }
            Some(seq) => {
                journal.phase = JournalPhase::Placing;
                journal.audit_seq = Some(seq);
                write_journal(&staging, accounts, &journal)?;
                finish(lock, accounts, &home, &name, &journal, None)?;
                Ok(Resumed::Finished(name))
            }
        },
        JournalPhase::Placing => {
            finish(lock, accounts, &home, &name, &journal, None)?;
            Ok(Resumed::Finished(name))
        }
        JournalPhase::RollingBack => {
            roll_back(accounts, &home, &name, &journal)?;
            // Once: a rollback cut short after its record has it already.
            if !rollback_recorded(lock, journal.export_id)? {
                record_rollback(lock, &journal).map_err(|e| {
                    StateError::Audit(format!(
                        "the import was rolled back, but the rollback could not be recorded: {e}"
                    ))
                })?;
            }
            remove(&home, &name)?;
            Ok(Resumed::RolledBack(name))
        }
    }
}

/// The staging's journal: `None` when there is none (the staging never got
/// past its first write); refused, never guessed, when it cannot be read.
fn read_journal(staging: &OwnedFd, path: &Path) -> Result<Option<Journal>, StateError> {
    let unreadable = |why: &dyn std::fmt::Display| {
        StateError::Refused(format!(
            "{}: the journal cannot be read ({why}); nothing was removed. Look at it, and \
             remove the directory by hand only once it is known not to be needed; andromedad \
             will not start while it is there",
            path.join(JOURNAL).display()
        ))
    };
    let mut file = match fsx::open_file_at(staging.as_fd(), JOURNAL) {
        Ok((file, _)) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(unreadable(&e)),
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|e| unreadable(&e))?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| unreadable(&e))
}

/// `state.imported`'s seq for this import, if its latest record in the
/// live audit log is the import itself (not its rollback), found by the
/// import's id wherever it is in the chain. A torn line is not a record.
fn recorded(lock: &VolumeLock, export_id: uuid::Uuid) -> Result<Option<u64>, StateError> {
    Ok(latest_record(lock, export_id)?.and_then(|record| {
        record["data"]
            .get("outcome")
            .is_none()
            .then(|| record["seq"].as_u64())
            .flatten()
    }))
}

/// This import's latest record in the live audit log is its rollback.
fn rollback_recorded(lock: &VolumeLock, export_id: uuid::Uuid) -> Result<bool, StateError> {
    Ok(latest_record(lock, export_id)?
        .is_some_and(|record| record["data"]["outcome"] == "rolled_back"))
}

/// The latest `state.imported` record naming `export_id` in the live
/// audit log, newest segment and line first, read as the kernel account.
fn latest_record(
    lock: &VolumeLock,
    export_id: uuid::Uuid,
) -> Result<Option<serde_json::Value>, StateError> {
    let dir = lock.paths().audit_dir();
    let id = export_id.to_string();
    lock.as_owner(|| -> Result<Option<serde_json::Value>, String> {
        let segments = match andromeda_runtime::audit::list_segments(&dir) {
            Ok(s) => s,
            Err(_) if !dir.exists() => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        for (_, path) in segments.iter().rev() {
            let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
            let found = bytes
                .split(|c| *c == b'\n')
                .rev()
                .filter(|l| !l.is_empty())
                .filter_map(|l| serde_json::from_slice::<serde_json::Value>(l).ok())
                .find(|r| r["kind"] == "state.imported" && r["data"]["export_id"] == id.as_str());
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    })
    .map_err(|e| StateError::Refused(format!("cannot work as the kernel account: {e}")))?
    .map_err(|e| StateError::Refused(format!("the audit log: {e}")))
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

/// `[approvals] call_ttl_seconds` when unset: the daemon's default.
pub use andromeda_lisa::DEFAULT_CALL_TTL_SECONDS;
/// `[approvals] call_ttl_seconds` checked as andromedad checks it: the CLI
/// refuses a deployment configuration the daemon would refuse (#424
/// review).
pub use andromeda_lisa::{CALL_TTL_SECONDS_RANGE, check_call_ttl_seconds};

/// The deployment's settings the target check needs to render what
/// andromedad's start writes into `lisa/` (P3), as the daemon does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetSettings {
    /// `[approvals] call_ttl_seconds` (default
    /// `andromeda_lisa::DEFAULT_CALL_TTL_SECONDS`): the hook timings.
    pub call_ttl_seconds: u64,
    /// This release: the plugin names the version that rendered it.
    pub andromeda_version: String,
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

/// Before the lock (nothing on the volume changes, not even the lock's
/// pid): the target's `lisa/` holds none of the named classes (pairing,
/// devices, the Warden store, accounts, memory, sessions, other
/// credentials, Warden rules changed from their seed). [`check_target`]
/// checks the rest under the lock, when the tracked paths can be read.
/// Read by descriptor, never following a link.
///
/// # Errors
/// [`StateError::LisaInUse`]: what is there, by class and count; I/O.
pub fn refuse_configured_lisa(paths: &Paths) -> Result<(), StateError> {
    let found = lisa_leftovers(paths, None, &[])?;
    if found.is_empty() {
        Ok(())
    } else {
        Err(StateError::LisaInUse(found))
    }
}

/// What the target's `lisa/` holds beyond what `rescue factory-reset
/// --level lisa` or andromedad's first start leaves, by class (#424, the
/// coordinator's ruling). Both from their own code, not a list here: what
/// the reset would remove is `andromeda_harness::apply::untracked_lisa`
/// (its keeps, the tracked paths and its walk), less what the first start
/// writes (`andromeda_lisa::seed_files`, the list `prepare_lisa_home`
/// writes from: its fixed files whatever they hold, as they too are
/// rewritten before every start; its placeholders and the Warden rules
/// seed only byte-equal to what it writes, else they are user state) and
/// its directories (`andromeda_lisa::SEED_DIRS`). Each file counts once, a
/// directory only when empty. With `tracked` `None` (before the lock) only
/// the named classes are counted, as nothing tells a tracked file yet.
/// Absent `lisa/` holds nothing.
fn lisa_leftovers(
    paths: &Paths,
    tracked: Option<&[String]>,
    p3: &[(String, Vec<u8>)],
) -> Result<Vec<(LisaClass, u64)>, StateError> {
    let home = fsx::open_dir(paths.home()).map_err(StateError::io(&paths.home().display()))?;
    let lisa = match fsx::open_dir_at(home.as_fd(), "lisa") {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(StateError::io(&paths.lisa_home().display())(e)),
    };
    // Before the lock nothing is tracked yet: skills/ and plugins/ (where
    // the tracked and P3's files live, and no named class) are kept whole,
    // so the walk's bound counts only what could be named.
    let whole = ["skills".to_owned(), "plugins".to_owned()];
    let found = andromeda_harness::apply::untracked_lisa(&paths.lisa_home(), tracked.unwrap_or(&whole))
        .map_err(|e| {
            StateError::Target(format!(
                "the target's lisa/ cannot be looked through ({e}); run `sudo andromeda rescue factory-reset --level lisa` first"
            ))
        })?;
    let seeds = andromeda_lisa::seed_files();
    let mut counts: BTreeMap<LisaClass, u64> = BTreeMap::new();
    // P3's plugin tree: absent, or exactly what andromedad's start renders.
    let in_plugin = |rel: &str| {
        rel == andromeda_lisa::layout::ANDROMEDA_PLUGIN
            || rel
                .strip_prefix(andromeda_lisa::layout::ANDROMEDA_PLUGIN)
                .is_some_and(|r| r.starts_with('/'))
    };
    if tracked.is_some() && found.iter().any(|(p, _)| in_plugin(p)) {
        let missing = p3
            .iter()
            .filter(|(p, _)| in_plugin(p) && !found.iter().any(|(f, _)| f == p))
            .count() as u64;
        let files = found.iter().filter(|(p, dir)| !dir && in_plugin(p)).count();
        if missing > 0 || files == 0 {
            *counts.entry(LisaClass::Plugins).or_default() += missing.max(1);
        }
    }
    for (rel, is_dir) in &found {
        if *is_dir && in_plugin(rel) {
            continue;
        }
        if let Some((_, want)) = p3.iter().find(|(p, _)| p == rel)
            && !is_dir
        {
            if !same_bytes_at(&lisa, rel, want) {
                *counts.entry(LisaClass::Plugins).or_default() += 1;
            }
            continue;
        }
        if !is_dir && in_plugin(rel) {
            *counts.entry(LisaClass::Plugins).or_default() += 1;
            continue;
        }
        if *is_dir {
            let below = found.iter().any(|(p, _)| {
                p.strip_prefix(rel.as_str())
                    .is_some_and(|r| r.starts_with('/'))
            });
            if below || andromeda_lisa::SEED_DIRS.contains(&rel.as_str()) {
                continue;
            }
        } else if let Some((_, seed, kind)) = seeds.iter().find(|(p, ..)| p == rel) {
            let class = match kind {
                andromeda_lisa::Seeded::Fixed => continue,
                _ if same_bytes_at(&lisa, rel, seed) => continue,
                // A placeholder a generation may track: told under the lock.
                andromeda_lisa::Seeded::Placeholder if tracked.is_none() => continue,
                andromeda_lisa::Seeded::Placeholder => LisaClass::Settings,
                andromeda_lisa::Seeded::Warden => LisaClass::WardenRules,
            };
            *counts.entry(class).or_default() += 1;
            continue;
        }
        let class = LisaClass::of(rel);
        if tracked.is_none() && class == LisaClass::Other {
            continue;
        }
        *counts.entry(class).or_default() += 1;
    }
    Ok(counts.into_iter().collect())
}

/// `rel` below `lisa` is a regular file with one name holding exactly
/// `want`, opened by descriptor.
fn same_bytes_at(lisa: &OwnedFd, rel: &str, want: &[u8]) -> bool {
    let (parent, name) = rel.rsplit_once('/').unwrap_or(("", rel));
    match open_rel(lisa.as_fd(), parent) {
        Ok(dir) => same_bytes(&dir, name, want),
        Err(_) => false,
    }
}

/// `name` in `dir` is a regular file with one name holding exactly `want`.
fn same_bytes(dir: &OwnedFd, name: &str, want: &[u8]) -> bool {
    let Ok((file, stat)) = fsx::open_file_at(dir.as_fd(), name) else {
        return false;
    };
    if u64::try_from(stat.st_size).ok() != u64::try_from(want.len()).ok() {
        return false;
    }
    let mut have = Vec::with_capacity(want.len());
    file.take(want.len() as u64 + 1)
        .read_to_end(&mut have)
        .is_ok_and(|_| have == want)
}

/// The target may be replaced (T10-18 (c)): `generations/`, `kernel/usage/`
/// and `kernel/tasks/` are each absent or what a first start leaves (the
/// factory generation alone, current and good, nothing pinned; a ledger
/// without records or snapshot; no task records); `lisa/` holds only what
/// `rescue factory-reset --level lisa` leaves (the tracked paths,
/// `config.env`, `.home/`; F07 §5.3 "lisa/ 为空", the coordinator's ruling
/// on #424); and the schema is not newer than this release. They, `lisa/`
/// and `VERSION` are replaced whole (the old `lisa/` kept until the import
/// is done, and put back by a rollback); the audit log is kept.
///
/// # Errors
/// [`StateError::Target`] for a volume with history,
/// [`StateError::LisaInUse`] for a `lisa/` in use; I/O.
pub fn check_target(lock: &VolumeLock, settings: &TargetSettings) -> Result<Target, StateError> {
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
    check_lisa(lock, store_present, settings)?;
    let has_audit =
        andromeda_runtime::audit::list_segments(&paths.audit_dir()).is_ok_and(|s| !s.is_empty());
    Ok(Target {
        never_started: version.is_none() && !store_present,
        has_audit,
    })
}

/// [`lisa_leftovers`] with the tracked paths: the current generation's
/// (read as the kernel account), none without a store. They are read only
/// when `lisa/` holds more than a reset or a fresh start leaves.
fn check_lisa(
    lock: &VolumeLock,
    store_present: bool,
    settings: &TargetSettings,
) -> Result<(), StateError> {
    let paths = lock.paths();
    let named = lisa_leftovers(paths, None, &[])?;
    if !named.is_empty() {
        return Err(StateError::LisaInUse(named));
    }
    // What P3 writes on every start (the plugin and the system skills),
    // rendered only when its tree is there; with no store, no start ran,
    // and the tree must be absent.
    let p3 = if store_present
        && paths
            .lisa_home()
            .join(andromeda_lisa::layout::ANDROMEDA_PLUGIN)
            .exists()
    {
        // Rendered by another release: said as such (#424 review), not
        // only as a plugin tree in use.
        if let Some(found) = plugin_release(paths)
            && found != settings.andromeda_version
        {
            return Err(other_release(&found, &settings.andromeda_version));
        }
        p3_files(paths, settings)?
    } else {
        Vec::new()
    };
    // What a reset or a fresh start leaves needs no tracked paths; they are
    // read only when something else is there.
    let untracked = lisa_leftovers(paths, Some(&[]), &p3)?;
    if untracked.is_empty() {
        return Ok(());
    }
    let tracked = if store_present {
        let generations = paths.generations_dir();
        let (_, gid) = lock.owner();
        let layout = andromeda_harness::apply::ApplyLayout::of(
            paths,
            andromeda_harness::apply::Groups {
                kernel: gid,
                harness: gid,
            },
        );
        lock.as_owner(|| {
            let store = GenerationStore::open(&generations).map_err(|e| e.to_string())?;
            andromeda_harness::apply::tracked_lisa_paths(&store, &layout).map_err(|e| e.to_string())
        })
        .map_err(|e| StateError::Refused(format!("cannot work as the kernel account: {e}")))?
        .map_err(|e| {
            StateError::Target(format!(
                "cannot tell which of lisa/'s files the current generation tracks: {e}"
            ))
        })?
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
    } else {
        Vec::new()
    };
    let found = lisa_leftovers(paths, Some(&tracked), &p3)?;
    if found.is_empty() {
        Ok(())
    } else {
        Err(StateError::LisaInUse(found))
    }
}

/// What andromedad's start writes into `lisa/` after `prepare_lisa_home`
/// (P3, `DriftGuard::before_lisa` through `andromeda_lisa::p3`), by the
/// same code: `andromeda_lisa::p3_files`, with the inputs the daemon gives
/// P3 (`andromeda_lisa::P3Inputs` from `[approvals] call_ttl_seconds`, as
/// `DriftGuard::new` takes them; the paths; this release). Paths relative
/// to `LISA_HOME`.
fn p3_files(
    paths: &Paths,
    settings: &TargetSettings,
) -> Result<Vec<(String, Vec<u8>)>, StateError> {
    let cannot = |e: &dyn std::fmt::Display| {
        StateError::Target(format!(
            "cannot render what andromedad's start writes into lisa/ ({e}), to compare the target's with it"
        ))
    };
    let inputs = andromeda_lisa::P3Inputs::from_deployment(settings.call_ttl_seconds)
        .map_err(|e| cannot(&e))?;
    andromeda_lisa::p3_files(
        paths,
        inputs.profile,
        inputs.timing,
        &settings.andromeda_version,
    )
    .map_err(|e| cannot(&e))
}

/// The most read of the plugin's manifest.
const PLUGIN_MANIFEST_MAX: u64 = 64 * 1024;

/// The release `lisa/`'s plugin tree was rendered for: its manifest's
/// `version` (`.lisa-plugin/plugin.json`, P3's `@VERSION@`). `None` when
/// that cannot be read as one: the tree is then compared byte for byte, as
/// any other.
fn plugin_release(paths: &Paths) -> Option<String> {
    let home = fsx::open_dir(paths.home()).ok()?;
    let lisa = fsx::open_dir_at(home.as_fd(), "lisa").ok()?;
    let rel = format!("{}/.lisa-plugin", andromeda_lisa::layout::ANDROMEDA_PLUGIN);
    let dir = open_rel(lisa.as_fd(), &rel).ok()?;
    let (file, _) = fsx::open_file_at(dir.as_fd(), "plugin.json").ok()?;
    let mut bytes = Vec::new();
    file.take(PLUGIN_MANIFEST_MAX)
        .read_to_end(&mut bytes)
        .ok()?;
    let manifest: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    manifest.get("version")?.as_str().map(str::to_owned)
}

/// `lisa/` holds the plugin tree another release's start rendered: the
/// volume was upgraded without a reset, and its `lisa/` is not what this
/// release's start leaves.
fn other_release(found: &str, this: &str) -> StateError {
    let found: String = found.chars().take(64).collect();
    StateError::Target(format!(
        "the target's lisa/ holds andromedad's plugin as Andromeda {found:?} rendered it, not this \
         release ({this}): the volume was upgraded without a reset; run `sudo andromeda rescue \
         factory-reset --level lisa` first"
    ))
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
    room_for(&home, paths.home(), &info)?;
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
                planned: Vec::new(),
                failure: None,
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

/// The volume has room for what `EXPORT.json` says the archive holds (its
/// bytes and a margin, and an inode for each file and directory it may
/// hold) before anything is staged; [`unpack`] holds the archive to those
/// counts as it reads.
fn room_for(home: &OwnedFd, path: &Path, info: &ExportInfo) -> Result<(), StateError> {
    let st = rustix::fs::fstatvfs(home).map_err(|e| StateError::io(&path.display())(e.into()))?;
    let free = st.f_bavail.saturating_mul(st.f_frsize);
    let need = info.bytes.saturating_add(SPACE_MARGIN);
    if free < need {
        return Err(StateError::Refused(format!(
            "the volume has {free} bytes free; the archive needs {need} (its {} bytes and a margin)",
            info.bytes
        )));
    }
    // `f_favail`, the free inodes an unprivileged writer may use, as
    // `f_bavail` for the blocks: the import writes as root, but andromedad
    // works the volume as the kernel account afterwards, so the root
    // reserve is not counted on. `f_files` 0 is a filesystem that does not
    // count inodes (btrfs, some network filesystems): nothing to compare.
    let inodes = info.files.saturating_mul(3).saturating_add(EXTRA_DIRS);
    if st.f_files != 0 && st.f_favail < inodes {
        return Err(StateError::Refused(format!(
            "the volume has {} free inodes; the archive may need {inodes}",
            st.f_favail
        )));
    }
    Ok(())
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
    // Held to EXPORT.json's counts as they are read (#424 review), not
    // only once everything is on disk.
    let mut bytes_so_far = 0_u64;
    let mut dirs = 0_u64;
    let max_dirs = info.files.saturating_mul(2).saturating_add(EXTRA_DIRS);
    while let Some(entry) = reader.next_entry().map_err(refused)? {
        let bad = |why: &str| StateError::Verify(format!("the archive's {}: {why}", entry.path));
        let dir = entry.kind == andromeda_pax::Kind::Dir;
        if dir {
            dirs += 1;
            if dirs > max_dirs {
                return Err(StateError::Verify(format!(
                    "the archive holds more than {max_dirs} directories for {} files",
                    info.files
                )));
            }
        } else {
            bytes_so_far = bytes_so_far.saturating_add(entry.size);
            if files.len() as u64 >= info.files || bytes_so_far > info.bytes {
                return Err(StateError::Verify(format!(
                    "the archive holds more than EXPORT.json's {} files of {} bytes",
                    info.files, info.bytes
                )));
            }
        }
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

/// Check, record, then put the import in place (F07 §5.3 steps 3-6).
/// Everything that can be known is checked first (`preflight`): until then
/// nothing is recorded and a refusal leaves the staging to the caller. The
/// journal then says recording, `state.imported` is appended (once: a
/// rerun finds it by the import's id), the journal says placing, and each
/// staged tree replaces the live one. A move that fails undoes every step
/// (`roll_back`): the target is as it was, the rollback is recorded, and
/// the error says so.
///
/// # Errors
/// [`StateError::Target`] for what `preflight` refuses (the staged copy is
/// removed), [`StateError::Audit`] (without
/// `--without-audit`), I/O; a move that failed and was rolled back.
pub fn go_live(
    lock: &VolumeLock,
    accounts: &Accounts,
    staged: Staged,
    options: &ImportOptions,
) -> Result<ImportSummary, StateError> {
    go_live_until(lock, accounts, staged, options, None)
}

/// Where [`go_live`] is cut short, for tests (`fault-injection`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interrupt {
    /// Stop after this many moves, as a crash there would: the journal says
    /// placing, andromedad refuses to start, and [`resume`] finishes it.
    Stop(usize),
    /// Fail at this step after its live tree went aside, as a rename the
    /// checks did not foresee would: every step is undone.
    Fail(usize),
    /// Stop once the journal says recording, before `state.imported`.
    BeforeRecord,
    /// Stop once `state.imported` is written, before the journal says
    /// placing.
    AfterRecord,
    /// Fail at this step as [`Interrupt::Fail`] does, then stop once the
    /// journal says rolling back, before anything is undone (a crash
    /// there): [`resume`] finishes the rollback and records it.
    FailBeforeRollback(usize),
    /// Fail at this step, roll back and record it, then stop before the
    /// staging is removed: [`resume`] removes it without a second record.
    RollbackRecorded(usize),
    /// Fail the sync of the home directory right after the staging is
    /// renamed `….done`, as a disk error there would: the import is in
    /// place, its last step maybe not yet on disk.
    UnsyncedDone,
}

/// [`go_live`] cut short where `at` says (`fault-injection`, tests).
///
/// # Errors
/// As [`go_live`]; [`StateError::Refused`] where it stopped.
#[cfg(feature = "fault-injection")]
pub fn go_live_interrupted(
    lock: &VolumeLock,
    accounts: &Accounts,
    staged: Staged,
    options: &ImportOptions,
    at: Interrupt,
) -> Result<ImportSummary, StateError> {
    go_live_until(lock, accounts, staged, options, Some(at))
}

fn go_live_until(
    lock: &VolumeLock,
    accounts: &Accounts,
    staged: Staged,
    options: &ImportOptions,
    at: Option<Interrupt>,
) -> Result<ImportSummary, StateError> {
    let paths = lock.paths();
    let home = fsx::open_dir(paths.home()).map_err(StateError::io(&paths.home().display()))?;
    let Staged {
        info,
        staging: name,
    } = staged;
    let staging = fsx::open_dir_at(home.as_fd(), &name).map_err(StateError::io(&name))?;
    ensure_audit_dir(&home, accounts)?;
    let mut journal = Journal {
        v: 1,
        export_id: info.export_id,
        phase: JournalPhase::Recording,
        audit_seq: None,
        includes: info.includes.clone(),
        planned: Vec::new(),
        failure: None,
    };
    // A refusal here records nothing, and the staged copy goes.
    journal.planned = match preflight(&home, &staging, &journal) {
        Ok(planned) => planned,
        Err(e) => {
            remove(&home, &name)?;
            return Err(e);
        }
    };
    // The point of no return starts here: from now on a rerun finishes or
    // rolls back, never repeats the record.
    write_journal(&staging, accounts, &journal)?;
    if at == Some(Interrupt::BeforeRecord) {
        return Err(StateError::Refused(
            "stopped before the record (a test)".into(),
        ));
    }
    let audited = match record(lock, accounts, options, &info) {
        Ok(audited) => audited,
        Err(e) => {
            // Written after all (an error after the write): go on.
            let Some(seq) = recorded(lock, info.export_id)? else {
                remove(&home, &name)?;
                return Err(e);
            };
            Audited::Record(seq)
        }
    };
    if at == Some(Interrupt::AfterRecord) {
        return Err(StateError::Refused(
            "stopped after the record (a test)".into(),
        ));
    }
    journal.phase = JournalPhase::Placing;
    journal.audit_seq = match audited {
        Audited::Record(seq) => Some(seq),
        Audited::Unaudited { .. } => None,
    };
    write_journal(&staging, accounts, &journal)?;
    finish(lock, accounts, &home, &name, &journal, at)?;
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

/// `state.imported`, as the kernel account; with `--without-audit` a
/// record that cannot be written goes to `logs/rescue.log`.
fn record(
    lock: &VolumeLock,
    accounts: &Accounts,
    options: &ImportOptions,
    info: &ExportInfo,
) -> Result<Audited, StateError> {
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
    finish_record(lock, accounts, options.without_audit, &data, appended)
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

fn open_rel(root: BorrowedFd<'_>, rel: &str) -> io::Result<OwnedFd> {
    if rel.is_empty() {
        root.try_clone_to_owned()
    } else {
        fsx::open_dir_path(root, rel)
    }
}

/// Everything that can be known before going live (#424 review), so that
/// nothing after the point of no return is refused for it: which steps
/// have something staged (a staged parent that is absent, such as an
/// archive with no `kernel/`, has nothing to move); a workspace the archive
/// replaces is empty; no live tree to move is a mount point (renaming one
/// is EBUSY); and every live directory takes a rename from the staging
/// directory and back (another filesystem or mount is EXDEV), tried with a
/// probe file. Returns the planned steps.
fn preflight(
    home: &OwnedFd,
    staging: &OwnedFd,
    journal: &Journal,
) -> Result<Vec<usize>, StateError> {
    let mut planned = Vec::new();
    let mut parents: Vec<&'static str> = Vec::new();
    for (n, step) in steps(journal).iter().enumerate() {
        let from = match open_rel(staging.as_fd(), step.staged.0) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(StateError::io(&step.staged.0)(e)),
        };
        if fsx::stat_at(from.as_fd(), step.staged.1)
            .map_err(StateError::io(&step.staged.1))?
            .is_none()
        {
            continue;
        }
        let to = open_rel(home.as_fd(), step.live.0).map_err(StateError::io(&step.live.0))?;
        if let Some(stat) =
            fsx::stat_at(to.as_fd(), &step.live.1).map_err(StateError::io(&step.live.1))?
        {
            let shown = if step.live.0.is_empty() {
                step.live.1.clone()
            } else {
                format!("{}/{}", step.live.0, step.live.1)
            };
            if fsx::is_mount_point(to.as_fd(), &step.live.1, &stat)
                .map_err(StateError::io(&shown))?
            {
                return Err(StateError::Target(format!(
                    "the target's {shown} is a mount point, which an import cannot move aside; unmount it, or import into a volume without one"
                )));
            }
            if step.live.1 == "workspace" && fsx::kind(&stat) == FileType::Directory {
                let live = fsx::open_dir_at(to.as_fd(), "workspace")
                    .map_err(StateError::io(&"workspace"))?;
                if !fsx::list(live.as_fd())
                    .map_err(StateError::io(&"workspace"))?
                    .is_empty()
                {
                    return Err(StateError::Target(
                        "the target's workspace is not empty, and the archive includes one".into(),
                    ));
                }
            }
        }
        if !parents.contains(&step.live.0) {
            parents.push(step.live.0);
        }
        planned.push(n);
    }
    for parent in parents {
        let to = open_rel(home.as_fd(), parent).map_err(StateError::io(&parent))?;
        probe(staging, &to).map_err(|e| {
            StateError::Target(format!(
                "a rename from the staging directory into {} fails ({e}): it is on another filesystem or mount; an import cannot go live there",
                if parent.is_empty() { "$ANDROMEDA_HOME" } else { parent }
            ))
        })?;
    }
    Ok(planned)
}

/// Rename a probe file from `staging` into `to` and back.
fn probe(staging: &OwnedFd, to: &OwnedFd) -> io::Result<()> {
    // A probe a crash left behind is ours.
    fsx::remove_tree_at(to.as_fd(), PROBE)?;
    fsx::remove_tree_at(staging.as_fd(), PROBE)?;
    let owner = rustix::fs::fstat(staging)?;
    drop(fsx::create_at(
        staging.as_fd(),
        PROBE,
        0o600,
        (owner.st_uid, owner.st_gid),
    )?);
    fsx::rename_at(staging.as_fd(), PROBE, to.as_fd(), PROBE)?;
    let back = fsx::rename_at(to.as_fd(), PROBE, staging.as_fd(), PROBE);
    fsx::remove_tree_at(staging.as_fd(), PROBE)?;
    back
}

/// Why `place` stopped.
enum Placing {
    /// [`Interrupt::Stop`]: as a crash would (nothing undone).
    Stopped(usize),
    /// A move failed: to be undone.
    Failed(StateError),
    /// Every tree is in place and the staging renamed `….done`, but the
    /// leftovers could not be removed: the import is done, nothing to undo.
    Leftover(String, StateError),
    /// Every tree is in place and the staging renamed `….done`, but the
    /// home directory could not be synced after the rename: the import is
    /// done, nothing to undo, but its last step may not survive a crash.
    Unsynced(StateError),
}

/// [`place`], and on a failed move every step undone and the rollback
/// recorded; the error then says the target is as it was.
fn finish(
    lock: &VolumeLock,
    accounts: &Accounts,
    home: &OwnedFd,
    name: &str,
    journal: &Journal,
    at: Option<Interrupt>,
) -> Result<(), StateError> {
    match place(accounts, home, name, journal, at) {
        Ok(()) => Ok(()),
        Err(Placing::Stopped(n)) => Err(StateError::Refused(format!(
            "stopped after {n} steps (a test)"
        ))),
        Err(Placing::Leftover(done, error)) => Err(leftover(lock, &done, &error)),
        Err(Placing::Unsynced(error)) => Err(unsynced(lock, &error)),
        Err(Placing::Failed(error)) => {
            let staging = fsx::open_dir_at(home.as_fd(), name).map_err(StateError::io(&name))?;
            let mut rolling = journal.clone();
            rolling.phase = JournalPhase::RollingBack;
            rolling.failure = Some(error.to_string());
            write_journal(&staging, accounts, &rolling)?;
            if matches!(at, Some(Interrupt::FailBeforeRollback(_))) {
                return Err(StateError::Refused(
                    "stopped before the rollback (a test)".into(),
                ));
            }
            roll_back(accounts, home, name, &rolling)?;
            let noted = record_rollback(lock, &rolling);
            if matches!(at, Some(Interrupt::RollbackRecorded(_))) {
                return Err(StateError::Refused(
                    "stopped after the rollback's record (a test)".into(),
                ));
            }
            remove(home, name)?;
            Err(StateError::Refused(format!(
                "the import could not be put in place ({error}); every step was undone and the target is as it was{}",
                noted.map_or_else(
                    |e| format!(" (the rollback could not be recorded: {e})"),
                    |()| String::new()
                )
            )))
        }
    }
}

/// `state.imported` again, its `outcome` `rolled_back`, naming the first
/// record's seq and why the move failed (the journal keeps it, so a
/// resumed rollback says it too): the import recorded did not take effect.
fn record_rollback(lock: &VolumeLock, journal: &Journal) -> Result<(), String> {
    let mut data = json!({
        "export_id": journal.export_id,
        "outcome": "rolled_back",
        "imported_seq": journal.audit_seq,
        "error": journal.failure,
    });
    lock.as_owner(|| {
        append(
            lock,
            "state.imported",
            "state import rolled back",
            &mut data,
        )
    })
    .map_err(|e| e.to_string())?
    .map(|_| ())
}

/// Put every planned step in place; each repeats safely after a crash (a
/// staged tree still there has not moved; a live one goes to `old/<n>`
/// first and stays there until the import is done). Then the staging
/// directory is renamed `….done` (andromedad still refuses to start) and
/// removed, the old trees with it.
fn place(
    accounts: &Accounts,
    home: &OwnedFd,
    name: &str,
    journal: &Journal,
    at: Option<Interrupt>,
) -> Result<(), Placing> {
    let failed = Placing::Failed;
    let staging =
        fsx::open_dir_at(home.as_fd(), name).map_err(|e| failed(StateError::io(&name)(e)))?;
    let old = open_or_make(&staging, OLD, 0o700, kernel_owner(accounts)).map_err(failed)?;
    let all = steps(journal);
    for (done, &n) in journal.planned.iter().enumerate() {
        if at == Some(Interrupt::Stop(done)) {
            return Err(Placing::Stopped(done));
        }
        let Some(step) = all.get(n) else {
            return Err(failed(StateError::Refused(format!(
                "the journal plans step {n}, which this import does not have"
            ))));
        };
        let io_at = |what: &str| {
            let what = what.to_owned();
            move |e: io::Error| Placing::Failed(StateError::io(&what)(e))
        };
        let from = open_rel(staging.as_fd(), step.staged.0).map_err(io_at(step.staged.0))?;
        if fsx::stat_at(from.as_fd(), step.staged.1)
            .map_err(io_at(step.staged.1))?
            .is_none()
        {
            // Moved before a crash.
            continue;
        }
        let to = open_rel(home.as_fd(), step.live.0).map_err(io_at(step.live.0))?;
        let aside = n.to_string();
        if fsx::stat_at(to.as_fd(), &step.live.1)
            .map_err(io_at(&step.live.1))?
            .is_some()
        {
            if fsx::stat_at(old.as_fd(), &aside)
                .map_err(io_at(&aside))?
                .is_some()
            {
                return Err(failed(StateError::Refused(format!(
                    "{} and its earlier copy both exist; the journal cannot be followed",
                    step.live.1
                ))));
            }
            fsx::rename_at(to.as_fd(), &step.live.1, old.as_fd(), &aside)
                .map_err(io_at(&step.live.1))?;
        }
        if at == Some(Interrupt::Fail(done))
            || at == Some(Interrupt::FailBeforeRollback(done))
            || at == Some(Interrupt::RollbackRecorded(done))
        {
            return Err(failed(StateError::Refused(format!(
                "a move failed at step {done} (a test)"
            ))));
        }
        fsx::rename_at(from.as_fd(), step.staged.1, to.as_fd(), &step.live.1)
            .map_err(io_at(&step.live.1))?;
        fsx::sync(to.as_fd()).map_err(io_at(&step.live.1))?;
        fsx::sync(from.as_fd()).map_err(io_at(step.staged.1))?;
    }
    let done = format!("{name}{DONE_SUFFIX}");
    fsx::rename_at(home.as_fd(), name, home.as_fd(), &done)
        .map_err(|e| failed(StateError::io(&name)(e)))?;
    // Past the rename the import is done: a sync that fails is said as
    // such (#424 review), never a rollback, and `done` stays for
    // `--resume`; a removal that stops (a mount inside, an I/O error)
    // leaves only leftovers.
    let synced = if at == Some(Interrupt::UnsyncedDone) {
        Err(io::Error::other("a sync failed (a test)"))
    } else {
        fsx::sync(home.as_fd())
    };
    synced.map_err(|e| Placing::Unsynced(StateError::io(&done)(e)))?;
    remove(home, &done).map_err(|e| Placing::Leftover(done.clone(), e))
}

/// The import is in place, but the home directory could not be synced
/// after its staging was renamed `….done`: a crash before the disk catches up
/// can bring the staging back under its old name, which andromedad refuses
/// to start with (`import_pending`). `state import --resume` finishes from
/// either name, and andromedad refuses to start until it has run.
fn unsynced(lock: &VolumeLock, error: &StateError) -> StateError {
    StateError::Unfinished(format!(
        "the import is in place, but {} could not be synced after it ({error}), so its last step \
         may not survive a crash; check the disk, then run `sudo andromeda state import --resume` \
         (it finishes the import from either state; andromedad refuses to start until then)",
        lock.paths().home().display()
    ))
}

/// The import is in place, but `done` (its renamed staging) could not be
/// removed: said as such, with what to do. andromedad refuses to start
/// while it is there; `state import --resume` removes it once the cause is
/// gone.
fn leftover(lock: &VolumeLock, done: &str, error: &StateError) -> StateError {
    StateError::Unfinished(format!(
        "the import is in place, but its leftovers in {} could not be removed ({error}); \
         clear the cause (a mount inside it, for one), then run `sudo andromeda state import --resume`",
        lock.paths().home().join(done).display()
    ))
}

/// Undo every planned step, last first: a tree that was moved in goes back
/// to the staging directory, and the tree that was there comes back from
/// `old/<n>`. Repeats safely after a crash (each step looks at what is
/// where).
fn roll_back(
    accounts: &Accounts,
    home: &OwnedFd,
    name: &str,
    journal: &Journal,
) -> Result<(), StateError> {
    let staging = fsx::open_dir_at(home.as_fd(), name).map_err(StateError::io(&name))?;
    let old = open_or_make(&staging, OLD, 0o700, kernel_owner(accounts))?;
    let all = steps(journal);
    for &n in journal.planned.iter().rev() {
        let Some(step) = all.get(n) else {
            continue;
        };
        let from =
            open_rel(staging.as_fd(), step.staged.0).map_err(StateError::io(&step.staged.0))?;
        let to = open_rel(home.as_fd(), step.live.0).map_err(StateError::io(&step.live.0))?;
        let staged = fsx::stat_at(from.as_fd(), step.staged.1)
            .map_err(StateError::io(&step.staged.1))?
            .is_some();
        let live = fsx::stat_at(to.as_fd(), &step.live.1)
            .map_err(StateError::io(&step.live.1))?
            .is_some();
        if !staged && live {
            fsx::rename_at(to.as_fd(), &step.live.1, from.as_fd(), step.staged.1)
                .map_err(StateError::io(&step.live.1))?;
        }
        let aside = n.to_string();
        if fsx::stat_at(old.as_fd(), &aside)
            .map_err(StateError::io(&aside))?
            .is_some()
        {
            fsx::rename_at(old.as_fd(), &aside, to.as_fd(), &step.live.1)
                .map_err(StateError::io(&step.live.1))?;
        }
        fsx::sync(to.as_fd()).map_err(StateError::io(&step.live.1))?;
        fsx::sync(from.as_fd()).map_err(StateError::io(&step.staged.1))?;
    }
    Ok(())
}

/// Where staging lives, for tests and messages.
#[must_use]
pub fn staging_dir(paths: &Paths, staged: &Staged) -> PathBuf {
    paths.home().join(&staged.staging)
}
