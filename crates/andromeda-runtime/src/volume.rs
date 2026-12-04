//! The state volume's `VERSION`, first initialization, forward-only
//! migrations and their undo (T03 §4.2; F07 §3.6, §4.2, §4.5, §5.2).
//!
//! Startup step 4 (T04 §4.3) calls [`ensure_volume`] while holding
//! `kernel/.lock`. A migration step only *prepares*: it reads the volume and
//! writes the new files under `kernel/migrations/work/<to>/` at their final
//! paths. The framework then writes `backup/<from>/manifest.json`, commits
//! with renames (a replaced or removed live file moves to `backup/<from>/`
//! first) and only then replaces `VERSION`. `VERSION` is therefore always the
//! old or the new value, and a crash at any point resumes on the next start.
//! Audit records are never staged or removed, so undoing a migration cannot
//! break the hash chain. `volume.migrated` is written at startup step 6 from
//! the journal ([`pending_audit`]).

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use andromeda_core::encoding::hex;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

/// The state volume schema of this release.
pub const CURRENT_VOLUME_VERSION: u32 = 1;
/// `manifest.json` format; stable across releases so an older `rescue` can
/// undo a newer release's migration (F07 §5.2).
pub const MANIFEST_FORMAT: u32 = 1;
/// `backup/<from>/` is kept this long after the first successful start.
pub const BACKUP_RETENTION_DAYS: i64 = 7;

/// Directories under `kernel/` this module owns (T03 §4.2), created 0700.
pub const OWNED_DIRS: &[&str] = &[
    "migrations",
    "sessions/open",
    "sessions/closed",
    "audit",
    "tasks",
    "usage/ledger",
];

/// Paths (relative to `$ANDROMEDA_HOME`) a migration may never stage or
/// remove: audit records are never rewritten (F07 §3.6), and the framework's
/// own files.
const PROTECTED: &[&str] = &[
    "VERSION",
    "kernel/.lock",
    "kernel/audit",
    "kernel/migrations",
];

pub struct MigrationCtx<'a> {
    pub home: &'a Path,
    /// `kernel/migrations/work/<to>/`, empty on entry. A file staged at
    /// `work/<rel>` creates or replaces `$ANDROMEDA_HOME/<rel>` on commit.
    pub work: &'a Path,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Prepared {
    /// Live files (relative to `$ANDROMEDA_HOME`) the commit moves into
    /// `backup/<from>/` without a replacement.
    pub remove: Vec<PathBuf>,
}

pub type Prepare = fn(&MigrationCtx<'_>) -> Result<Prepared, String>;

/// One step from `from` to `from + 1`.
pub struct Migration {
    pub from: u32,
    pub name: &'static str,
    /// Paths (relative to `$ANDROMEDA_HOME`) the step reads and rewrites;
    /// their size is the data the space precheck doubles.
    pub touches: &'static [&'static str],
    /// Reads the volume and writes only under `ctx.work`; it may run again.
    pub prepare: Prepare,
}

/// v0.2.0 ships no migration; the first will be 1 → 2.
pub static MIGRATIONS: &[Migration] = &[];

/// Crash points for tests: each stops as if the process died there.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Faults {
    /// After this many renames of a commit or an undo.
    pub crash_after_renames: Option<usize>,
    /// After `VERSION` is written, before the journal records the step.
    pub crash_after_version: bool,
}

pub type Available<'a> = &'a dyn Fn(&Path) -> io::Result<u64>;

pub struct Options<'a> {
    pub migrations: &'a [Migration],
    pub current: u32,
    /// Free bytes on the volume holding the given path.
    pub available: Available<'a>,
    pub faults: Faults,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepReport {
    pub name: String,
    pub from: u32,
    pub to: u32,
    pub ms: u64,
    pub files: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VolumeStatus {
    Initialized {
        version: u32,
    },
    Current {
        version: u32,
    },
    Migrated {
        from: u32,
        to: u32,
        steps: Vec<StepReport>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Prepare,
    Commit,
    DonePendingAudit,
    Undo,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Prepare => "prepare",
            Self::Commit => "commit",
            Self::DonePendingAudit => "done_pending_audit",
            Self::Undo => "undo",
        })
    }
}

/// `kernel/migrations/journal.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    /// The step in progress, or the last one done.
    pub from: u32,
    pub to: u32,
    pub phase: Phase,
    /// `VERSION` when this run of migrations (or undo) began.
    pub started_from: u32,
    /// Steps done and not yet audited.
    pub steps: Vec<StepReport>,
    pub error: Option<String>,
    /// For [`Phase::Undo`]: where the migration's new files go.
    pub undone: Option<String>,
    pub started_at: DateTime<Utc>,
}

impl Journal {
    /// The `data` of the `volume.migrated` audit event (T03 §4.2).
    #[must_use]
    pub fn audit_data(&self) -> serde_json::Value {
        let steps: Vec<_> = self
            .steps
            .iter()
            .map(|s| json!({"name": s.name, "ms": s.ms, "files": s.files}))
            .collect();
        json!({
            "from": self.started_from,
            "to": self.to,
            "steps": steps,
            "backup": format!("kernel/migrations/backup/{}", self.started_from),
        })
    }
}

/// `kernel/migrations/backup/<from>/manifest.json` (F07 §5.2). Unknown fields
/// are accepted so an older `rescue` can read a newer release's manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub format_version: u32,
    pub from: u32,
    pub to: u32,
    pub migration: String,
    pub prepared_at: DateTime<Utc>,
    pub committed_at: Option<DateTime<Utc>>,
    /// The first successful start after the commit; retention counts from it.
    pub first_started_at: Option<DateTime<Utc>>,
    pub created_by: String,
    /// Live files the commit moved into `backup/<from>/`.
    pub moved: Vec<MovedFile>,
    /// Paths the migration created that did not exist before.
    pub created: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MovedFile {
    pub path: String,
    pub sha256: String,
    pub mode: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    pub from: u32,
    pub to: u32,
    /// `kernel/migrations/undone/<to>-<UTC>` per undone step.
    pub undone: Vec<String>,
}

/// Startup step 4 and `rescue restore-backup` failures.
#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    #[error("{} is not a single integer", .0.display())]
    VersionInvalid(PathBuf),
    #[error("{} is missing but kernel/ is not empty; refusing to guess the schema", .0.display())]
    Unversioned(PathBuf),
    #[error(
        "state volume schema {found} is newer than this andromedad supports (up to {supported}); refusing to start so the volume is not damaged"
    )]
    VersionTooNew { found: u32, supported: u32 },
    #[error("migration {from}→{to} needs 2 × {} free; {} available", size(*.needed), size(*.available))]
    InsufficientSpace {
        from: u32,
        to: u32,
        needed: u64,
        available: u64,
    },
    #[error(
        "migration {from}→{to} (\"{name}\") failed in phase {phase}: {error}; {}; details in kernel/migrations/journal.json",
        outcome(*.phase, *.from)
    )]
    Failed {
        from: u32,
        to: u32,
        name: String,
        phase: Phase,
        error: String,
    },
    #[error(
        "an interrupted `rescue restore-backup` ({to}→{from}) is in progress; run it again before starting"
    )]
    UndoInProgress { from: u32, to: u32 },
    #[error("kernel/migrations/journal.json describes {from}→{to} but VERSION is {version}")]
    JournalMismatch { from: u32, to: u32, version: u32 },
    #[error("the migration list does not lead contiguously to schema {current} (entry {index})")]
    Chain { index: usize, current: u32 },
    #[error("migration {from}→{to} is not finished; start the daemon to complete it first")]
    MigrationInProgress { from: u32, to: u32 },
    #[error(
        "no migration can be undone (more than {BACKUP_RETENTION_DAYS} days passed or none happened); use the `state export` made before the upgrade"
    )]
    NothingToUndo,
    #[error("cannot restore schema {target} from schema {version}")]
    BadTarget { target: u32, version: u32 },
    #[error("kernel/migrations/backup/{from}/manifest.json is missing")]
    BackupMissing { from: u32 },
    #[error("backup of {path} cannot be restored: {reason}")]
    BackupMismatch { path: String, reason: String },
    #[error("I/O error on {}: {source}", .path.display())]
    Io { path: PathBuf, source: io::Error },
}

impl MigrationError {
    /// The F07 §3.5 code for startup step 4 (`restore_refused` for undo).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::VersionInvalid(_) => "volume_version_invalid",
            Self::Unversioned(_) => "volume_unversioned",
            Self::VersionTooNew { .. } => "volume_too_new",
            Self::InsufficientSpace { .. } => "insufficient_space",
            Self::Failed { .. }
            | Self::UndoInProgress { .. }
            | Self::JournalMismatch { .. }
            | Self::Chain { .. }
            | Self::Io { .. } => "migration_failed",
            Self::MigrationInProgress { .. }
            | Self::NothingToUndo
            | Self::BadTarget { .. }
            | Self::BackupMissing { .. }
            | Self::BackupMismatch { .. } => "restore_refused",
        }
    }
}

fn size(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB {
        format!("{} MiB", bytes.div_ceil(MIB))
    } else {
        format!("{bytes} bytes")
    }
}

fn outcome(phase: Phase, from: u32) -> String {
    if phase == Phase::Commit {
        format!("VERSION is still {from} and the next start resumes the commit")
    } else {
        format!("the volume is unchanged (VERSION {from})")
    }
}

/// Why a commit or undo stopped.
enum Interrupt {
    /// An injected crash: leave everything as it is.
    Crash,
    Error(String),
}

impl From<String> for Interrupt {
    fn from(error: String) -> Self {
        Self::Error(error)
    }
}

fn io(path: &Path) -> impl FnOnce(io::Error) -> MigrationError + '_ {
    |source| MigrationError::Io {
        path: path.to_owned(),
        source,
    }
}

fn crash(home: &Path) -> MigrationError {
    MigrationError::Io {
        path: home.to_owned(),
        source: io::Error::other("injected crash"),
    }
}

fn describe(path: &Path, error: &io::Error) -> String {
    format!("{}: {error}", path.display())
}

fn kernel(home: &Path) -> PathBuf {
    home.join("kernel")
}

fn migrations_dir(home: &Path) -> PathBuf {
    kernel(home).join("migrations")
}

fn journal_path(home: &Path) -> PathBuf {
    migrations_dir(home).join("journal.json")
}

fn work_dir(home: &Path, to: u32) -> PathBuf {
    migrations_dir(home).join("work").join(to.to_string())
}

fn backup_dir(home: &Path, from: u32) -> PathBuf {
    migrations_dir(home).join("backup").join(from.to_string())
}

fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), MigrationError> {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    let _ = fs::remove_file(&tmp);
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(&tmp).map_err(io(&tmp))?;
    file.write_all(bytes).map_err(io(&tmp))?;
    file.sync_all().map_err(io(&tmp))?;
    fs::rename(&tmp, path).map_err(io(path))?;
    let dir = path.parent().unwrap_or(Path::new("."));
    sync_dir(dir).map_err(io(dir))
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

fn create_parent(path: &Path) -> io::Result<()> {
    path.parent().map_or(Ok(()), create_private_dir)
}

/// Read `VERSION`: `None` when it does not exist.
///
/// # Errors
/// Unreadable, or not a single positive decimal integer with an optional
/// trailing newline.
pub fn read_version(home: &Path) -> Result<Option<u32>, MigrationError> {
    let path = home.join("VERSION");
    let text = match fs::read_to_string(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
            return Err(MigrationError::VersionInvalid(path));
        }
        Err(source) => return Err(MigrationError::Io { path, source }),
        Ok(text) => text,
    };
    let digits = text.strip_suffix('\n').unwrap_or(&text);
    let canonical = !digits.is_empty()
        && !digits.starts_with('0')
        && digits.bytes().all(|b| b.is_ascii_digit());
    match digits.parse::<u32>() {
        Ok(version) if canonical => Ok(Some(version)),
        _ => Err(MigrationError::VersionInvalid(path)),
    }
}

fn write_version(home: &Path, version: u32) -> Result<(), MigrationError> {
    write_atomic(
        &home.join("VERSION"),
        format!("{version}\n").as_bytes(),
        0o644,
    )
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, MigrationError> {
    match fs::read(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(MigrationError::Io {
            path: path.to_owned(),
            source,
        }),
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| MigrationError::Io {
                path: path.to_owned(),
                source: io::Error::other(e),
            }),
    }
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), MigrationError> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| MigrationError::Io {
        path: path.to_owned(),
        source: io::Error::other(e),
    })?;
    bytes.push(b'\n');
    write_atomic(path, &bytes, 0o600)
}

fn read_journal(home: &Path) -> Result<Option<Journal>, MigrationError> {
    read_json(&journal_path(home))
}

fn write_journal(home: &Path, journal: &Journal) -> Result<(), MigrationError> {
    let dir = migrations_dir(home);
    create_private_dir(&dir).map_err(io(&dir))?;
    write_json(&journal_path(home), journal)
}

fn clear_journal(home: &Path) -> Result<(), MigrationError> {
    let path = journal_path(home);
    match fs::remove_file(&path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(MigrationError::Io { path, source: e })
        }
        _ => {
            let dir = migrations_dir(home);
            sync_dir(&dir).map_err(io(&dir))
        }
    }
}

fn manifest_path(backup: &Path) -> PathBuf {
    backup.join("manifest.json")
}

fn read_manifest(backup: &Path) -> Result<Option<Manifest>, MigrationError> {
    read_json(&manifest_path(backup))
}

/// A path relative to `$ANDROMEDA_HOME` in its canonical `/`-joined form, or
/// why a migration may not touch it.
fn allowed(rel: &Path) -> Result<String, String> {
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(part) => parts.push(
                part.to_str()
                    .ok_or_else(|| format!("{} is not UTF-8", rel.display()))?,
            ),
            _ => return Err(format!("{} is not a plain relative path", rel.display())),
        }
    }
    let path = parts.join("/");
    if path.is_empty() {
        return Err("an empty path".to_owned());
    }
    if PROTECTED.iter().any(|p| {
        path == *p
            || path
                .strip_prefix(p)
                .is_some_and(|rest| rest.starts_with('/'))
    }) {
        return Err(format!(
            "{path} is protected; migrations never stage or remove it"
        ));
    }
    Ok(path)
}

/// A manifest path read back from disk.
fn checked(path: &str) -> Result<PathBuf, String> {
    match allowed(Path::new(path)) {
        Ok(canonical) if canonical == path => Ok(PathBuf::from(path)),
        Ok(_) => Err(format!("{path} is not in canonical form")),
        Err(e) => Err(e),
    }
}

fn live_file(path: &Path) -> Result<Option<Metadata>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(describe(path, &e)),
        Ok(meta) if meta.is_file() => Ok(Some(meta)),
        Ok(_) => Err(format!("{} is not a regular file", path.display())),
    }
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(&hasher.finalize()))
}

#[cfg(unix)]
fn mode_string(meta: &Metadata) -> String {
    use std::os::unix::fs::PermissionsExt as _;
    format!("{:04o}", meta.permissions().mode() & 0o7777)
}

#[cfg(not(unix))]
fn mode_string(_: &Metadata) -> String {
    "0600".to_owned()
}

fn walk(dir: &Path, rel: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| describe(dir, &e))?;
    for entry in entries {
        let entry = entry.map_err(|e| describe(dir, &e))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| describe(&path, &e))?;
        let child = rel.join(entry.file_name());
        if meta.is_dir() {
            walk(&path, &child, out)?;
        } else if meta.is_file() {
            out.push(child);
        } else {
            return Err(format!(
                "{} is not a regular file or directory",
                path.display()
            ));
        }
    }
    Ok(())
}

fn tree_size(path: &Path) -> u64 {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::read_dir(path).map_or(0, |entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| tree_size(&e.path()))
                .sum()
        }),
        Ok(meta) if meta.is_file() => meta.len(),
        _ => 0,
    }
}

/// Anything but directories under this module's part of `kernel/`.
fn has_owned_content(home: &Path) -> Result<bool, MigrationError> {
    for top in ["migrations", "sessions", "audit", "tasks", "usage"] {
        let dir = kernel(home).join(top);
        match fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(source) => return Err(MigrationError::Io { path: dir, source }),
            Ok(meta) if !meta.is_dir() => return Ok(true),
            Ok(_) => {
                let mut files = Vec::new();
                if walk(&dir, Path::new(""), &mut files).is_err() || !files.is_empty() {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn check_chain(migrations: &[Migration], current: u32) -> Result<(), MigrationError> {
    let position = |i: usize| u32::try_from(i + 1).ok();
    if let Some(index) = migrations
        .iter()
        .enumerate()
        .position(|(i, m)| Some(m.from) != position(i))
    {
        return Err(MigrationError::Chain { index, current });
    }
    if position(migrations.len()) == Some(current) {
        Ok(())
    } else {
        Err(MigrationError::Chain {
            index: migrations.len(),
            current,
        })
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Renames for a commit or an undo, counting them for [`Faults`] and
/// remembering the directories to sync.
struct Renamer {
    done: usize,
    crash_after: Option<usize>,
    dirs: BTreeSet<PathBuf>,
}

impl Renamer {
    fn new(crash_after: Option<usize>) -> Self {
        Self {
            done: 0,
            crash_after,
            dirs: BTreeSet::new(),
        }
    }

    fn mv(&mut self, from: &Path, to: &Path) -> Result<(), Interrupt> {
        if self.crash_after == Some(self.done) {
            return Err(Interrupt::Crash);
        }
        create_parent(to).map_err(|e| describe(to, &e))?;
        fs::rename(from, to).map_err(|e| describe(from, &e))?;
        self.done += 1;
        for path in [from, to] {
            if let Some(dir) = path.parent() {
                self.dirs.insert(dir.to_owned());
            }
        }
        Ok(())
    }

    fn sync(&mut self) -> Result<(), Interrupt> {
        for dir in std::mem::take(&mut self.dirs) {
            sync_dir(&dir).map_err(|e| describe(&dir, &e))?;
        }
        Ok(())
    }
}

/// Startup step 4 with this release's migrations.
///
/// # Errors
/// See [`MigrationError::code`]. `VERSION` keeps its old value on any error.
pub fn ensure_volume(home: &Path, now: DateTime<Utc>) -> Result<VolumeStatus, MigrationError> {
    let available = |path: &Path| fs4::available_space(path);
    ensure_volume_with(
        home,
        now,
        &Options {
            migrations: MIGRATIONS,
            current: CURRENT_VOLUME_VERSION,
            available: &available,
            faults: Faults::default(),
        },
    )
}

/// [`ensure_volume`] with an explicit migration list, target schema, free
/// space probe and crash points.
///
/// # Errors
/// See [`MigrationError::code`].
pub fn ensure_volume_with(
    home: &Path,
    now: DateTime<Utc>,
    options: &Options<'_>,
) -> Result<VolumeStatus, MigrationError> {
    check_chain(options.migrations, options.current)?;
    let Some(found) = read_version(home)? else {
        return initialize(home, options.current);
    };
    if found > options.current {
        return Err(MigrationError::VersionTooNew {
            found,
            supported: options.current,
        });
    }
    let mut journal = read_journal(home)?;
    if let Some(j) = &journal
        && j.phase == Phase::Undo
    {
        return Err(MigrationError::UndoInProgress {
            from: j.from,
            to: j.to,
        });
    }
    if let Some(j) = journal
        .as_mut()
        .filter(|j| j.phase == Phase::Commit && j.to == found)
    {
        // The crash came after `VERSION` was written and before the journal
        // recorded the step.
        let manifest = read_manifest(&backup_dir(home, j.from))?
            .ok_or(MigrationError::BackupMissing { from: j.from })?;
        finish_step(home, j, &manifest, 0)?;
    }
    if found == options.current {
        return Ok(VolumeStatus::Current { version: found });
    }
    let mut steps = Vec::new();
    for migration in &options.migrations[usize::try_from(found - 1).unwrap_or(usize::MAX)..] {
        let done = run_step(home, now, migration, journal.take(), options)?;
        steps.extend(done.steps.last().cloned());
        journal = Some(done);
    }
    Ok(VolumeStatus::Migrated {
        from: found,
        to: options.current,
        steps,
    })
}

fn initialize(home: &Path, current: u32) -> Result<VolumeStatus, MigrationError> {
    if has_owned_content(home)? {
        return Err(MigrationError::Unversioned(home.join("VERSION")));
    }
    // A crash before `VERSION` leaves only empty directories, which the next
    // start accepts as an unfinished first initialization.
    for dir in OWNED_DIRS {
        let path = kernel(home).join(dir);
        create_private_dir(&path).map_err(io(&path))?;
    }
    let dir = kernel(home);
    sync_dir(&dir).map_err(io(&dir))?;
    write_version(home, current)?;
    Ok(VolumeStatus::Initialized { version: current })
}

fn run_step(
    home: &Path,
    now: DateTime<Utc>,
    migration: &Migration,
    journal: Option<Journal>,
    options: &Options<'_>,
) -> Result<Journal, MigrationError> {
    let (from, to) = (migration.from, migration.from + 1);
    let mut j = match journal {
        Some(j) if j.from == from && j.to == to && j.phase != Phase::DonePendingAudit => j,
        // Carry unaudited earlier steps into this run.
        Some(j) if j.phase == Phase::DonePendingAudit && j.to == from => Journal {
            from,
            to,
            phase: Phase::Prepare,
            error: None,
            undone: None,
            ..j
        },
        Some(j) => {
            return Err(MigrationError::JournalMismatch {
                from: j.from,
                to: j.to,
                version: from,
            });
        }
        None => Journal {
            from,
            to,
            phase: Phase::Prepare,
            started_from: from,
            steps: Vec::new(),
            error: None,
            undone: None,
            started_at: now,
        },
    };
    let work = work_dir(home, to);
    let backup = backup_dir(home, from);
    let started = Instant::now();
    if j.phase == Phase::Prepare {
        precheck(home, migration, options)?;
        j.error = None;
        write_journal(home, &j)?;
        let manifest = prepare_step(home, &work, &backup, migration, now)
            .map_err(|e| fail(home, &mut j, migration, e))?;
        write_json(&manifest_path(&backup), &manifest)?;
        j.phase = Phase::Commit;
        write_journal(home, &j)?;
    }
    let mut manifest = read_manifest(&backup)?.ok_or(MigrationError::BackupMissing { from })?;
    match commit(
        home,
        &work,
        &backup,
        &manifest,
        options.faults.crash_after_renames,
    ) {
        Ok(()) => {}
        Err(Interrupt::Crash) => return Err(crash(home)),
        Err(Interrupt::Error(e)) => return Err(fail(home, &mut j, migration, e)),
    }
    if manifest.committed_at.is_none() {
        manifest.committed_at = Some(now);
        write_json(&manifest_path(&backup), &manifest)?;
    }
    write_version(home, to)?;
    if options.faults.crash_after_version {
        return Err(crash(home));
    }
    finish_step(home, &mut j, &manifest, elapsed_ms(started))?;
    Ok(j)
}

fn precheck(
    home: &Path,
    migration: &Migration,
    options: &Options<'_>,
) -> Result<(), MigrationError> {
    let needed: u64 = migration
        .touches
        .iter()
        .map(|t| tree_size(&home.join(t)))
        .sum();
    let available = (options.available)(home).map_err(io(home))?;
    if available < needed.saturating_mul(2) {
        return Err(MigrationError::InsufficientSpace {
            from: migration.from,
            to: migration.from + 1,
            needed,
            available,
        });
    }
    Ok(())
}

/// Record a failed phase in the journal and keep `VERSION`.
fn fail(home: &Path, j: &mut Journal, migration: &Migration, error: String) -> MigrationError {
    j.error = Some(error.clone());
    // The step's own error matters more than a failure to record it.
    let _ = write_journal(home, j);
    MigrationError::Failed {
        from: j.from,
        to: j.to,
        name: migration.name.to_owned(),
        phase: j.phase,
        error,
    }
}

fn finish_step(
    home: &Path,
    j: &mut Journal,
    manifest: &Manifest,
    ms: u64,
) -> Result<(), MigrationError> {
    j.steps.push(StepReport {
        name: manifest.migration.clone(),
        from: j.from,
        to: j.to,
        ms,
        files: count(manifest.moved.len() + manifest.created.len()),
    });
    j.phase = Phase::DonePendingAudit;
    j.error = None;
    write_journal(home, j)?;
    let _ = fs::remove_dir_all(work_dir(home, j.to));
    Ok(())
}

fn prepare_step(
    home: &Path,
    work: &Path,
    backup: &Path,
    migration: &Migration,
    now: DateTime<Utc>,
) -> Result<Manifest, String> {
    if exists(work) {
        fs::remove_dir_all(work).map_err(|e| describe(work, &e))?;
    }
    create_private_dir(work).map_err(|e| describe(work, &e))?;
    if exists(backup) {
        // Only a manifest from an earlier, uncommitted prepare may be here.
        let stray = fs::read_dir(backup)
            .map_err(|e| describe(backup, &e))?
            .filter_map(Result::ok)
            .any(|e| e.file_name() != "manifest.json");
        if stray {
            return Err(format!("{} already holds files", backup.display()));
        }
        fs::remove_dir_all(backup).map_err(|e| describe(backup, &e))?;
    }
    create_private_dir(backup).map_err(|e| describe(backup, &e))?;
    let prepared = (migration.prepare)(&MigrationCtx { home, work })?;
    plan(home, work, &prepared, migration, now)
}

/// The manifest of a prepared step: what the commit will move and create.
fn plan(
    home: &Path,
    work: &Path,
    prepared: &Prepared,
    migration: &Migration,
    now: DateTime<Utc>,
) -> Result<Manifest, String> {
    let mut staged = Vec::new();
    walk(work, Path::new(""), &mut staged)?;
    staged.sort();
    let mut seen = BTreeSet::new();
    let mut moved = Vec::new();
    let mut created = Vec::new();
    let moved_file = |rel: &Path, path: String, meta: &Metadata| -> Result<MovedFile, String> {
        let live = home.join(rel);
        let sha256 = sha256_file(&live).map_err(|e| describe(&live, &e))?;
        Ok(MovedFile {
            path,
            sha256,
            mode: mode_string(meta),
        })
    };
    for rel in &staged {
        let path = allowed(rel)?;
        seen.insert(path.clone());
        match live_file(&home.join(rel))? {
            Some(meta) => moved.push(moved_file(rel, path, &meta)?),
            None => created.push(path),
        }
    }
    for rel in &prepared.remove {
        let path = allowed(rel)?;
        if !seen.insert(path.clone()) {
            return Err(format!("{path} is both staged and removed"));
        }
        let meta = live_file(&home.join(rel))?.ok_or_else(|| format!("{path} does not exist"))?;
        moved.push(moved_file(rel, path, &meta)?);
    }
    Ok(Manifest {
        format_version: MANIFEST_FORMAT,
        from: migration.from,
        to: migration.from + 1,
        migration: migration.name.to_owned(),
        prepared_at: now,
        committed_at: None,
        first_started_at: None,
        created_by: format!("andromedad {}", env!("CARGO_PKG_VERSION")),
        moved,
        created,
    })
}

/// Idempotent: every rename is skipped once its source is gone, and a live
/// file is moved to the backup only while the backup has no copy.
fn commit(
    home: &Path,
    work: &Path,
    backup: &Path,
    manifest: &Manifest,
    crash_after: Option<usize>,
) -> Result<(), Interrupt> {
    let mut renamer = Renamer::new(crash_after);
    for moved in &manifest.moved {
        let rel = checked(&moved.path)?;
        let (live, saved, staged) = (home.join(&rel), backup.join(&rel), work.join(&rel));
        if !exists(&saved) && exists(&live) {
            renamer.mv(&live, &saved)?;
        }
        if exists(&staged) {
            renamer.mv(&staged, &live)?;
        }
    }
    for path in &manifest.created {
        let rel = checked(path)?;
        let staged = work.join(&rel);
        if exists(&staged) {
            renamer.mv(&staged, &home.join(&rel))?;
        }
    }
    renamer.sync()
}

/// After `volume.migrated` was written (startup step 6): the journal of a
/// finished migration still to be audited. Clear it with
/// [`clear_pending_audit`].
///
/// # Errors
/// The journal cannot be read.
pub fn pending_audit(home: &Path) -> Result<Option<Journal>, MigrationError> {
    Ok(read_journal(home)?.filter(|j| j.phase == Phase::DonePendingAudit))
}

/// Remove the journal once its migration is audited.
///
/// # Errors
/// The journal cannot be removed.
pub fn clear_pending_audit(home: &Path) -> Result<(), MigrationError> {
    if pending_audit(home)?.is_some() {
        clear_journal(home)?;
    }
    Ok(())
}

/// Committed migrations that can still be undone, lowest `from` first.
///
/// # Errors
/// A manifest cannot be read.
pub fn list_backups(home: &Path) -> Result<Vec<Manifest>, MigrationError> {
    let dir = migrations_dir(home).join("backup");
    let entries = match fs::read_dir(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(MigrationError::Io { path: dir, source }),
        Ok(entries) => entries,
    };
    let mut manifests = Vec::new();
    for entry in entries {
        let entry = entry.map_err(io(&dir))?;
        let Some(from) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        if let Some(manifest) = read_manifest(&backup_dir(home, from))?
            && manifest.committed_at.is_some()
        {
            manifests.push(manifest);
        }
    }
    manifests.sort_by_key(|m| m.from);
    Ok(manifests)
}

/// After the first successful start (startup step 14): start the retention
/// clock of new backups and delete those older than
/// [`BACKUP_RETENTION_DAYS`]. Returns the `from` of each deleted backup.
///
/// # Errors
/// A manifest cannot be read or written, or a backup cannot be deleted.
pub fn note_successful_start(home: &Path, now: DateTime<Utc>) -> Result<Vec<u32>, MigrationError> {
    let mut pruned = Vec::new();
    for mut manifest in list_backups(home)? {
        let backup = backup_dir(home, manifest.from);
        match manifest.first_started_at {
            None => {
                manifest.first_started_at = Some(now);
                write_json(&manifest_path(&backup), &manifest)?;
            }
            Some(at) if now - at >= Duration::days(BACKUP_RETENTION_DAYS) => {
                fs::remove_dir_all(&backup).map_err(io(&backup))?;
                pruned.push(manifest.from);
            }
            Some(_) => {}
        }
    }
    Ok(pruned)
}

/// `rescue restore-backup`: undo committed migrations down to schema
/// `target` (F07 §4.5). The caller holds `kernel/.lock` and has audited
/// `rescue.invoked`. Rerunning after an interruption finishes the undo.
///
/// # Errors
/// See [`MigrationError::code`]; validation failures change nothing.
pub fn restore_backup(
    home: &Path,
    target: u32,
    now: DateTime<Utc>,
) -> Result<Restored, MigrationError> {
    restore_backup_with(home, target, now, Faults::default())
}

/// [`restore_backup`] with crash points.
///
/// # Errors
/// See [`restore_backup`].
pub fn restore_backup_with(
    home: &Path,
    target: u32,
    now: DateTime<Utc>,
    faults: Faults,
) -> Result<Restored, MigrationError> {
    let mut version =
        read_version(home)?.ok_or_else(|| MigrationError::Unversioned(home.join("VERSION")))?;
    let mut journal = read_journal(home)?;
    let start = match &journal {
        Some(j) if matches!(j.phase, Phase::Prepare | Phase::Commit) => {
            return Err(MigrationError::MigrationInProgress {
                from: j.from,
                to: j.to,
            });
        }
        Some(j) if j.phase == Phase::Undo => j.started_from,
        _ => version,
    };
    if let Some(j) = journal.take_if(|j| j.phase == Phase::Undo && j.from == version) {
        // The crash came after `VERSION` was lowered: only cleanup is left.
        let backup = backup_dir(home, j.from);
        if exists(&backup) {
            fs::remove_dir_all(&backup).map_err(io(&backup))?;
        }
        clear_journal(home)?;
        version = j.from;
        if target == version {
            return Ok(Restored {
                from: start,
                to: version,
                undone: j.undone.into_iter().collect(),
            });
        }
    }
    if target == 0 || target >= version {
        return Err(MigrationError::BadTarget { target, version });
    }
    let plans = validate_restore(home, target, version, journal.as_ref())?;
    let mut renamer = Renamer::new(faults.crash_after_renames);
    let mut undone = Vec::new();
    for manifest in plans {
        let j = match journal.take() {
            Some(j) if j.phase == Phase::Undo && j.to == manifest.to => j,
            _ => Journal {
                from: manifest.from,
                to: manifest.to,
                phase: Phase::Undo,
                started_from: start,
                steps: Vec::new(),
                error: None,
                undone: Some(format!(
                    "kernel/migrations/undone/{}-{}",
                    manifest.to,
                    now.format("%Y%m%dT%H%M%SZ")
                )),
                started_at: now,
            },
        };
        write_journal(home, &j)?;
        let undone_rel = j.undone.clone().unwrap_or_default();
        let undone_dir = undone_path(home, &undone_rel)?;
        match undo_step(home, &undone_dir, &manifest, &mut renamer) {
            Ok(()) => {}
            Err(Interrupt::Crash) => return Err(crash(home)),
            Err(Interrupt::Error(error)) => {
                return Err(MigrationError::Io {
                    path: undone_dir,
                    source: io::Error::other(error),
                });
            }
        }
        write_version(home, manifest.from)?;
        if faults.crash_after_version {
            return Err(crash(home));
        }
        let backup = backup_dir(home, manifest.from);
        fs::remove_dir_all(&backup).map_err(io(&backup))?;
        undone.push(undone_rel);
    }
    clear_journal(home)?;
    Ok(Restored {
        from: start,
        to: target,
        undone,
    })
}

/// `kernel/migrations/undone/<name>`, as read back from the journal.
fn undone_path(home: &Path, rel: &str) -> Result<PathBuf, MigrationError> {
    let name = rel
        .strip_prefix("kernel/migrations/undone/")
        .unwrap_or_default();
    let plain = Path::new(name).components().count() == 1
        && matches!(
            Path::new(name).components().next(),
            Some(Component::Normal(_))
        );
    if plain && !name.contains('/') {
        Ok(home.join(rel))
    } else {
        Err(MigrationError::BackupMismatch {
            path: "kernel/migrations/journal.json".to_owned(),
            reason: format!("undone directory {rel:?} is not under kernel/migrations/undone/"),
        })
    }
}

/// Check every step from `version` down to `target` before changing anything.
fn validate_restore(
    home: &Path,
    target: u32,
    version: u32,
    journal: Option<&Journal>,
) -> Result<Vec<Manifest>, MigrationError> {
    let mut plans = Vec::new();
    for to in ((target + 1)..=version).rev() {
        let from = to - 1;
        let backup = backup_dir(home, from);
        let Some(manifest) = read_manifest(&backup)? else {
            return Err(if list_backups(home)?.is_empty() {
                MigrationError::NothingToUndo
            } else {
                MigrationError::BackupMissing { from }
            });
        };
        let mismatch = |path: &str, reason: &str| MigrationError::BackupMismatch {
            path: path.to_owned(),
            reason: reason.to_owned(),
        };
        let manifest_name = format!("kernel/migrations/backup/{from}/manifest.json");
        if manifest.format_version != MANIFEST_FORMAT {
            return Err(mismatch(&manifest_name, "unsupported format_version"));
        }
        if manifest.from != from || manifest.to != to || manifest.committed_at.is_none() {
            return Err(mismatch(
                &manifest_name,
                "not a committed migration for this schema",
            ));
        }
        let resuming = journal.is_some_and(|j| j.phase == Phase::Undo && j.to == to);
        for moved in &manifest.moved {
            let rel = checked(&moved.path).map_err(|e| mismatch(&moved.path, &e))?;
            let saved = backup.join(&rel);
            let candidate = if exists(&saved) {
                saved
            } else if resuming {
                home.join(&rel)
            } else {
                return Err(mismatch(&moved.path, "missing from the backup"));
            };
            let sha256 = sha256_file(&candidate).map_err(io(&candidate))?;
            if sha256 != moved.sha256 {
                return Err(mismatch(&moved.path, "sha256 differs from the manifest"));
            }
        }
        for path in &manifest.created {
            checked(path).map_err(|e| mismatch(path, &e))?;
        }
        plans.push(manifest);
    }
    Ok(plans)
}

fn undo_step(
    home: &Path,
    undone: &Path,
    manifest: &Manifest,
    renamer: &mut Renamer,
) -> Result<(), Interrupt> {
    let backup = backup_dir(home, manifest.from);
    for path in &manifest.created {
        let rel = checked(path)?;
        let live = home.join(&rel);
        if exists(&live) {
            renamer.mv(&live, &undone.join(&rel))?;
        }
    }
    for moved in &manifest.moved {
        let rel = checked(&moved.path)?;
        let (live, saved) = (home.join(&rel), backup.join(&rel));
        if exists(&saved) {
            if exists(&live) {
                renamer.mv(&live, &undone.join(&rel))?;
            }
            renamer.mv(&saved, &live)?;
        }
    }
    renamer.sync()
}
