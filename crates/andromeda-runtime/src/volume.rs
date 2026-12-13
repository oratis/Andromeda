//! The state volume's `VERSION`, first initialization, forward-only
//! migrations and their undo (T03 §4.2; F07 §3.6, §4.2, §4.5, §5.2).
//!
//! Startup step 4 (T04 §4.3) calls [`ensure_volume`] while holding
//! `kernel/.lock`. A migration step only *prepares*: it reads the volume and
//! writes the new files under `kernel/migrations/work/<to>/` at their final
//! paths. The framework then writes `backup/<from>/manifest.json`, commits
//! with renames (a replaced or removed live file moves to `backup/<from>/`
//! first, after its hash is checked against the manifest) and only then
//! replaces `VERSION`. `VERSION` is therefore always the old or the new
//! value, and a crash at any point resumes on the next start of the same or
//! a newer release. An older release refuses a volume whose commit it cannot
//! finish; `rescue restore-backup` undoes it instead.
//!
//! Migrations only touch `kernel/`, never audit records, `VERSION` or the
//! framework's own files, and every directory on the way to a file must be a
//! real directory, not a symbolic link. `volume.migrated` is written at
//! startup step 6 from the journal ([`pending_audit`]).

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use andromeda_core::Paths;
use andromeda_core::encoding::hex;
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

/// The state volume schema of this release.
pub const CURRENT_VOLUME_VERSION: u32 = 1;
/// `manifest.json` format; stable across releases so an older `rescue` can
/// undo a newer release's migration (F07 §5.2).
pub const MANIFEST_FORMAT: u32 = 1;
/// `backup/<from>/` and `undone/` entries are kept this long after the
/// first successful start.
pub const BACKUP_RETENTION_DAYS: i64 = 7;

pub struct MigrationCtx<'a> {
    pub home: &'a Path,
    /// `kernel/migrations/work/<to>/`, empty on entry. A file staged at
    /// `work/<rel>` creates or replaces `$ANDROMEDA_HOME/<rel>` on commit;
    /// `<rel>` must lie in `kernel/`.
    pub work: &'a Path,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Prepared {
    /// Live files (relative to `$ANDROMEDA_HOME`, in `kernel/`) the commit
    /// moves into `backup/<from>/` without a replacement.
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

pub type Available<'a> = &'a dyn Fn(&Path) -> io::Result<u64>;

#[cfg(feature = "fault-injection")]
pub use self::injection::{Faults, Options};
#[cfg(not(feature = "fault-injection"))]
use self::injection::{Faults, Options};

/// What a start runs with. Public, with [`ensure_volume_with`] and
/// [`restore_backup_with`], only under the `fault-injection` feature (T03
/// §6): a production build always runs this release's migrations with no
/// crash point set.
mod injection {
    use super::{Available, Migration};

    /// Crash points for tests: each stops as if the process died there,
    /// leaving every file as it is (§6 M1–M4).
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    #[allow(clippy::struct_excessive_bools, clippy::struct_field_names)] // a flag per point
    pub struct Faults {
        /// After this many renames of a commit or an undo (M2).
        pub crash_after_renames: Option<usize>,
        /// After the commit and its manifest, before `VERSION` is written (M3).
        pub crash_before_version: bool,
        /// After `VERSION` is written, before the journal records the step (M4).
        pub crash_after_version: bool,
        /// After `prepare` staged its files, before the manifest is written (M1).
        pub crash_in_prepare: bool,
        /// While the first manifest is written: its temporary file exists (M1).
        pub crash_writing_manifest: bool,
    }

    pub struct Options<'a> {
        pub migrations: &'a [Migration],
        pub current: u32,
        /// Free bytes on the volume holding the given path.
        pub available: Available<'a>,
        pub faults: Faults,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// A journal phase. `Unknown` is a phase a newer release wrote; this
/// release then refuses to guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Prepare,
    Commit,
    DonePendingAudit,
    Undo,
    #[serde(other)]
    Unknown,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Prepare => "prepare",
            Self::Commit => "commit",
            Self::DonePendingAudit => "done_pending_audit",
            Self::Undo => "undo",
            Self::Unknown => "unknown",
        })
    }
}

/// `kernel/migrations/journal.json`. Read leniently (unknown fields are
/// ignored) so an older `rescue` can read a newer release's journal; the
/// format is frozen by a golden test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Journal {
    /// The step in progress, or the last one done.
    pub from: u32,
    pub to: u32,
    pub phase: Phase,
    /// `VERSION` when this run of migrations (or undo) began.
    pub started_from: u32,
    /// Steps done and not yet audited.
    #[serde(default)]
    pub steps: Vec<StepReport>,
    #[serde(default)]
    pub error: Option<String>,
    /// For [`Phase::Undo`]: where the migration's new files go.
    #[serde(default)]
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
    /// Live files the commit moves into `backup/<from>/`.
    pub moved: Vec<MovedFile>,
    /// Paths the migration creates that did not exist before.
    pub created: Vec<String>,
    /// Directories the commit creates for them, parents first; undo removes
    /// them again when empty.
    #[serde(default)]
    pub created_dirs: Vec<String>,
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
        "migration {from}→{to} stopped in the middle of its commit; start the release that began it to finish it, or run `rescue restore-backup` to undo it"
    )]
    CommitUnfinished { from: u32, to: u32 },
    #[error(
        "an interrupted `rescue restore-backup` ({to}→{from}) is in progress; run it again before starting"
    )]
    UndoInProgress { from: u32, to: u32 },
    #[error("kernel/migrations/journal.json is in a phase this release does not know")]
    JournalUnknown,
    #[error("kernel/migrations/journal.json describes {from}→{to} but VERSION is {version}")]
    JournalMismatch { from: u32, to: u32, version: u32 },
    #[error(
        "kernel/migrations/backup/{from}/manifest.json is missing for the migration in progress"
    )]
    ManifestMissing { from: u32 },
    #[error("the migration list does not lead contiguously to schema {current} (entry {index})")]
    Chain { index: usize, current: u32 },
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
    #[error(
        "{} holds an import in progress or interrupted; run `sudo andromeda state import --resume` to finish or roll it back",
        .0.display()
    )]
    ImportPending(PathBuf),
    #[error("I/O error on {}: {source}", .path.display())]
    Io { path: PathBuf, source: io::Error },
}

impl MigrationError {
    /// The F07 §3.5 code for startup step 4, or `restore_refused` for a
    /// refused `rescue restore-backup` (F07 §4.5).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::VersionInvalid(_) => "volume_version_invalid",
            Self::Unversioned(_) => "volume_unversioned",
            Self::VersionTooNew { .. } => "volume_too_new",
            Self::ImportPending(_) => "import_pending",
            Self::InsufficientSpace { .. } => "insufficient_space",
            Self::Failed { .. }
            | Self::CommitUnfinished { .. }
            | Self::UndoInProgress { .. }
            | Self::JournalUnknown
            | Self::JournalMismatch { .. }
            | Self::ManifestMissing { .. }
            | Self::Chain { .. }
            | Self::Io { .. } => "migration_failed",
            Self::NothingToUndo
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
        format!(
            "VERSION is still {from}; start this release again to finish the commit, or undo it with `rescue restore-backup`"
        )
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

fn crash(path: &Path) -> MigrationError {
    MigrationError::Io {
        path: path.to_owned(),
        source: io::Error::other("injected crash"),
    }
}

fn describe(path: &Path, error: &io::Error) -> String {
    format!("{}: {error}", path.display())
}

fn rel_string(rel: &Path) -> String {
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// The part of the layout (00 §3, [`Paths`]) this module touches.
struct Layout {
    home: PathBuf,
    version: PathBuf,
    kernel: PathBuf,
    migrations: PathBuf,
    /// Directories created at first start (T03 §4.2).
    owned: Vec<PathBuf>,
    /// Whatever lies under these means the volume was in use.
    tops: Vec<PathBuf>,
    /// Relative to `$ANDROMEDA_HOME`: the only tree a migration may change…
    kernel_rel: String,
    /// …except these.
    protected: Vec<String>,
}

impl Layout {
    fn new(paths: &Paths) -> Self {
        let home = paths.home().to_owned();
        let rel = |p: PathBuf| rel_string(p.strip_prefix(&home).unwrap_or(&p));
        Self {
            version: paths.version_file(),
            kernel: paths.kernel_dir(),
            migrations: paths.migrations_dir(),
            owned: vec![
                paths.migrations_dir(),
                paths.open_sessions(),
                paths.closed_sessions(),
                paths.audit_dir(),
                paths.tasks_dir(),
                paths.usage_dir().join("ledger"),
            ],
            tops: vec![
                paths.migrations_dir(),
                paths.sessions_dir(),
                paths.audit_dir(),
                paths.tasks_dir(),
                paths.usage_dir(),
            ],
            kernel_rel: rel(paths.kernel_dir()),
            protected: vec![
                rel(paths.version_file()),
                rel(paths.kernel_lock()),
                rel(paths.audit_dir()),
                rel(paths.migrations_dir()),
            ],
            home,
        }
    }

    fn journal(&self) -> PathBuf {
        self.migrations.join("journal.json")
    }

    fn work(&self, to: u32) -> PathBuf {
        self.migrations.join("work").join(to.to_string())
    }

    fn backup(&self, from: u32) -> PathBuf {
        self.migrations.join("backup").join(from.to_string())
    }

    fn undone_root(&self) -> PathBuf {
        self.migrations.join("undone")
    }

    /// `base/rel` after checking that every directory from `$ANDROMEDA_HOME`
    /// down to its parent is a real directory (or does not exist yet).
    fn real(&self, base: &Path, rel: &Path) -> Result<PathBuf, String> {
        let full = base.join(rel);
        let inside = full
            .strip_prefix(&self.home)
            .map_err(|_| format!("{} is outside the volume", full.display()))?;
        let mut at = self.home.clone();
        for component in inside.parent().into_iter().flat_map(Path::components) {
            at.push(component);
            match fs::symlink_metadata(&at) {
                Ok(meta) if meta.file_type().is_dir() => {}
                Ok(_) => return Err(format!("{} is not a real directory", at.display())),
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => return Err(describe(&at, &e)),
            }
        }
        Ok(full)
    }

    /// A path relative to `$ANDROMEDA_HOME` in its canonical `/`-joined
    /// form, or why a migration may not touch it.
    fn allowed(&self, rel: &Path) -> Result<String, String> {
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
        let under = |root: &str| {
            path.strip_prefix(root)
                .is_some_and(|rest| rest.starts_with('/'))
        };
        if !under(&self.kernel_rel) {
            return Err(format!(
                "{path} is outside {}/; migrations change only {}/",
                self.kernel_rel, self.kernel_rel
            ));
        }
        if self.protected.iter().any(|p| path == *p || under(p)) {
            return Err(format!(
                "{path} is protected; migrations never stage or remove it"
            ));
        }
        Ok(path)
    }

    /// A manifest path read back from disk.
    fn checked(&self, path: &str) -> Result<PathBuf, String> {
        match self.allowed(Path::new(path)) {
            Ok(canonical) if canonical == path => Ok(PathBuf::from(path)),
            Ok(_) => Err(format!("{path} is not in canonical form")),
            Err(e) => Err(e),
        }
    }
}

fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) -> io::Result<()> {
    Ok(())
}

/// Create `path` and any missing parents with `mode` (not reduced by the
/// umask), syncing each parent that gained an entry. An existing component
/// must be a real directory.
fn create_dirs(path: &Path, mode: u32) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => return Ok(()),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} is not a real directory", path.display()),
            ));
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        Err(_) => {}
    }
    let parent = path.parent().unwrap_or(Path::new("/"));
    create_dirs(parent, mode)?;
    match fs::create_dir(path) {
        Ok(()) => {
            set_mode(path, mode)?;
            sync_dir(parent)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => create_dirs(path, mode),
        Err(e) => Err(e),
    }
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), MigrationError> {
    let tmp = tmp_of(path);
    let _ = fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)
        .map_err(io(&tmp))?;
    // Explicitly: the daemon runs with umask 0077 (T04 §4.2).
    set_mode(&tmp, mode).map_err(io(&tmp))?;
    file.write_all(bytes).map_err(io(&tmp))?;
    file.sync_all().map_err(io(&tmp))?;
    fs::rename(&tmp, path).map_err(io(path))?;
    let dir = path.parent().unwrap_or(Path::new("."));
    sync_dir(dir).map_err(io(dir))
}

fn tmp_of(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".tmp");
    path.with_file_name(name)
}

/// Read `VERSION`: `None` when it does not exist.
///
/// # Errors
/// Unreadable, not a regular file, or not a single positive decimal integer
/// with an optional trailing newline.
pub fn read_version(paths: &Paths) -> Result<Option<u32>, MigrationError> {
    let path = paths.version_file();
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(MigrationError::Io { path, source }),
        Ok(meta) if !meta.is_file() => return Err(MigrationError::VersionInvalid(path)),
        Ok(_) => {}
    }
    let text = match fs::read_to_string(&path) {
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

fn write_version(layout: &Layout, version: u32) -> Result<(), MigrationError> {
    write_atomic(&layout.version, format!("{version}\n").as_bytes(), 0o644)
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

fn read_journal(layout: &Layout) -> Result<Option<Journal>, MigrationError> {
    read_json(&layout.journal())
}

fn write_journal(layout: &Layout, journal: &Journal) -> Result<(), MigrationError> {
    create_dirs(&layout.migrations, 0o700).map_err(io(&layout.migrations))?;
    write_json(&layout.journal(), journal)
}

fn clear_journal(layout: &Layout) -> Result<(), MigrationError> {
    let path = layout.journal();
    match fs::remove_file(&path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(MigrationError::Io { path, source: e })
        }
        _ => sync_dir(&layout.migrations).map_err(io(&layout.migrations)),
    }
}

fn manifest_path(backup: &Path) -> PathBuf {
    backup.join("manifest.json")
}

fn read_manifest(backup: &Path) -> Result<Option<Manifest>, MigrationError> {
    read_json(&manifest_path(backup))
}

fn remove_tree(path: &Path) -> Result<(), MigrationError> {
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(MigrationError::Io {
            path: path.to_owned(),
            source: e,
        }),
        _ => match path.parent() {
            Some(parent) if exists(parent) => sync_dir(parent).map_err(io(parent)),
            _ => Ok(()),
        },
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

/// The sha256 of a regular file (never through a symbolic link).
fn sha256_file(path: &Path) -> Result<String, String> {
    if live_file(path)?.is_none() {
        return Err(format!("{} does not exist", path.display()));
    }
    let mut file = File::open(path).map_err(|e| describe(path, &e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| describe(path, &e))?;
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
fn has_owned_content(layout: &Layout) -> Result<bool, MigrationError> {
    for dir in &layout.tops {
        match fs::symlink_metadata(dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(MigrationError::Io {
                    path: dir.clone(),
                    source,
                });
            }
            Ok(meta) if !meta.is_dir() => return Ok(true),
            Ok(_) => {
                let mut files = Vec::new();
                if walk(dir, Path::new(""), &mut files).is_err() || !files.is_empty() {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn ensure_owned_dirs(layout: &Layout) -> Result<(), MigrationError> {
    for dir in &layout.owned {
        create_dirs(dir, 0o700).map_err(io(dir))?;
    }
    Ok(())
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
        if let Some(parent) = to.parent() {
            create_dirs(parent, 0o700).map_err(|e| describe(parent, &e))?;
        }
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
            if exists(&dir) {
                sync_dir(&dir).map_err(|e| describe(&dir, &e))?;
            }
        }
        Ok(())
    }
}

/// Startup step 4 with this release's migrations.
///
/// # Errors
/// See [`MigrationError::code`]. `VERSION` keeps its old value on any error.
pub fn ensure_volume(paths: &Paths, now: DateTime<Utc>) -> Result<VolumeStatus, MigrationError> {
    let available = |path: &Path| fs4::available_space(path);
    ensure(
        paths,
        now,
        &Options {
            migrations: MIGRATIONS,
            current: CURRENT_VOLUME_VERSION,
            available: &available,
            faults: Faults::default(),
        },
    )
}

/// The prefix of `state import`'s staging directory in `$ANDROMEDA_HOME`
/// (`.import-<export_id>`, F07 §5.3, T10-18). It holds the import's
/// journal; while one exists andromedad does not start (startup step 4,
/// `import_pending`).
pub const IMPORT_STAGING_PREFIX: &str = ".import-";

/// The staging directory of an import in progress or interrupted, if any.
///
/// # Errors
/// `$ANDROMEDA_HOME` cannot be listed.
pub fn import_pending(paths: &Paths) -> Result<Option<PathBuf>, MigrationError> {
    let home = paths.home();
    let entries = match fs::read_dir(home) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(MigrationError::Io {
                path: home.to_owned(),
                source,
            });
        }
    };
    for entry in entries {
        let entry = entry.map_err(|source| MigrationError::Io {
            path: home.to_owned(),
            source,
        })?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(IMPORT_STAGING_PREFIX))
        {
            return Ok(Some(entry.path()));
        }
    }
    Ok(None)
}

/// [`ensure_volume`] with an explicit migration list, target schema, free
/// space probe and crash points (`fault-injection` only).
///
/// # Errors
/// See [`MigrationError::code`].
#[cfg(feature = "fault-injection")]
pub fn ensure_volume_with(
    paths: &Paths,
    now: DateTime<Utc>,
    options: &Options<'_>,
) -> Result<VolumeStatus, MigrationError> {
    ensure(paths, now, options)
}

fn ensure(
    paths: &Paths,
    now: DateTime<Utc>,
    options: &Options<'_>,
) -> Result<VolumeStatus, MigrationError> {
    check_chain(options.migrations, options.current)?;
    if let Some(staging) = import_pending(paths)? {
        return Err(MigrationError::ImportPending(staging));
    }
    let layout = Layout::new(paths);
    let Some(found) = read_version(paths)? else {
        return initialize(&layout, options.current);
    };
    if found > options.current {
        return Err(MigrationError::VersionTooNew {
            found,
            supported: options.current,
        });
    }
    let mut journal = read_journal(&layout)?;
    match &journal {
        Some(j) if j.phase == Phase::Unknown => return Err(MigrationError::JournalUnknown),
        Some(j) if j.phase == Phase::Undo => {
            return Err(MigrationError::UndoInProgress {
                from: j.from,
                to: j.to,
            });
        }
        // Part of the volume may already be in the newer format: a release
        // that does not know that migration must not run on it.
        Some(j) if j.phase == Phase::Commit && j.from == found && j.to > options.current => {
            return Err(MigrationError::CommitUnfinished {
                from: j.from,
                to: j.to,
            });
        }
        _ => {}
    }
    ensure_owned_dirs(&layout)?;
    if let Some(j) = journal
        .as_mut()
        .filter(|j| j.phase == Phase::Commit && j.to == found)
    {
        // The crash came after `VERSION` was written and before the journal
        // recorded the step.
        let manifest = read_manifest(&layout.backup(j.from))?
            .ok_or(MigrationError::ManifestMissing { from: j.from })?;
        finish_step(&layout, j, &manifest, 0)?;
    }
    if found == options.current {
        return Ok(VolumeStatus::Current { version: found });
    }
    let mut steps = Vec::new();
    for migration in &options.migrations[usize::try_from(found - 1).unwrap_or(usize::MAX)..] {
        let done = run_step(&layout, now, migration, journal.take(), options)?;
        steps.extend(done.steps.last().cloned());
        journal = Some(done);
    }
    Ok(VolumeStatus::Migrated {
        from: found,
        to: options.current,
        steps,
    })
}

fn initialize(layout: &Layout, current: u32) -> Result<VolumeStatus, MigrationError> {
    if has_owned_content(layout)? {
        return Err(MigrationError::Unversioned(layout.version.clone()));
    }
    // 00 §3.3: the volume root is 0755, kernel/ and below 0700. A crash
    // before `VERSION` leaves only empty directories, which the next start
    // accepts as an unfinished first initialization.
    create_dirs(&layout.home, 0o755).map_err(io(&layout.home))?;
    create_dirs(&layout.kernel, 0o700).map_err(io(&layout.kernel))?;
    ensure_owned_dirs(layout)?;
    write_version(layout, current)?;
    Ok(VolumeStatus::Initialized { version: current })
}

fn run_step(
    layout: &Layout,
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
    let work = layout.work(to);
    let backup = layout.backup(from);
    let started = Instant::now();
    if j.phase == Phase::Prepare {
        precheck(layout, migration, options)?;
        j.error = None;
        write_journal(layout, &j)?;
        let manifest = prepare_step(layout, &work, &backup, migration, now)
            .map_err(|e| fail(layout, &mut j, migration, e))?;
        if options.faults.crash_in_prepare {
            return Err(crash(&work));
        }
        if options.faults.crash_writing_manifest {
            let path = tmp_of(&manifest_path(&backup));
            fs::write(&path, b"{\"format_version\":1,").map_err(io(&path))?;
            return Err(crash(&path));
        }
        write_json(&manifest_path(&backup), &manifest)?;
        j.phase = Phase::Commit;
        write_journal(layout, &j)?;
    }
    let mut manifest = read_manifest(&backup)?.ok_or(MigrationError::ManifestMissing { from })?;
    match commit(
        layout,
        &work,
        &backup,
        &manifest,
        options.faults.crash_after_renames,
    ) {
        Ok(()) => {}
        Err(Interrupt::Crash) => return Err(crash(&work)),
        Err(Interrupt::Error(e)) => return Err(fail(layout, &mut j, migration, e)),
    }
    if manifest.committed_at.is_none() {
        manifest.committed_at = Some(now);
        write_json(&manifest_path(&backup), &manifest)?;
    }
    if options.faults.crash_before_version {
        return Err(crash(&layout.version));
    }
    write_version(layout, to)?;
    if options.faults.crash_after_version {
        return Err(crash(&layout.version));
    }
    finish_step(layout, &mut j, &manifest, elapsed_ms(started))?;
    Ok(j)
}

fn precheck(
    layout: &Layout,
    migration: &Migration,
    options: &Options<'_>,
) -> Result<(), MigrationError> {
    let needed: u64 = migration
        .touches
        .iter()
        .map(|t| tree_size(&layout.home.join(t)))
        .sum();
    let available = (options.available)(&layout.home).map_err(io(&layout.home))?;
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
fn fail(layout: &Layout, j: &mut Journal, migration: &Migration, error: String) -> MigrationError {
    j.error = Some(error.clone());
    // The step's own error matters more than a failure to record it.
    let _ = write_journal(layout, j);
    MigrationError::Failed {
        from: j.from,
        to: j.to,
        name: migration.name.to_owned(),
        phase: j.phase,
        error,
    }
}

fn finish_step(
    layout: &Layout,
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
    write_journal(layout, j)?;
    remove_tree(&layout.work(j.to))
}

fn prepare_step(
    layout: &Layout,
    work: &Path,
    backup: &Path,
    migration: &Migration,
    now: DateTime<Utc>,
) -> Result<Manifest, String> {
    if exists(work) {
        fs::remove_dir_all(work).map_err(|e| describe(work, &e))?;
    }
    create_dirs(work, 0o700).map_err(|e| describe(work, &e))?;
    if exists(backup) {
        // Only the manifest of an earlier prepare that did not reach the
        // commit may be here, possibly as its temporary file.
        let stray = fs::read_dir(backup)
            .map_err(|e| describe(backup, &e))?
            .filter_map(Result::ok)
            .any(|e| e.file_name() != "manifest.json" && e.file_name() != "manifest.json.tmp");
        if stray {
            return Err(format!("{} already holds files", backup.display()));
        }
        fs::remove_dir_all(backup).map_err(|e| describe(backup, &e))?;
    }
    create_dirs(backup, 0o700).map_err(|e| describe(backup, &e))?;
    let prepared = (migration.prepare)(&MigrationCtx {
        home: &layout.home,
        work,
    })?;
    plan(layout, work, &prepared, migration, now)
}

/// The manifest of a prepared step: what the commit will move and create.
fn plan(
    layout: &Layout,
    work: &Path,
    prepared: &Prepared,
    migration: &Migration,
    now: DateTime<Utc>,
) -> Result<Manifest, String> {
    let mut staged = Vec::new();
    walk(work, Path::new(""), &mut staged)?;
    staged.sort();
    // The staged bytes must be on disk before a rename can make them live.
    for rel in &staged {
        let path = work.join(rel);
        File::open(&path)
            .and_then(|f| f.sync_all())
            .map_err(|e| describe(&path, &e))?;
        if let Some(dir) = path.parent() {
            sync_dir(dir).map_err(|e| describe(dir, &e))?;
        }
    }
    let mut seen = BTreeSet::new();
    let mut moved = Vec::new();
    let mut created = Vec::new();
    let mut created_dirs = BTreeSet::new();
    let moved_file = |live: &Path, path: String, meta: &Metadata| -> Result<MovedFile, String> {
        Ok(MovedFile {
            path,
            sha256: sha256_file(live)?,
            mode: mode_string(meta),
        })
    };
    for rel in &staged {
        let path = layout.allowed(rel)?;
        let live = layout.real(&layout.home, rel)?;
        seen.insert(path.clone());
        if let Some(meta) = live_file(&live)? {
            moved.push(moved_file(&live, path, &meta)?);
        } else {
            let mut dir = rel.parent();
            while let Some(d) = dir.filter(|d| !d.as_os_str().is_empty()) {
                if !exists(&layout.home.join(d)) {
                    created_dirs.insert(rel_string(d));
                }
                dir = d.parent();
            }
            created.push(path);
        }
    }
    for rel in &prepared.remove {
        let path = layout.allowed(rel)?;
        if !seen.insert(path.clone()) {
            return Err(format!("{path} is both staged and removed"));
        }
        let live = layout.real(&layout.home, rel)?;
        let meta = live_file(&live)?.ok_or_else(|| format!("{path} does not exist"))?;
        moved.push(moved_file(&live, path, &meta)?);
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
        // Parents sort before their children.
        created_dirs: created_dirs.into_iter().collect(),
    })
}

/// Idempotent: every rename is skipped once its source is gone, and a live
/// file is moved to the backup only while the backup has no copy and only
/// if it is still the file the manifest recorded.
fn commit(
    layout: &Layout,
    work: &Path,
    backup: &Path,
    manifest: &Manifest,
    crash_after: Option<usize>,
) -> Result<(), Interrupt> {
    let mut renamer = Renamer::new(crash_after);
    for moved in &manifest.moved {
        let rel = layout.checked(&moved.path)?;
        let live = layout.real(&layout.home, &rel)?;
        let saved = layout.real(backup, &rel)?;
        let staged = layout.real(work, &rel)?;
        if !exists(&saved) && exists(&live) {
            if sha256_file(&live)? != moved.sha256 {
                return Err(Interrupt::Error(format!(
                    "{} changed after the migration was prepared",
                    moved.path
                )));
            }
            renamer.mv(&live, &saved)?;
        }
        if exists(&staged) {
            renamer.mv(&staged, &live)?;
        }
    }
    for path in &manifest.created {
        let rel = layout.checked(path)?;
        let staged = layout.real(work, &rel)?;
        let live = layout.real(&layout.home, &rel)?;
        if exists(&staged) {
            renamer.mv(&staged, &live)?;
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
pub fn pending_audit(paths: &Paths) -> Result<Option<Journal>, MigrationError> {
    Ok(read_journal(&Layout::new(paths))?.filter(|j| j.phase == Phase::DonePendingAudit))
}

/// Remove the journal once its migration is audited.
///
/// # Errors
/// The journal cannot be removed.
pub fn clear_pending_audit(paths: &Paths) -> Result<(), MigrationError> {
    if pending_audit(paths)?.is_some() {
        clear_journal(&Layout::new(paths))?;
    }
    Ok(())
}

/// Committed migrations that can still be undone, lowest `from` first.
///
/// # Errors
/// A manifest cannot be read.
pub fn list_backups(paths: &Paths) -> Result<Vec<Manifest>, MigrationError> {
    Ok(backup_dirs(&Layout::new(paths))?
        .into_iter()
        .filter_map(|(_, m)| m.filter(|m| m.committed_at.is_some()))
        .collect())
}

/// Every `backup/<from>/` with its manifest, if it has one.
fn backup_dirs(layout: &Layout) -> Result<Vec<(u32, Option<Manifest>)>, MigrationError> {
    let dir = layout.migrations.join("backup");
    let entries = match fs::read_dir(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(MigrationError::Io { path: dir, source }),
        Ok(entries) => entries,
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(io(&dir))?;
        if let Some(from) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        {
            found.push((from, read_manifest(&layout.backup(from))?));
        }
    }
    found.sort_by_key(|(from, _)| *from);
    Ok(found)
}

/// After the first successful start (startup step 14): start the retention
/// clock of new backups, delete backups older than
/// [`BACKUP_RETENTION_DAYS`], and remove what interrupted runs left that no
/// journal refers to (backups without a committed manifest, staging
/// directories, old `undone/` entries, which may hold old copies of
/// secrets). Returns the `from` of each deleted committed backup.
///
/// # Errors
/// A manifest cannot be read or written, or a directory cannot be deleted.
pub fn note_successful_start(
    paths: &Paths,
    now: DateTime<Utc>,
) -> Result<Vec<u32>, MigrationError> {
    let layout = Layout::new(paths);
    let journal = read_journal(&layout)?;
    let busy = journal.as_ref().filter(|j| {
        matches!(
            j.phase,
            Phase::Prepare | Phase::Commit | Phase::Undo | Phase::Unknown
        )
    });
    let keep = Duration::days(BACKUP_RETENTION_DAYS);
    let mut pruned = Vec::new();
    for (from, manifest) in backup_dirs(&layout)? {
        let backup = layout.backup(from);
        match manifest {
            Some(mut m) if m.committed_at.is_some() => match m.first_started_at {
                None => {
                    m.first_started_at = Some(now);
                    write_json(&manifest_path(&backup), &m)?;
                }
                Some(at) if now - at >= keep => {
                    remove_tree(&backup)?;
                    pruned.push(from);
                }
                Some(_) => {}
            },
            _ if busy.is_some_and(|j| j.from == from) => {}
            _ => remove_tree(&backup)?,
        }
    }
    if let Ok(entries) = fs::read_dir(layout.migrations.join("work")) {
        for entry in entries.filter_map(Result::ok) {
            let to = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<u32>().ok());
            if busy.is_none_or(|j| Some(j.to) != to) {
                remove_tree(&entry.path())?;
            }
        }
    }
    if let Ok(entries) = fs::read_dir(layout.undone_root()) {
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            let at = name
                .split_once('-')
                .and_then(|(_, ts)| NaiveDateTime::parse_from_str(ts, "%Y%m%dT%H%M%SZ").ok())
                .map(|t| t.and_utc());
            let in_use =
                busy.is_some_and(|j| j.undone.as_deref().is_some_and(|u| u.ends_with(&name)));
            if !in_use && at.is_none_or(|at| now - at >= keep) {
                remove_tree(&entry.path())?;
            }
        }
    }
    Ok(pruned)
}

/// `rescue restore-backup`: undo committed migrations down to schema
/// `target` (F07 §4.5), after undoing a migration that stopped before its
/// commit finished. The caller holds `kernel/.lock` and has audited
/// `rescue.invoked`. Rerunning after an interruption finishes the undo.
///
/// # Errors
/// See [`MigrationError::code`]; validation failures change nothing.
pub fn restore_backup(
    paths: &Paths,
    target: u32,
    now: DateTime<Utc>,
) -> Result<Restored, MigrationError> {
    restore(paths, target, now, Faults::default())
}

/// [`restore_backup`] with crash points (`fault-injection` only).
///
/// # Errors
/// See [`restore_backup`].
#[cfg(feature = "fault-injection")]
pub fn restore_backup_with(
    paths: &Paths,
    target: u32,
    now: DateTime<Utc>,
    faults: Faults,
) -> Result<Restored, MigrationError> {
    restore(paths, target, now, faults)
}

#[allow(clippy::too_many_lines)] // the F07 §4.5 steps in order
fn restore(
    paths: &Paths,
    target: u32,
    now: DateTime<Utc>,
    faults: Faults,
) -> Result<Restored, MigrationError> {
    let layout = Layout::new(paths);
    let version =
        read_version(paths)?.ok_or_else(|| MigrationError::Unversioned(layout.version.clone()))?;
    let mut journal = read_journal(&layout)?;
    if journal.as_ref().is_some_and(|j| j.phase == Phase::Unknown) {
        return Err(MigrationError::JournalUnknown);
    }
    let start = journal
        .as_ref()
        .filter(|j| j.phase == Phase::Undo)
        .map_or(version, |j| j.started_from);
    let mut renamer = Renamer::new(faults.crash_after_renames);
    let mut undone = Vec::new();
    let mut settled = false;

    // Checked before anything changes: settling an unfinished migration
    // below is only allowed when the target itself is valid.
    if target == 0 || target > version {
        return Err(MigrationError::BadTarget { target, version });
    }
    // A prepare changed nothing visible: drop it.
    if let Some(j) = journal.take_if(|j| j.phase == Phase::Prepare && j.from == version) {
        remove_tree(&layout.work(j.to))?;
        let backup = layout.backup(j.from);
        if read_manifest(&backup)?.is_none_or(|m| m.committed_at.is_none()) {
            remove_tree(&backup)?;
        }
        keep_unaudited(&layout, &j)?;
        settled = true;
    }
    // A commit that did not finish, or an undo that did not: put the
    // original files back by the manifest, keeping `VERSION`.
    if let Some(j) =
        journal.take_if(|j| j.from == version && matches!(j.phase, Phase::Commit | Phase::Undo))
    {
        let backup = layout.backup(j.from);
        match read_manifest(&backup)? {
            Some(manifest) => {
                if manifest.from != j.from || manifest.to != j.to {
                    return Err(MigrationError::BackupMismatch {
                        path: format!("kernel/migrations/backup/{}/manifest.json", j.from),
                        reason: "describes another migration than the journal".into(),
                    });
                }
                validate_step(&layout, &manifest, true)?;
                let undone_rel = undo_dir_name(&layout, &j, &manifest, now)?;
                write_journal(
                    &layout,
                    &Journal {
                        phase: Phase::Undo,
                        undone: Some(undone_rel.clone()),
                        ..j.clone()
                    },
                )?;
                run_undo(&layout, &undone_rel, &manifest, &mut renamer)?;
                undone.push(undone_rel);
            }
            // Without its manifest a backup may hold the only copy of an
            // original file: refuse rather than delete it.
            None if backup_holds_files(&backup) => {
                return Err(MigrationError::BackupMissing { from: j.from });
            }
            None => {}
        }
        remove_tree(&layout.work(j.to))?;
        remove_tree(&backup)?;
        keep_unaudited(&layout, &j)?;
        settled = true;
    }
    if target == version {
        return if settled {
            Ok(Restored {
                from: start,
                to: version,
                undone,
            })
        } else {
            Err(MigrationError::BadTarget { target, version })
        };
    }
    let plans = validate_restore(&layout, target, version, journal.as_ref())?;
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
                undone: None,
                started_at: now,
            },
        };
        let undone_rel = undo_dir_name(&layout, &j, &manifest, now)?;
        write_journal(
            &layout,
            &Journal {
                undone: Some(undone_rel.clone()),
                ..j
            },
        )?;
        run_undo(&layout, &undone_rel, &manifest, &mut renamer)?;
        write_version(&layout, manifest.from)?;
        if faults.crash_after_version {
            return Err(crash(&layout.version));
        }
        remove_tree(&layout.backup(manifest.from))?;
        undone.push(undone_rel);
    }
    clear_journal(&layout)?;
    Ok(Restored {
        from: start,
        to: target,
        undone,
    })
}

/// After settling an unfinished step: keep the earlier steps of the same
/// run that were done but not yet audited (`volume.migrated` is written from
/// them at the next start), or clear the journal.
fn keep_unaudited(layout: &Layout, j: &Journal) -> Result<(), MigrationError> {
    match j.steps.last() {
        Some(last) => write_journal(
            layout,
            &Journal {
                from: last.from,
                to: last.to,
                phase: Phase::DonePendingAudit,
                error: None,
                undone: None,
                ..j.clone()
            },
        ),
        None => clear_journal(layout),
    }
}

/// Whether a backup directory holds anything but its manifest.
fn backup_holds_files(backup: &Path) -> bool {
    fs::read_dir(backup).is_ok_and(|entries| {
        entries
            .filter_map(Result::ok)
            .any(|e| e.file_name() != "manifest.json" && e.file_name() != "manifest.json.tmp")
    })
}

/// The journal's `undone` directory, or a new one; it must lie in
/// `kernel/migrations/undone/`.
fn undo_dir_name(
    layout: &Layout,
    j: &Journal,
    manifest: &Manifest,
    now: DateTime<Utc>,
) -> Result<String, MigrationError> {
    let root = rel_string(
        layout
            .undone_root()
            .strip_prefix(&layout.home)
            .unwrap_or(&layout.undone_root()),
    );
    let rel = j
        .undone
        .clone()
        .unwrap_or_else(|| format!("{root}/{}-{}", manifest.to, now.format("%Y%m%dT%H%M%SZ")));
    let name = rel.strip_prefix(&format!("{root}/")).unwrap_or_default();
    let mut parts = Path::new(name).components();
    if matches!(parts.next(), Some(Component::Normal(_))) && parts.next().is_none() {
        Ok(rel)
    } else {
        Err(MigrationError::BackupMismatch {
            path: "kernel/migrations/journal.json".to_owned(),
            reason: format!("undone directory {rel:?} is not under {root}/"),
        })
    }
}

fn run_undo(
    layout: &Layout,
    undone_rel: &str,
    manifest: &Manifest,
    renamer: &mut Renamer,
) -> Result<(), MigrationError> {
    let undone = layout.home.join(undone_rel);
    match undo_step(layout, &undone, manifest, renamer) {
        Ok(()) => Ok(()),
        Err(Interrupt::Crash) => Err(crash(&undone)),
        Err(Interrupt::Error(error)) => Err(MigrationError::Io {
            path: undone,
            source: io::Error::other(error),
        }),
    }
}

/// Check one manifest before anything moves. `in_progress` allows a step
/// that was never committed, whose originals may still be live.
fn validate_step(
    layout: &Layout,
    manifest: &Manifest,
    in_progress: bool,
) -> Result<(), MigrationError> {
    let mismatch = |path: &str, reason: &str| MigrationError::BackupMismatch {
        path: path.to_owned(),
        reason: reason.to_owned(),
    };
    let from = manifest.from;
    let name = format!("kernel/migrations/backup/{from}/manifest.json");
    if manifest.format_version != MANIFEST_FORMAT {
        return Err(mismatch(&name, "unsupported format_version"));
    }
    if manifest.to != from + 1 || (!in_progress && manifest.committed_at.is_none()) {
        return Err(mismatch(&name, "not a committed migration for this schema"));
    }
    let backup = layout.backup(from);
    for moved in &manifest.moved {
        let rel = layout
            .checked(&moved.path)
            .map_err(|e| mismatch(&moved.path, &e))?;
        let saved = layout
            .real(&backup, &rel)
            .map_err(|e| mismatch(&moved.path, &e))?;
        // The live path must be sound too: the undo moves the new file away.
        layout
            .real(&layout.home, &rel)
            .map_err(|e| mismatch(&moved.path, &e))?;
        if !exists(&saved) {
            if in_progress {
                // Never moved: the undo leaves it where it is, whatever it
                // holds now (possibly a write made after the prepare).
                continue;
            }
            return Err(mismatch(&moved.path, "missing from the backup"));
        }
        let sha256 = sha256_file(&saved).map_err(|e| mismatch(&moved.path, &e))?;
        if sha256 != moved.sha256 {
            return Err(mismatch(&moved.path, "sha256 differs from the manifest"));
        }
    }
    for path in manifest.created.iter().chain(&manifest.created_dirs) {
        let rel = layout.checked(path).map_err(|e| mismatch(path, &e))?;
        layout
            .real(&layout.home, &rel)
            .map_err(|e| mismatch(path, &e))?;
    }
    Ok(())
}

/// Check every step from `version` down to `target` before changing anything.
fn validate_restore(
    layout: &Layout,
    target: u32,
    version: u32,
    journal: Option<&Journal>,
) -> Result<Vec<Manifest>, MigrationError> {
    let mut plans = Vec::new();
    for to in ((target + 1)..=version).rev() {
        let from = to - 1;
        let Some(manifest) = read_manifest(&layout.backup(from))? else {
            return Err(if backup_dirs(layout)?.iter().all(|(_, m)| m.is_none()) {
                MigrationError::NothingToUndo
            } else {
                MigrationError::BackupMissing { from }
            });
        };
        if manifest.from != from {
            return Err(MigrationError::BackupMismatch {
                path: format!("kernel/migrations/backup/{from}/manifest.json"),
                reason: "not a committed migration for this schema".into(),
            });
        }
        let resuming = journal.is_some_and(|j| j.phase == Phase::Undo && j.to == to);
        validate_step(layout, &manifest, resuming)?;
        plans.push(manifest);
    }
    Ok(plans)
}

fn undo_step(
    layout: &Layout,
    undone: &Path,
    manifest: &Manifest,
    renamer: &mut Renamer,
) -> Result<(), Interrupt> {
    let backup = layout.backup(manifest.from);
    for path in &manifest.created {
        let rel = layout.checked(path)?;
        let live = layout.real(&layout.home, &rel)?;
        if exists(&live) {
            renamer.mv(&live, &layout.real(undone, &rel)?)?;
        }
    }
    for moved in &manifest.moved {
        let rel = layout.checked(&moved.path)?;
        let saved = layout.real(&backup, &rel)?;
        if exists(&saved) {
            if live_file(&saved)?.is_none() {
                return Err(Interrupt::Error(format!(
                    "{} is not a regular file",
                    saved.display()
                )));
            }
            let live = layout.real(&layout.home, &rel)?;
            if exists(&live) {
                renamer.mv(&live, &layout.real(undone, &rel)?)?;
            }
            renamer.mv(&saved, &live)?;
        }
    }
    renamer.sync()?;
    // Directories the commit created go too, children first, when empty.
    for dir in manifest.created_dirs.iter().rev() {
        let rel = layout.checked(dir)?;
        let path = layout.real(&layout.home, &rel)?;
        if fs::remove_dir(&path).is_ok()
            && let Some(parent) = path.parent()
        {
            sync_dir(parent).map_err(|e| describe(parent, &e))?;
        }
    }
    Ok(())
}
