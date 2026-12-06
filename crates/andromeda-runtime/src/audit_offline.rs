//! The audit log while `andromedad` is down (T03 §4.7.4, T03-15), for
//! T10's `rescue` and `state export`: the same files, the same checks and
//! the same chain, never a second implementation of the format.
//!
//! - [`OfflineAudit::open`] takes `kernel/.lock` without waiting: while
//!   the daemon runs it holds the lock, and this fails with
//!   [`std::io::ErrorKind::WouldBlock`]. The lock is held until the
//!   handle is dropped. A missing lock file is refused
//!   ([`std::io::ErrorKind::NotFound`]), never created: a tool running as
//!   root would make it root's, and the daemon could not open it at its
//!   next start (#319). The log is then opened as startup step 6 opens it
//!   (an interrupted quarantine or retention finished, a torn tail
//!   repaired); a broken chain is refused under `refuse`, changing
//!   nothing, so `rescue audit-verify` can still locate it read-only.
//! - [`OfflineAudit::append`] writes one record and syncs it before
//!   returning (`rescue.invoked`), continuing the chain; `head.json` is
//!   removed first, so the next start walks to the real tail.
//! - [`OfflineAudit::verify`] is the full read-only verification; and
//!   [`OfflineAudit::quarantine_from`] moves the segments from the one
//!   holding a bad record into `audit/quarantine/`, as `on_broken_chain =
//!   "quarantine"` does at start, and continues after the last good one.
//! - [`list_sessions`] reads which sessions are open, closed or corrupt.
//!
//! Every file and directory these write under `audit/` (a new segment,
//! anchors, `quarantine/`) is given to `kernel/`'s owner and group before
//! the call returns, so a tool run as root (`rescue`) leaves nothing the
//! kernel account cannot open.

use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use andromeda_core::{Paths, SessionId};
use chrono::{DateTime, Utc};

use crate::audit::{
    self, AuditError, AuditEvent, AuditSettings, ChainStatus, OpenedAudit, VerifyReport, known_max,
    list_segments, read_anchors, read_head, record_line,
};

/// The audit log opened by an offline tool, with `kernel/.lock` held.
#[derive(Debug)]
pub struct OfflineAudit {
    dir: PathBuf,
    opened: OpenedAudit,
    /// Unsynced head file still on disk (removed before the first append).
    head_removed: bool,
    /// `kernel/`'s owner and group: the kernel account.
    owner: (u32, u32),
    _lock: File,
}

impl OfflineAudit {
    /// Take `kernel/.lock` without waiting, then open the log at
    /// `paths.audit_dir()` under `settings`.
    ///
    /// # Errors
    /// [`AuditError::Io`] with [`std::io::ErrorKind::WouldBlock`] while
    /// the daemon (or another tool) holds the lock, and with
    /// [`std::io::ErrorKind::NotFound`] when there is no lock file (the
    /// daemon never started on this volume); the errors of
    /// [`audit::open_audit`], [`AuditError::ChainBroken`] among them.
    pub fn open(
        paths: &Paths,
        settings: &AuditSettings,
        now: DateTime<Utc>,
    ) -> Result<Self, AuditError> {
        let lock = take_lock(&paths.kernel_lock())?;
        let owner = owner_of(&paths.kernel_dir())?;
        let dir = paths.audit_dir();
        let opened = audit::open_audit(&dir, settings, now);
        // What opening wrote (a finished quarantine, a repaired tail) is
        // the kernel account's, even when the open failed afterwards.
        let given = give_back(&dir, owner);
        let opened = opened?;
        given?;
        Ok(Self {
            dir,
            opened,
            head_removed: false,
            owner,
            _lock: lock,
        })
    }

    /// The chain's state as opened: intact, or quarantined and not yet
    /// verified.
    #[must_use]
    pub fn status(&self) -> &ChainStatus {
        &self.opened.status
    }

    /// The last record's sequence number (0 for none).
    #[must_use]
    pub fn tail_seq(&self) -> u64 {
        self.opened.log.next().0 - 1
    }

    /// Append `event` at `ts` and sync it; its sequence number.
    ///
    /// # Errors
    /// An unregistered kind, a record that does not validate, I/O.
    pub fn append(&mut self, event: AuditEvent, ts: DateTime<Utc>) -> Result<u64, AuditError> {
        if !audit::EVENT_KINDS.contains(&event.kind) {
            return Err(AuditError::UnknownKind(event.kind.to_owned()));
        }
        if !self.head_removed {
            // It would point below the new tail; the next start walks.
            audit::remove_head(&self.dir)?;
            self.head_removed = true;
        }
        let (seq, prev) = self.opened.log.next();
        let line = record_line(event, seq, prev, ts).map_err(AuditError::Invalid)?;
        let appended = self
            .opened
            .log
            .append(&line)
            .and_then(|_| self.opened.log.sync());
        // A new segment, when the record rotated into one.
        let given = give_back(&self.dir, self.owner);
        appended?;
        given?;
        Ok(seq)
    }

    /// The full read-only verification (`audit verify`, §4.4.3).
    ///
    /// # Errors
    /// As [`audit::verify_all`].
    pub fn verify(&self) -> Result<VerifyReport, AuditError> {
        audit::verify_all(&self.dir)
    }

    /// Quarantine from the record `seq` on (`rescue audit-verify
    /// --quarantine`, T10 §4.9): the segment holding it, or the one before
    /// when `seq` opens a segment (both sides of a boundary are suspect,
    /// §4.4.3), and every later one, are moved into `audit/quarantine/`
    /// behind an anchor; the chain continues in a new segment after the
    /// last record before them, never reusing a number. The new status.
    ///
    /// # Errors
    /// `seq` is not a stored record ([`AuditError::Invalid`]); I/O.
    pub fn quarantine_from(
        &mut self,
        seq: u64,
        now: DateTime<Utc>,
    ) -> Result<ChainStatus, AuditError> {
        let segments = list_segments(&self.dir)?;
        let index = segments
            .iter()
            .rposition(|(first, _)| *first <= seq)
            .filter(|_| seq <= self.tail_seq())
            .ok_or_else(|| AuditError::Invalid(format!("record {seq} is not in the audit log")))?;
        let index = if segments[index].0 == seq {
            index.saturating_sub(1)
        } else {
            index
        };
        let mut anchors = read_anchors(&self.dir, true)?;
        let start = audit::latest_pruned(&anchors)
            .unwrap_or_else(|| (0, andromeda_core::audit::GENESIS_HASH.to_owned()));
        let good = audit::expected_before(&segments, index, &start)?;
        let head = read_head(&self.dir);
        let known = known_max(&anchors, head.as_ref(), start.0);
        let quarantined = audit::quarantine(
            &self.dir,
            &mut anchors,
            &segments,
            index,
            seq,
            &good,
            known,
            now,
        );
        // The anchors, `quarantine/<ts>/` and the new segment.
        let given = give_back(&self.dir, self.owner);
        self.opened = quarantined?;
        given?;
        self.head_removed = true;
        Ok(self.opened.status.clone())
    }
}

/// `dir`'s owner and group.
fn owner_of(dir: &Path) -> Result<(u32, u32), AuditError> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(dir).map_err(|e| AuditError::Io {
        path: dir.to_owned(),
        source: e,
    })?;
    Ok((meta.uid(), meta.gid()))
}

/// Give `dir`, and everything below it that `owner` does not own, to
/// `owner` (uid and group). Entries already the owner's are left as they
/// are; links are changed themselves, never followed.
fn give_back(dir: &Path, owner: (u32, u32)) -> Result<(), AuditError> {
    use std::os::unix::fs::MetadataExt as _;
    let io = |path: &Path| {
        let path = path.to_owned();
        move |e: std::io::Error| AuditError::Io { path, source: e }
    };
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io(dir)(e)),
    };
    if meta.uid() != owner.0 {
        std::os::unix::fs::lchown(dir, Some(owner.0), Some(owner.1)).map_err(io(dir))?;
    }
    if !meta.is_dir() {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir).map_err(io(dir))? {
        give_back(&entry.map_err(io(dir))?.path(), owner)?;
    }
    Ok(())
}

/// `kernel/.lock`, taken without waiting, as the daemon takes it (T04
/// startup step 3). Never created here: see the module's notes.
fn take_lock(path: &Path) -> Result<File, AuditError> {
    let io = |e: std::io::Error| AuditError::Io {
        path: path.to_owned(),
        source: e,
    };
    // `kernel/` is the kernel account's 0700 directory; a link there is
    // never the daemon's lock file.
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io(std::io::Error::other(
            "the lock file is a symbolic link",
        )));
    }
    let mut file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "kernel/.lock is missing: andromedad has never started on this volume",
            )));
        }
        Err(e) => return Err(io(e)),
    };
    match fs4::FileExt::try_lock(&file) {
        Ok(()) => Ok(file),
        Err(fs4::TryLockError::WouldBlock) => {
            let mut holder = String::new();
            let _ = file.read_to_string(&mut holder);
            Err(io(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                format!("held by pid {}: andromedad is running", holder.trim()),
            )))
        }
        Err(fs4::TryLockError::Error(e)) => Err(io(e)),
    }
}

/// Where a session is, offline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Where {
    Open,
    Closed,
    /// Set aside as corrupt (T03 §4.3.4).
    Corrupt,
}

/// The sessions on the volume, by id: open, closed or corrupt
/// (`SessionStore::list_offline`, §4.7.4). Reads directory names only.
///
/// # Errors
/// A sessions directory cannot be read.
pub fn list_sessions(paths: &Paths) -> Result<Vec<(SessionId, Where)>, AuditError> {
    let dirs = crate::sessions::store::SessionDirs::new(paths);
    let mut out = Vec::new();
    for (dir, place) in [
        (paths.open_sessions(), Where::Open),
        (paths.closed_sessions(), Where::Closed),
    ] {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(AuditError::Io {
                    path: dir,
                    source: e,
                });
            }
        };
        for entry in entries.flatten() {
            let Some(id) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<SessionId>().ok())
            else {
                continue;
            };
            let place = if dirs.is_corrupt(id) {
                Where::Corrupt
            } else {
                place
            };
            out.push((id, place));
        }
    }
    out.sort_by_key(|(id, _)| id.to_string());
    Ok(out)
}
