//! The audit log while `andromedad` is down (T03 §4.7.4, T03-15), for
//! T10's `rescue` and `state export`: the same files, the same checks and
//! the same chain, never a second implementation of the format.
//!
//! - [`OfflineAudit::open`] takes `kernel/.lock` without waiting: while
//!   the daemon runs it holds the lock, and this fails with
//!   [`std::io::ErrorKind::WouldBlock`]. The lock is held until the
//!   handle is dropped. The log is then opened as startup step 6 opens it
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

use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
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
    _lock: File,
}

impl OfflineAudit {
    /// Take `kernel/.lock` without waiting, then open the log at
    /// `paths.audit_dir()` under `settings`.
    ///
    /// # Errors
    /// [`AuditError::Io`] with [`std::io::ErrorKind::WouldBlock`] while
    /// the daemon (or another tool) holds the lock; the errors of
    /// [`audit::open_audit`], [`AuditError::ChainBroken`] among them.
    pub fn open(
        paths: &Paths,
        settings: &AuditSettings,
        now: DateTime<Utc>,
    ) -> Result<Self, AuditError> {
        let lock = take_lock(&paths.kernel_lock())?;
        let dir = paths.audit_dir();
        let opened = audit::open_audit(&dir, settings, now)?;
        Ok(Self {
            dir,
            opened,
            head_removed: false,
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
        self.opened.log.append(&line)?;
        self.opened.log.sync()?;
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
        self.opened = audit::quarantine(
            &self.dir,
            &mut anchors,
            &segments,
            index,
            seq,
            &good,
            known,
            now,
        )?;
        self.head_removed = true;
        Ok(self.opened.status.clone())
    }
}

/// `kernel/.lock`, taken without waiting, as the daemon takes it (T04
/// startup step 3).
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
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(io)?;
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
