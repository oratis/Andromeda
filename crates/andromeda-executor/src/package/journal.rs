//! The apt channel's journal (T06 §4.4.3, the owner's decision on the
//! #187 review): before a phase that may change protected files, the
//! worker writes the run and its snapshot to a root-only directory that
//! survives restarts. A run that ends normally removes it after the check.
//! A worker that dies mid-run (another root process in the channel can
//! kill it) leaves it behind, and the next worker checks and restores from
//! it before it accepts anything. A check that cannot complete, and a
//! change that could not be restored, leave `withdrawn.json`: the channel
//! stays withdrawn across restarts until an operator removes that file.
//!
//! The directory is outside every tree the channel's plans grant (the
//! worker adds it to their exclusions) and is checked to be root's, mode
//! 0700, with nothing in it but our files, each root's and 0600.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::integrity::Snapshot;
use crate::proto::{AptOperation, ChannelWithdrawn, SpawnId};

const JOURNAL: &str = "journal.json";
const WITHDRAWN: &str = "withdrawn.json";

/// One run in progress, as written before its first system-writing phase.
#[derive(Serialize)]
pub struct Begin<'a> {
    pub run: SpawnId,
    pub operation: AptOperation,
    pub cgroup_dir: Option<&'a Path>,
    pub snapshot: &'a Snapshot,
}

/// A run found in progress at start.
#[derive(Deserialize)]
pub struct Pending {
    pub run: SpawnId,
    pub operation: AptOperation,
    pub cgroup_dir: Option<PathBuf>,
    pub snapshot: Snapshot,
}

/// Why the channel stays withdrawn.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Withdrawal {
    pub reason: ChannelWithdrawn,
    pub run: Option<SpawnId>,
    pub detail: String,
    pub at: DateTime<Utc>,
}

/// The journal directory.
pub struct Journal {
    dir: PathBuf,
    owner: u32,
}

impl Journal {
    /// Open the directory, made root's and 0700 if absent; anything else
    /// there is refused.
    ///
    /// # Errors
    /// The directory cannot be made, or is not the worker's and private.
    pub fn open(dir: &Path) -> io::Result<Self> {
        let owner = rustix::process::geteuid().as_raw();
        match fs::symlink_metadata(dir) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new().mode(0o700).create(dir)?;
            }
            Err(err) => return Err(err),
            Ok(_) => {}
        }
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() || meta.uid() != owner || meta.permissions().mode() & 0o777 != 0o700 {
            return Err(io::Error::other(format!(
                "{} is not a 0700 directory of uid {owner}",
                dir.display()
            )));
        }
        Ok(Self {
            dir: dir.to_owned(),
            owner,
        })
    }

    /// Write the run before its first system-writing phase.
    ///
    /// # Errors
    /// The journal could not be written and synced: the phase must not
    /// start.
    pub fn begin(&self, begin: &Begin<'_>) -> io::Result<()> {
        let text = serde_json::to_vec(begin).map_err(io::Error::other)?;
        self.write(JOURNAL, &text)
    }

    /// The run a previous worker left, if any. `Some(Err)` is a journal
    /// that is there but cannot be trusted or read.
    #[must_use]
    pub fn pending(&self) -> Option<Result<Pending, String>> {
        let text = match self.read(JOURNAL) {
            Ok(None) => return None,
            Ok(Some(text)) => text,
            Err(err) => return Some(Err(err.to_string())),
        };
        Some(serde_json::from_slice(&text).map_err(|e| format!("{JOURNAL}: {e}")))
    }

    /// The run was checked: forget it.
    ///
    /// # Errors
    /// The journal could not be removed; the next start checks it again.
    pub fn finish(&self) -> io::Result<()> {
        match fs::remove_file(self.dir.join(JOURNAL)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
        fs::File::open(&self.dir)?.sync_all()
    }

    /// Withdraw the channel until an operator removes `withdrawn.json`.
    ///
    /// # Errors
    /// The file could not be written.
    pub fn withdraw(&self, withdrawal: &Withdrawal) -> io::Result<()> {
        let text = serde_json::to_vec(withdrawal).map_err(io::Error::other)?;
        self.write(WITHDRAWN, &text)
    }

    /// The standing withdrawal. A file that is there but cannot be read
    /// or trusted is one too (`integrity_unknown`).
    #[must_use]
    pub fn withdrawn(&self) -> Option<Withdrawal> {
        let unknown = |detail: String| Withdrawal {
            reason: ChannelWithdrawn::IntegrityUnknown,
            run: None,
            detail,
            at: Utc::now(),
        };
        match self.read(WITHDRAWN) {
            Ok(None) => None,
            Ok(Some(text)) => Some(
                serde_json::from_slice(&text)
                    .unwrap_or_else(|e| unknown(format!("{WITHDRAWN}: {e}"))),
            ),
            Err(err) => Some(unknown(err.to_string())),
        }
    }

    /// Where an operator clears a withdrawal.
    #[must_use]
    pub fn withdrawn_path(&self) -> PathBuf {
        self.dir.join(WITHDRAWN)
    }

    /// Write `name` in place: a temporary file created exclusively, synced,
    /// renamed, and the directory synced.
    fn write(&self, name: &str, content: &[u8]) -> io::Result<()> {
        let tmp = self.dir.join(format!(".{name}.tmp"));
        let _ = fs::remove_file(&tmp);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
            .open(&tmp)?;
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, self.dir.join(name))?;
        fs::File::open(&self.dir)?.sync_all()
    }

    /// Read `name` if it is there: a regular file of the worker's, 0600,
    /// not a link.
    fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        let path = self.dir.join(name);
        let meta = match fs::symlink_metadata(&path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
            Ok(meta) => meta,
        };
        if !meta.is_file() || meta.uid() != self.owner || meta.permissions().mode() & 0o777 != 0o600
        {
            return Err(io::Error::other(format!(
                "{} is not a 0600 file of uid {}",
                path.display(),
                self.owner
            )));
        }
        fs::read(&path).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::integrity::{Anchors, snapshot};

    fn dir() -> PathBuf {
        let path = std::env::temp_dir().join(format!("andromeda-journal-{}", SpawnId::new()));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn a_journal_round_trips_and_is_forgotten() {
        let base = dir();
        let journal = Journal::open(&base.join("j")).unwrap();
        assert!(journal.pending().is_none());
        assert!(journal.withdrawn().is_none());
        let anchors = Anchors {
            restorable: vec![base.join("etc")],
            account_dir: Some(base.join("accounts")),
            ..Anchors::default()
        };
        fs::create_dir_all(base.join("etc")).unwrap();
        fs::write(base.join("etc/x"), "1").unwrap();
        let snap = snapshot(&anchors).unwrap();
        let run = SpawnId::new();
        journal
            .begin(&Begin {
                run,
                operation: AptOperation::Install,
                cgroup_dir: None,
                snapshot: &snap,
            })
            .unwrap();
        let pending = journal.pending().unwrap().unwrap();
        assert_eq!(pending.run, run);
        // The snapshot read back restores what changed.
        fs::write(base.join("etc/x"), "2").unwrap();
        let report = pending.snapshot.check_and_restore();
        assert!(!report.unrestorable, "{report:?}");
        assert_eq!(fs::read_to_string(base.join("etc/x")).unwrap(), "1");
        journal.finish().unwrap();
        assert!(journal.pending().is_none());
        let _ = fs::remove_dir_all(base);
    }

    /// A journal or withdrawal that is not ours, or not private, is not
    /// trusted: the channel stays withdrawn as `integrity_unknown`.
    #[test]
    fn tampered_files_are_not_trusted() {
        let base = dir();
        let j = base.join("j");
        let journal = Journal::open(&j).unwrap();
        fs::write(j.join(JOURNAL), "{}").unwrap();
        fs::set_permissions(j.join(JOURNAL), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(journal.pending(), Some(Err(_))));
        fs::remove_file(j.join(JOURNAL)).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", j.join(WITHDRAWN)).unwrap();
        assert_eq!(
            journal.withdrawn().map(|w| w.reason),
            Some(ChannelWithdrawn::IntegrityUnknown)
        );
        fs::remove_file(j.join(WITHDRAWN)).unwrap();
        // A directory others can enter is refused outright.
        fs::set_permissions(&j, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Journal::open(&j).is_err());
        let _ = fs::remove_dir_all(base);
    }
}
