//! The apt channel's journal (T06 §4.4.3, the owner's decision on the
//! #187 review): before a phase that may change protected files, the
//! worker writes the run and its snapshot to a root-only directory that
//! survives restarts. A run that ends normally removes it after the check.
//! A worker that dies mid-run (another root process in the channel can
//! kill it) leaves it behind, and the next worker checks and restores from
//! it before it accepts anything. A check that cannot complete, and a
//! change that could not be restored, leave `withdrawn.json`: the channel
//! stays withdrawn across restarts until an operator removes that file.
//! The journal goes only once that withdrawal is on disk (#187 re-review).
//!
//! Nothing is restored while the run's processes may still be alive: they
//! could swap a path for a symlink under the restore (#187 re-review).
//! Such a run is withdrawn as `integrity_unknown` and its journal becomes
//! `held.json`. Removing `withdrawn.json` is then the operator's word that
//! those processes are gone (a reboot ends them): the next start restores
//! from the held journal.
//!
//! The directory is outside every tree the channel's plans grant (the
//! worker adds it to their exclusions) and is checked to be root's, mode
//! 0700, in a parent only root (or the worker) can change, with nothing in
//! it but our files, each root's and 0600.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::integrity::Snapshot;
use crate::proto::{AptOperation, ChannelWithdrawn, SpawnId};

const JOURNAL: &str = "journal.json";
const HELD: &str = "held.json";
const WITHDRAWN: &str = "withdrawn.json";

/// `/usr/sbin/policy-rc.d` as it was before the run installed its own
/// (`exit 101`), kept in the journal so that a worker that dies does not
/// leave the run's version blocking every service start, and the
/// operator's own lost (#187 re-review).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOriginal {
    Absent,
    File { content: Vec<u8>, mode: u32 },
}

/// One run in progress, as written before its first system-writing phase.
#[derive(Serialize)]
pub struct Begin<'a> {
    pub run: SpawnId,
    pub operation: AptOperation,
    pub cgroup_dir: Option<&'a Path>,
    pub snapshot: &'a Snapshot,
    pub policy_rc_d: &'a PolicyOriginal,
}

/// A run found in progress at start.
#[derive(Deserialize)]
pub struct Pending {
    pub run: SpawnId,
    pub operation: AptOperation,
    pub cgroup_dir: Option<PathBuf>,
    pub snapshot: Snapshot,
    pub policy_rc_d: PolicyOriginal,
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
    /// there is refused, and so is a parent others could rename it in.
    ///
    /// # Errors
    /// The directory cannot be made, or is not the worker's and private,
    /// or its parent is not root's (or the worker's) and closed to others.
    pub fn open(dir: &Path) -> io::Result<Self> {
        let owner = rustix::process::geteuid().as_raw();
        let parent = dir
            .parent()
            .ok_or_else(|| io::Error::other("the journal directory has no parent"))?;
        if fs::symlink_metadata(dir).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
            && fs::metadata(parent).is_ok()
        {
            fs::DirBuilder::new().mode(0o700).create(dir)?;
        }
        let journal = Self {
            dir: dir.to_owned(),
            owner,
        };
        journal.check()?;
        Ok(journal)
    }

    /// The directory is still the worker's, 0700, in a parent only root
    /// (or the worker) can change. A root process of the channel can
    /// chmod or chown it (Landlock governs neither), after which others
    /// may have reached what it holds (#187 re-review).
    ///
    /// # Errors
    /// Which of these no longer holds.
    pub fn check(&self) -> io::Result<()> {
        let parent = self
            .dir
            .parent()
            .ok_or_else(|| io::Error::other("the journal directory has no parent"))?;
        let up = fs::metadata(parent)?;
        let sticky = up.mode() & 0o1000 != 0;
        if ![0, self.owner].contains(&up.uid()) || (up.mode() & 0o022 != 0 && !sticky) {
            return Err(io::Error::other(format!(
                "{} can be changed by others: whoever can rename the journal can replace it",
                parent.display()
            )));
        }
        let meta = fs::symlink_metadata(&self.dir)?;
        if !meta.is_dir() || meta.uid() != self.owner || meta.permissions().mode() & 0o777 != 0o700
        {
            return Err(io::Error::other(format!(
                "{} is not a 0700 directory of uid {}",
                self.dir.display(),
                self.owner
            )));
        }
        Ok(())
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
        self.run_in(JOURNAL)
    }

    /// A run held for the operator: its processes may have outlived it.
    #[must_use]
    pub fn held(&self) -> Option<Result<Pending, String>> {
        self.run_in(HELD)
    }

    fn run_in(&self, name: &str) -> Option<Result<Pending, String>> {
        let text = match self.read(name) {
            Ok(None) => return None,
            Ok(Some(text)) => text,
            Err(err) => return Some(Err(err.to_string())),
        };
        Some(serde_json::from_slice(&text).map_err(|e| format!("{name}: {e}")))
    }

    /// The run was checked: forget it.
    ///
    /// # Errors
    /// The journal could not be removed; the next start checks it again.
    pub fn finish(&self) -> io::Result<()> {
        self.remove(JOURNAL)
    }

    /// Keep the run for the operator instead of restoring now: the
    /// journal becomes `held.json`.
    ///
    /// # Errors
    /// The rename failed; the journal stays and the next start decides
    /// again.
    pub fn hold(&self) -> io::Result<()> {
        fs::rename(self.dir.join(JOURNAL), self.dir.join(HELD))?;
        fs::File::open(&self.dir)?.sync_all()
    }

    /// The held run was restored: forget it.
    ///
    /// # Errors
    /// It could not be removed; the next start restores it again.
    pub fn release(&self) -> io::Result<()> {
        self.remove(HELD)
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        match fs::remove_file(self.dir.join(name)) {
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
                policy_rc_d: &PolicyOriginal::File {
                    content: b"exit 0\n".to_vec(),
                    mode: 0o755,
                },
            })
            .unwrap();
        let pending = journal.pending().unwrap().unwrap();
        assert_eq!(pending.run, run);
        assert!(matches!(
            pending.policy_rc_d,
            PolicyOriginal::File { mode: 0o755, .. }
        ));
        // The snapshot read back restores what changed.
        fs::write(base.join("etc/x"), "2").unwrap();
        let report = pending.snapshot.check_and_restore();
        assert!(!report.unrestorable, "{report:?}");
        assert_eq!(fs::read_to_string(base.join("etc/x")).unwrap(), "1");
        journal.finish().unwrap();
        assert!(journal.pending().is_none());
        let _ = fs::remove_dir_all(base);
    }

    /// A run whose processes may be alive is held, not forgotten, until it
    /// is restored.
    #[test]
    fn a_held_run_stays_until_released() {
        let base = dir();
        let journal = Journal::open(&base.join("j")).unwrap();
        let snap = snapshot(&Anchors {
            account_dir: Some(base.join("accounts")),
            ..Anchors::default()
        })
        .unwrap();
        let run = SpawnId::new();
        journal
            .begin(&Begin {
                run,
                operation: AptOperation::Remove,
                cgroup_dir: None,
                snapshot: &snap,
                policy_rc_d: &PolicyOriginal::Absent,
            })
            .unwrap();
        journal.hold().unwrap();
        assert!(journal.pending().is_none());
        assert_eq!(journal.held().unwrap().unwrap().run, run);
        // Reopened, as by the next worker.
        let journal = Journal::open(&base.join("j")).unwrap();
        assert_eq!(journal.held().unwrap().unwrap().run, run);
        journal.release().unwrap();
        assert!(journal.held().is_none());
        let _ = fs::remove_dir_all(base);
    }

    /// The #187 re-review's note: a parent others can write (and that is
    /// not sticky) would let them rename the journal away.
    #[test]
    fn a_parent_others_can_change_is_refused() {
        let base = dir();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Journal::open(&base.join("j")).is_err());
        fs::set_permissions(&base, fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(Journal::open(&base.join("j")).is_ok());
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Journal::open(&base.join("j")).is_ok());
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
