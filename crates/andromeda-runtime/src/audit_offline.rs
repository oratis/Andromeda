//! While `andromedad` is down (T03 §4.7.4, T03-15): the volume lock and the
//! audit log for T10's `rescue` and `state export`. The same files, the same
//! checks and the same chain, never a second implementation of the format.
//!
//! - [`VolumeLock::take`] takes `kernel/.lock` without waiting, once; it is
//!   held until the guard is dropped (T10 §4.8: direct mode holds it until it
//!   exits). While the daemon or another offline tool holds it this fails
//!   with [`LockError::Held`], naming the holder's pid. A missing lock file is
//!   [`LockError::Missing`], never created: a tool running as root would
//!   make it root's, and the daemon could not open it at its next start
//!   (#319). Once taken, this process's pid is written into it, as the daemon
//!   writes its own, so whoever is kept out next names the right process.
//! - Everything on the volume is done as `kernel/`'s owner, the kernel
//!   account: [`VolumeLock::as_owner`] runs a closure as that account (for a
//!   root caller, on a thread that dropped to it), and [`OfflineAudit`]
//!   refuses any other account. Root therefore never works by path in
//!   directories the kernel account controls (00 §3.3): a link planted there
//!   reaches nothing that account could not reach already, and what is
//!   written is that account's.
//! - [`OfflineAudit::open`] opens the log as startup step 6 opens it, under
//!   the lock it is given. [`OfflineAudit::append`] writes one record and
//!   syncs it before returning (`rescue.invoked`), continuing the chain.
//!   [`OfflineAudit::quarantine_from`] moves the segments from the one
//!   holding a bad record into `audit/quarantine/`, as `on_broken_chain =
//!   "quarantine"` does at start, and the chain goes on after the last good
//!   one.
//! - [`list_sessions`] reads which sessions are open, closed or corrupt.

use std::fs::File;
use std::io;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use andromeda_core::{Paths, SessionId};
use chrono::{DateTime, Utc};
use rustix::fs::{Mode, OFlags};

use crate::audit::{
    self, AuditError, AuditEvent, AuditSettings, ChainStatus, OpenedAudit, VerifyReport, known_max,
    list_segments, read_anchors, read_head, record_line,
};
use crate::chain::Recovery;

/// Why `kernel/.lock` could not be taken.
#[derive(Debug, thiserror::Error)]
pub enum LockError {
    /// Another process holds it: `andromedad`, or another offline tool
    /// (`rescue`, `state export`). `holder` is the pid it wrote, if any.
    #[error(
        "{} is held by {}: andromedad, or another rescue or state export, is running",
        path.display(),
        holder.map_or_else(|| "a process that wrote no pid".to_owned(), |pid| format!("pid {pid}"))
    )]
    Held { path: PathBuf, holder: Option<u32> },
    /// No lock file: the daemon has never started on this volume.
    #[error("{} is missing: andromedad has never started on this volume", path.display())]
    Missing { path: PathBuf },
    /// `kernel/` or the lock is a link or not what the daemon makes, or
    /// another I/O error.
    #[error("I/O error on {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
}

/// `kernel/.lock`, held: an offline tool's hold on the volume.
#[derive(Debug)]
pub struct VolumeLock {
    paths: Paths,
    /// `kernel/`'s owner and group: the kernel account.
    owner: (u32, u32),
    _file: File,
}

/// A link is never the daemon's: say so rather than "too many levels".
fn no_link(e: rustix::io::Errno) -> io::Error {
    if e == rustix::io::Errno::LOOP {
        io::Error::other("a symbolic link, never the daemon's")
    } else {
        e.into()
    }
}

impl VolumeLock {
    /// Take `kernel/.lock` without waiting, as the daemon does at startup
    /// step 3, and write this process's pid into it.
    ///
    /// `kernel/` is opened without following a link and `.lock` is opened in
    /// that directory without following one, so both are what the checks
    /// see; `.lock` must be a regular file. The pid is written only when the
    /// file is the kernel account's own and has no other name (a hard link
    /// to another's file is locked, never written).
    ///
    /// # Errors
    /// [`LockError::Held`], [`LockError::Missing`]; [`LockError::Io`] for a
    /// link, a lock that is not a regular file, and I/O.
    pub fn take(paths: &Paths) -> Result<Self, LockError> {
        let kernel = paths.kernel_dir();
        let path = paths.kernel_lock();
        let at = |p: &Path| {
            let p = p.to_owned();
            move |source: io::Error| LockError::Io { path: p, source }
        };
        let dir = rustix::fs::open(
            &kernel,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| at(&kernel)(no_link(e)))?;
        let dir = File::from(dir);
        let meta = dir.metadata().map_err(at(&kernel))?;
        let owner = (meta.uid(), meta.gid());
        let file = match rustix::fs::openat(
            &dir,
            ".lock",
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Err(LockError::Missing { path }),
            Err(e) => return Err(at(&path)(no_link(e))),
        };
        let lock = file.metadata().map_err(at(&path))?;
        if !lock.is_file() {
            return Err(at(&path)(io::Error::other(
                "not a regular file, so not the daemon's lock",
            )));
        }
        // fs4's `flock`, as the daemon takes it.
        match fs4::FileExt::try_lock(&file) {
            Ok(()) => {}
            Err(fs4::TryLockError::WouldBlock) => {
                let mut buf = [0; 32];
                let read = file.read_at(&mut buf, 0).unwrap_or(0);
                let holder = std::str::from_utf8(&buf[..read])
                    .ok()
                    .and_then(|text| text.trim().parse().ok());
                return Err(LockError::Held { path, holder });
            }
            Err(fs4::TryLockError::Error(e)) => return Err(at(&path)(e)),
        }
        if lock.uid() == owner.0 && lock.nlink() == 1 {
            file.set_len(0)
                .and_then(|()| file.write_all_at(format!("{}\n", std::process::id()).as_bytes(), 0))
                .and_then(|()| file.sync_all())
                .map_err(at(&path))?;
        }
        Ok(Self {
            paths: paths.clone(),
            owner,
            _file: file,
        })
    }

    /// The volume's paths.
    #[must_use]
    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// `kernel/`'s owner and group (uid, gid): the kernel account.
    #[must_use]
    pub fn owner(&self) -> (u32, u32) {
        self.owner
    }

    /// Run `f` as the kernel account, for everything done on the volume.
    /// When this thread already is that account, `f` runs here. When it is
    /// root (`rescue`), `f` runs on a new thread that first drops its
    /// supplementary groups, group and user to the account's for good (Linux
    /// only); the calling thread stays root. A panic in `f` is resumed here.
    ///
    /// # Errors
    /// [`io::ErrorKind::PermissionDenied`] when `kernel/` is root's (the
    /// daemon never runs as root: `rescue fix-perms` first) or this thread
    /// is neither the kernel account nor root;
    /// [`io::ErrorKind::Unsupported`] for root elsewhere than Linux; the
    /// errors of the drop.
    pub fn as_owner<T: Send>(&self, f: impl FnOnce() -> T + Send) -> io::Result<T> {
        self.not_root_group()?;
        if rustix::process::geteuid().is_root() && self.owner.0 != 0 {
            return on_dropped_thread(self.owner, &[], f);
        }
        self.kernel_account()?;
        Ok(f())
    }

    /// [`VolumeLock::as_owner`], with `groups` as the thread's supplementary
    /// groups: `rescue` writes LISA-domain files, which need the harness
    /// account's group (T08 §4.10, #339). The caller passes the configured
    /// harness account's group, nothing else.
    /// - Only groups the kernel account belongs to: its own, or one whose
    ///   `/etc/group` entry lists it (00 §2.2: `lisa`, `andromeda-ws`;
    ///   #343 review). Group 0 is never given, and neither is a `kernel/`
    ///   whose group is 0 worked on.
    /// - When this thread is root, the new thread sets exactly `groups`
    ///   before it drops its group and user.
    /// - When it already is the kernel account, it cannot change its groups:
    ///   each of `groups` must already be its group or one of its
    ///   supplementary groups.
    ///
    /// `f` does not run when any of this is refused.
    ///
    /// # Errors
    /// As [`VolumeLock::as_owner`]; [`io::ErrorKind::PermissionDenied`] for
    /// group 0, or for a group the kernel account does not belong to.
    pub fn as_owner_with_groups<T: Send>(
        &self,
        groups: &[u32],
        f: impl FnOnce() -> T + Send,
    ) -> io::Result<T> {
        self.as_owner_with_groups_in(Path::new("/etc/passwd"), Path::new("/etc/group"), groups, f)
    }

    /// [`VolumeLock::as_owner_with_groups`], reading the account databases
    /// at `passwd` and `group` (tests).
    ///
    /// # Errors
    /// As [`VolumeLock::as_owner_with_groups`]; a database that cannot be
    /// read, or that has no account for `kernel/`'s owner.
    #[doc(hidden)]
    pub fn as_owner_with_groups_in<T: Send>(
        &self,
        passwd: &Path,
        group: &Path,
        groups: &[u32],
        f: impl FnOnce() -> T + Send,
    ) -> io::Result<T> {
        self.not_root_group()?;
        if groups.contains(&0) {
            return Err(denied(
                "the root group is never given for work on the volume".into(),
            ));
        }
        if rustix::process::geteuid().is_root() && self.owner.0 != 0 {
            let read = |path: &Path| {
                std::fs::read_to_string(path)
                    .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
            };
            let allowed =
                account_groups(self.owner, &read(passwd)?, &read(group)?).map_err(denied)?;
            if let Some(missing) = groups.iter().find(|g| !allowed.contains(g)) {
                return Err(denied(format!(
                    "the kernel account (uid {}) does not belong to group {missing} in {}",
                    self.owner.0,
                    group.display()
                )));
            }
            return on_dropped_thread(self.owner, groups, f);
        }
        self.kernel_account()?;
        let egid = rustix::process::getegid().as_raw();
        let have: Vec<u32> = rustix::process::getgroups()?
            .into_iter()
            .map(rustix::process::Gid::as_raw)
            .collect();
        if let Some(missing) = groups.iter().find(|g| **g != egid && !have.contains(g)) {
            return Err(denied(format!(
                "the kernel account (uid {}) is not in group {missing}: add it to the group, or run this as root",
                self.owner.0
            )));
        }
        Ok(f())
    }

    /// A `kernel/` whose group is root's is never worked on: the dropped
    /// thread would keep group 0 (#343 review).
    fn not_root_group(&self) -> io::Result<()> {
        if self.owner.1 == 0 {
            return Err(denied(format!(
                "{} has group 0: run `rescue fix-perms`",
                self.paths.kernel_dir().display()
            )));
        }
        Ok(())
    }

    /// Whether this thread is the kernel account (and that is not root).
    fn kernel_account(&self) -> io::Result<()> {
        let (uid, _) = self.owner;
        let euid = rustix::process::geteuid().as_raw();
        if uid == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} belongs to root, but andromedad never runs as root: run `rescue fix-perms`",
                    self.paths.kernel_dir().display()
                ),
            ));
        }
        if euid != uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "running as uid {euid}: the volume is worked on as its kernel account (uid {uid}), through VolumeLock::as_owner"
                ),
            ));
        }
        Ok(())
    }
}

fn denied(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// The groups the account `(uid, gid)` belongs to: `gid`, its primary group
/// in `passwd`, and every group whose `group` entry lists its name.
/// `Err` when `passwd` has no entry for `uid`.
fn account_groups(
    (uid, gid): (u32, u32),
    passwd: &str,
    group: &str,
) -> Result<std::collections::BTreeSet<u32>, String> {
    let fields = |line: &str| line.split(':').map(str::to_owned).collect::<Vec<_>>();
    let entry = passwd
        .lines()
        .map(fields)
        .find(|f| f.len() >= 4 && f[2].parse() == Ok(uid))
        .ok_or_else(|| format!("uid {uid} has no account: its groups cannot be checked"))?;
    let name = entry[0].clone();
    let mut groups: std::collections::BTreeSet<u32> = [gid].into_iter().collect();
    if let Ok(primary) = entry[3].parse() {
        groups.insert(primary);
    }
    for f in group.lines().map(fields) {
        if f.len() >= 4
            && f[3].split(',').any(|member| member.trim() == name)
            && let Ok(gid) = f[2].parse()
        {
            groups.insert(gid);
        }
    }
    Ok(groups)
}

#[cfg(test)]
mod groups_tests {
    use super::{VolumeLock, account_groups};
    use andromeda_core::{InstallLayout, Paths, PathsConfig};

    /// A `kernel/` whose group is 0 is never worked on (#343 review): the
    /// dropped thread would keep group 0.
    #[test]
    fn a_kernel_dir_of_group_zero_is_never_worked_on() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = PathsConfig {
            home: Some(tmp.path().join("home")),
            ..PathsConfig::default()
        };
        let paths = Paths::resolve(&InstallLayout::LinuxFhs, &cfg).unwrap();
        std::fs::create_dir_all(paths.kernel_dir()).unwrap();
        std::fs::write(paths.kernel_lock(), "").unwrap();
        let mut lock = VolumeLock::take(&paths).unwrap();
        lock.owner.1 = 0;
        let denied = std::io::ErrorKind::PermissionDenied;
        assert_eq!(lock.as_owner(|| ()).unwrap_err().kind(), denied);
        let mine = rustix::process::getegid().as_raw();
        let err = lock.as_owner_with_groups(&[mine], || ()).unwrap_err();
        assert_eq!(err.kind(), denied);
        assert!(err.to_string().contains("group 0"), "{err}");
    }

    const PASSWD: &str = "root:x:0:0::/root:/bin/sh\nandromeda:x:950:950::/var/lib/andromeda:/usr/sbin/nologin\nlisa:x:951:951::/var/lib/andromeda/lisa:/usr/sbin/nologin\n";
    const GROUP: &str = "root:x:0:\nandromeda:x:950:\nlisa:x:951:andromeda\nandromeda-ws:x:952:lisa,andromeda\nwheel:x:10:lisa\nandromedax:x:953:andromedax\n";

    #[test]
    fn an_account_belongs_to_its_groups_and_no_others() {
        let groups = account_groups((950, 950), PASSWD, GROUP).unwrap();
        assert_eq!(groups.into_iter().collect::<Vec<_>>(), [950, 951, 952]);
        // A member list naming another account, or a longer name, is not it.
        let lisa = account_groups((951, 951), PASSWD, GROUP).unwrap();
        assert_eq!(lisa.into_iter().collect::<Vec<_>>(), [10, 951, 952]);
        assert!(account_groups((4242, 4343), PASSWD, GROUP).is_err());
    }
}

/// Run `f` on a new thread that dropped to `(uid, gid)`, with exactly
/// `groups` as its supplementary groups, first. Linux keeps credentials per
/// thread; rustix's calls change only the calling one.
#[cfg(target_os = "linux")]
fn on_dropped_thread<T: Send>(
    (uid, gid): (u32, u32),
    groups: &[u32],
    f: impl FnOnce() -> T + Send,
) -> io::Result<T> {
    use rustix::thread::{Gid, Uid};
    let groups: Vec<Gid> = groups.iter().map(|g| Gid::from_raw(*g)).collect();
    std::thread::scope(|scope| {
        scope
            .spawn(move || -> io::Result<T> {
                let (uid, gid) = (Uid::from_raw(uid), Gid::from_raw(gid));
                rustix::thread::set_thread_groups(&groups)?;
                rustix::thread::set_thread_res_gid(gid, gid, gid)?;
                rustix::thread::set_thread_res_uid(uid, uid, uid)?;
                Ok(f())
            })
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

#[cfg(not(target_os = "linux"))]
fn on_dropped_thread<T: Send>(
    _: (u32, u32),
    _: &[u32],
    _: impl FnOnce() -> T + Send,
) -> io::Result<T> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "root works on the volume only on Linux, by dropping to its kernel account",
    ))
}

/// The audit log opened by an offline tool, under its [`VolumeLock`] and as
/// the kernel account.
#[derive(Debug)]
pub struct OfflineAudit<'lock> {
    lock: &'lock VolumeLock,
    dir: PathBuf,
    opened: OpenedAudit,
    /// `head.json` already removed (before the first append).
    head_removed: bool,
    /// What opening repaired, kept across a later quarantine.
    recovery: Recovery,
    pruned_leftovers: usize,
}

impl<'lock> OfflineAudit<'lock> {
    /// Open the log at `lock.paths().audit_dir()` as startup step 6 does,
    /// under `settings`: an interrupted quarantine or retention is finished
    /// and a torn tail repaired ([`OfflineAudit::recovery`],
    /// [`OfflineAudit::pruned_leftovers`]), then a broken chain is handled
    /// by `settings.on_broken_chain`.
    ///
    /// Under `refuse` a broken chain is [`AuditError::ChainBroken`] and its
    /// bytes are left as they are; but the repairs above may have happened
    /// by then. The read-only check is [`audit::verify_all`], which needs
    /// neither the lock nor this. Under `quarantine` the suspect segments
    /// are quarantined here, behind an anchor written before anything moves
    /// (T03 §4.7.4 says when `rescue` does that).
    ///
    /// # Errors
    /// [`AuditError::Io`] with [`io::ErrorKind::PermissionDenied`] when this
    /// thread is not the kernel account ([`VolumeLock::as_owner`]); the
    /// errors of [`audit::open_audit`].
    pub fn open(
        lock: &'lock VolumeLock,
        settings: &AuditSettings,
        now: DateTime<Utc>,
    ) -> Result<Self, AuditError> {
        let dir = lock.paths.audit_dir();
        account(lock, &dir)?;
        let opened = audit::open_audit(&dir, settings, now)?;
        Ok(Self {
            lock,
            recovery: opened.recovery.clone(),
            pruned_leftovers: opened.pruned_leftovers,
            dir,
            opened,
            head_removed: false,
        })
    }

    /// The chain's state as opened: intact, or quarantined and not yet
    /// verified.
    #[must_use]
    pub fn status(&self) -> &ChainStatus {
        &self.opened.status
    }

    /// The torn tail opening cut off, if any (what the daemon reports as
    /// `daemon.started.data.recovered.audit_truncated_bytes`, §4.4.3): the
    /// next start sees a clean log, so the caller records it.
    #[must_use]
    pub fn recovery(&self) -> &Recovery {
        &self.recovery
    }

    /// Segments an interrupted retention had anchored that opening deleted.
    #[must_use]
    pub fn pruned_leftovers(&self) -> usize {
        self.pruned_leftovers
    }

    /// The last record's sequence number (0 for none).
    #[must_use]
    pub fn tail_seq(&self) -> u64 {
        self.opened.log.next().0 - 1
    }

    /// Append `event` at `ts` and sync it; its sequence number.
    ///
    /// # Errors
    /// Not the kernel account, an unregistered kind, a record that does not
    /// validate, I/O.
    pub fn append(&mut self, event: AuditEvent, ts: DateTime<Utc>) -> Result<u64, AuditError> {
        account(self.lock, &self.dir)?;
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
    /// Not the kernel account; as [`audit::verify_all`].
    pub fn verify(&self) -> Result<VerifyReport, AuditError> {
        account(self.lock, &self.dir)?;
        audit::verify_all(&self.dir)
    }

    /// Quarantine from the record `seq` on (`rescue audit-verify
    /// --quarantine`, T10 §4.9): the segment holding it, or the one before
    /// when `seq` opens a segment (both sides of a boundary are suspect,
    /// §4.4.3), and every later one, the active one included, are moved into
    /// `audit/quarantine/` behind an anchor; the chain continues in a new
    /// segment after the last record before them, never reusing a number.
    /// The new status.
    ///
    /// # Errors
    /// Not the kernel account; `seq` is not a stored record
    /// ([`AuditError::Invalid`]); I/O.
    pub fn quarantine_from(
        &mut self,
        seq: u64,
        now: DateTime<Utc>,
    ) -> Result<ChainStatus, AuditError> {
        account(self.lock, &self.dir)?;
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

/// Every call works as the kernel account, whichever thread makes it.
fn account(lock: &VolumeLock, dir: &Path) -> Result<(), AuditError> {
    lock.kernel_account().map_err(|source| AuditError::Io {
        path: dir.to_owned(),
        source,
    })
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
