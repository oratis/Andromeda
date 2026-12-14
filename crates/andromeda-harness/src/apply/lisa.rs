//! The LISA domain on disk (T08 §4.8 step 6, T11 §4.12): make the tracked
//! files under `LISA_HOME` hold what a generation says.
//!
//! `lisa` can write in some of these directories (`skills/<slug>/` is 2770
//! without the sticky bit; the root and `skills/` take new entries), so it
//! can put a symbolic link, a file or a directory where a tracked file or
//! directory belongs, at any moment, also while an apply runs. Every step
//! therefore goes through directory handles opened with `O_NOFOLLOW`:
//! nothing here is ever reached through a link.
//!
//! Three kinds of access, by what the caller needs:
//! - **strict** (the preflight, the mismatch check): anything but plain
//!   directories of the kernel account and a regular file on the way is
//!   refused;
//! - **checked** (the forward pass of an apply): each path is compared with
//!   what generation N says right before it is written, so an edit `lisa`
//!   made after the preflight is never overwritten;
//! - **repairing** (undo and recovery): the kernel account owns every
//!   directory on a tracked path, so whatever `lisa` put in the way is
//!   removed (without following it) and the right entry made, and a path
//!   that cannot be reached is already absent. These never fail because of
//!   what `lisa` did, so a failed apply can always be put back.

use std::collections::BTreeSet;
use std::ffi::{CStr, CString};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use andromeda_lisa::layout::{Account, Category, SYSTEM_SKILL_PREFIX, classify, segments};
use andromeda_lisa::prepare::PLACEHOLDERS;
use rustix::fs::{AtFlags, CWD, FileType, Gid, Mode, OFlags};
use rustix::io::Errno;

/// Largest tracked file read here: the largest file a change can put
/// (T08-5, `MAX_FILE_BYTES`). A bigger one is a difference without being
/// read, so `lisa` cannot make the kernel read a huge (sparse) file.
const MAX_READ: u64 = crate::change::MAX_FILE_BYTES as u64;

/// The group ids of the two accounts that own LISA-domain files (00 §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Groups {
    /// The group of `andromeda`.
    pub kernel: u32,
    /// The group of `lisa`.
    pub harness: u32,
}

impl Groups {
    const fn of(self, account: Account) -> u32 {
        match account {
            Account::Kernel => self.kernel,
            Account::Harness => self.harness,
        }
    }
}

/// The mode bits a placeholder is given, as for any file that is not
/// executable (T11's table gives the root files 0640).
pub(crate) const PLACEHOLDER_MODE: u32 = 0o644;

/// T11's placeholder for a root file the kernel keeps (`mcp.json`,
/// `channels.json`, `heartbeat.json`). T11 §4.12: these files always
/// exist, so `lisa` can never create one in the root it may write to; a
/// generation without one holds the placeholder there, and deleting one
/// writes the placeholder instead of removing the file.
pub(crate) fn placeholder(path: &str) -> Option<&'static [u8]> {
    PLACEHOLDERS
        .iter()
        .find(|(name, _)| *name == path)
        .map(|(_, text)| text.as_bytes())
}

/// What a generation's content for `path` (or its absence) means on disk:
/// absence of a kept root file is its placeholder.
pub(crate) fn on_disk(path: &str, content: Option<(u32, Vec<u8>)>) -> Option<(u32, Vec<u8>)> {
    content.or_else(|| placeholder(path).map(|text| (PLACEHOLDER_MODE, text.to_vec())))
}

/// A path under the Ring 0 skill prefix, `skills/andromeda-*` and below
/// (T11 §4.12: anything there that is not the factory's is removed by the
/// drift scan). Never `plugins/andromeda/**`.
pub(crate) fn system_skill(path: &str) -> bool {
    let mut parts = path.split('/');
    parts.next() == Some("skills")
        && parts
            .next()
            .is_some_and(|slug| slug.starts_with(SYSTEM_SKILL_PREFIX))
}

/// One tracked path and its content on either side of a switch: mode bits
/// and bytes, or absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Change {
    /// Relative to `LISA_HOME`.
    pub path: String,
    pub before: Option<(u32, Vec<u8>)>,
    pub after: Option<(u32, Vec<u8>)>,
}

/// Why the LISA domain could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum LisaError {
    /// Something other than a plain directory or file of the kernel
    /// account sits on the path (strict access only).
    #[error("{path}: {why}")]
    Unsafe { path: String, why: String },
    /// A generation names a path that is not generation content.
    #[error("{path}: not generation content ({category:?})")]
    NotTracked { path: String, category: Category },
    /// The path no longer holds what generation N says (checked access):
    /// `lisa` changed it after the preflight. Nothing was written to it.
    #[error("{path}: changed since the preflight")]
    Drift { path: String },
    /// A directory did not get the mode T11 gives it (a set-group-ID bit
    /// the system dropped, for example).
    #[error("{path}: mode {have:o} instead of {want:o}")]
    ModeNotApplied { path: String, want: u32, have: u32 },
    #[error("{path}: {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
}

fn io_err(path: &str) -> impl FnOnce(Errno) -> LisaError + '_ {
    move |err| LisaError::Io {
        path: path.to_owned(),
        source: err.into(),
    }
}

fn errno(err: &io::Error) -> Errno {
    Errno::from_io_error(err).unwrap_or(Errno::IO)
}

#[allow(clippy::cast_possible_truncation)] // mode bits fit every platform's mode_t
fn mode(bits: u32) -> Mode {
    Mode::from_raw_mode(bits as rustix::fs::RawMode)
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// `ELOOP` for a link opened with `O_NOFOLLOW` (`EMLINK` on FreeBSD),
/// `ENOTDIR` for a file where a directory is expected.
const fn blocked(err: Errno) -> bool {
    matches!(err, Errno::LOOP | Errno::NOTDIR | Errno::MLINK)
}

/// The kernel account may not open it: a directory or file `lisa` closed
/// to it (0700, 0000).
const fn denied(err: Errno) -> bool {
    matches!(err, Errno::ACCESS | Errno::PERM)
}

/// Only protected and free content is generation content (T11 §4.12).
fn check_tracked(path: &str) -> Result<(), LisaError> {
    let class = classify(Path::new(path)).map_err(|err| LisaError::Unsafe {
        path: path.to_owned(),
        why: err.to_string(),
    })?;
    match class.category {
        Category::Protected | Category::Free => Ok(()),
        category => Err(LisaError::NotTracked {
            path: path.to_owned(),
            category,
        }),
    }
}

/// The directory handles from `LISA_HOME` down to the parent of a path.
struct Walk {
    /// `dirs[0]` is `LISA_HOME`, `dirs[i]` the directory `segments[i - 1]`.
    dirs: Vec<OwnedFd>,
    segments: Vec<String>,
}

impl Walk {
    fn parent(&self) -> &OwnedFd {
        &self.dirs[self.dirs.len() - 1]
    }

    fn name(&self) -> &str {
        self.segments.last().map_or("", String::as_str)
    }
}

/// How far a walk got.
enum Reach {
    Reached(Walk),
    /// A directory on the way does not exist.
    Missing,
    /// Something other than a directory is on the way.
    Blocked,
}

#[derive(Clone, Copy)]
enum WalkMode {
    /// Refuse anything but kernel-owned directories on the way.
    Strict,
    /// Stop at what is not a directory.
    Look,
    /// As `Look`, and a directory not the kernel account's is drift: `lisa`
    /// replaced it after the preflight (the forward pass stops there).
    Checked,
    /// Make missing directories, replace what is in their way.
    Repair(Groups),
}

pub(crate) fn open_root(root: &Path) -> Result<OwnedFd, LisaError> {
    rustix::fs::openat(CWD, root, DIR_FLAGS, Mode::empty()).map_err(|err| LisaError::Io {
        path: root.display().to_string(),
        source: err.into(),
    })
}

fn walk(root: &Path, path: &str, how: WalkMode) -> Result<Reach, LisaError> {
    let segments: Vec<String> = path.split('/').map(str::to_owned).collect();
    let mut dirs = vec![open_root(root)?];
    for depth in 0..segments.len().saturating_sub(1) {
        let prefix = segments[..=depth].join("/");
        let segment = segments[depth].as_str();
        let parent = &dirs[depth];
        let opened = match rustix::fs::openat(parent, segment, DIR_FLAGS, Mode::empty()) {
            Ok(fd) if kernel_owned(&fd, &prefix)? => fd,
            Ok(fd) => match how {
                WalkMode::Strict => {
                    return Err(LisaError::Unsafe {
                        path: prefix,
                        why: "is not the kernel account's directory".into(),
                    });
                }
                WalkMode::Look => fd,
                WalkMode::Checked => return Err(LisaError::Drift { path: prefix }),
                WalkMode::Repair(groups) => {
                    drop(fd);
                    remove_entry(parent, segment, &prefix)?;
                    make_dir(parent, segment, &prefix, groups)?
                }
            },
            Err(Errno::NOENT) => match how {
                WalkMode::Strict | WalkMode::Look | WalkMode::Checked => return Ok(Reach::Missing),
                WalkMode::Repair(groups) => make_dir(parent, segment, &prefix, groups)?,
            },
            Err(err) if blocked(err) => match how {
                WalkMode::Strict => {
                    return Err(LisaError::Unsafe {
                        path: prefix,
                        why: "is a symbolic link or a file where a directory belongs".into(),
                    });
                }
                WalkMode::Look | WalkMode::Checked => return Ok(Reach::Blocked),
                WalkMode::Repair(groups) => {
                    remove_entry(parent, segment, &prefix)?;
                    make_dir(parent, segment, &prefix, groups)?
                }
            },
            // A directory closed to the kernel account (#243 re-review: it
            // failed every undo and recovery as an I/O error).
            Err(err) if denied(err) => match how {
                WalkMode::Strict => {
                    return Err(LisaError::Unsafe {
                        path: prefix,
                        why: "is a directory the kernel account cannot open".into(),
                    });
                }
                WalkMode::Look => return Ok(Reach::Blocked),
                WalkMode::Checked => return Err(LisaError::Drift { path: prefix }),
                WalkMode::Repair(groups) => {
                    remove_entry(parent, segment, &prefix)?;
                    make_dir(parent, segment, &prefix, groups)?
                }
            },
            Err(err) => return Err(io_err(&prefix)(err)),
        };
        dirs.push(opened);
    }
    Ok(Reach::Reached(Walk { dirs, segments }))
}

/// Whether the directory at `prefix` belongs to the kernel account where
/// T11 says it does. A directory T11 gives no owner passes.
fn kernel_owned(fd: &OwnedFd, prefix: &str) -> Result<bool, LisaError> {
    let wants_kernel = classify(Path::new(prefix))
        .ok()
        .and_then(|c| c.ownership)
        .and_then(|o| o.owner)
        == Some(Account::Kernel);
    if !wants_kernel {
        return Ok(true);
    }
    let stat = rustix::fs::fstat(fd).map_err(io_err(prefix))?;
    Ok(stat.st_uid == rustix::process::geteuid().as_raw())
}

/// A directory with the group and mode T11 gives `prefix`, checked.
fn make_dir(
    parent: &OwnedFd,
    name: &str,
    prefix: &str,
    groups: Groups,
) -> Result<OwnedFd, LisaError> {
    let ownership = classify(Path::new(prefix))
        .ok()
        .and_then(|c| c.ownership)
        .ok_or_else(|| LisaError::Unsafe {
            path: prefix.to_owned(),
            why: "no directory belongs here".into(),
        })?;
    let want = ownership.dir_mode.unwrap_or(0o750);
    rustix::fs::mkdirat(parent, name, mode(0o700)).map_err(io_err(prefix))?;
    let fd = rustix::fs::openat(parent, name, DIR_FLAGS, Mode::empty()).map_err(io_err(prefix))?;
    // The group first: changing it may clear the set-group-ID bit.
    rustix::fs::fchown(&fd, None, Some(Gid::from_raw(groups.of(ownership.group))))
        .map_err(io_err(prefix))?;
    rustix::fs::fchmod(&fd, mode(want)).map_err(io_err(prefix))?;
    #[allow(
        clippy::useless_conversion,
        reason = "st_mode is u32 on Linux but u16 on macOS"
    )]
    let have = u32::from(rustix::fs::fstat(&fd).map_err(io_err(prefix))?.st_mode) & 0o7777;
    if have != want {
        return Err(LisaError::ModeNotApplied {
            path: prefix.to_owned(),
            want,
            have,
        });
    }
    rustix::fs::fsync(parent).map_err(io_err(prefix))?;
    Ok(fd)
}

/// Remove whatever is at `name` in `parent`, never following a link: a
/// file or a link is unlinked, a directory emptied the same way first
/// ([`remove_tree`]). What the kernel account cannot empty is moved aside
/// instead ([`move_aside`], #243 re-review): the name is free either way.
fn remove_entry(parent: &OwnedFd, name: &str, path: &str) -> Result<(), LisaError> {
    let name = CString::new(name).map_err(|_| LisaError::Unsafe {
        path: path.to_owned(),
        why: "has a NUL byte".into(),
    })?;
    remove_tree(parent, &name, path, Closed::MoveAside)
}

/// What [`remove_tree`] does with a directory the kernel account cannot
/// empty.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Closed {
    /// Move it aside (the apply's undo and recovery, which must free the
    /// name: #243 re-review).
    MoveAside,
    /// Fail (a drift revert: what is moved aside would be drift again, so
    /// the failure is what the daemon escalates, §4.9).
    Fail,
}

/// How many names one read of a directory takes while it is emptied.
const REMOVE_BATCH: usize = 1024;

/// How many reads emptying one directory takes at most: `lisa` adding
/// entries as fast as they go would otherwise keep the store lock held
/// for good (#250 re-review NOTE). Past it the directory counts as not
/// empty (moved aside, or a failure).
const REMOVE_ROUNDS: usize = 4 * MAX_SCAN_ENTRIES / REMOVE_BATCH;

/// Remove `name` in `parent` and everything below it, never following a
/// link: a file or a link goes with its name, a directory is emptied
/// first. `lisa` can nest directories without limit and fill one with
/// millions of entries, so neither costs more than a bound here:
/// - a directory [`MAX_DEPTH`] levels below `name` is moved up into
///   `parent` under a temporary name and emptied from there, so the
///   descriptors and stack frames held stay below [`MAX_DEPTH`];
/// - names are read [`REMOVE_BATCH`] at a time, raw (a name that is not
///   UTF-8 is removed like any other).
///
/// With [`Closed::MoveAside`], a directory the kernel account does not own
/// or cannot list (`lisa` closed it: 0700, 0000), or one that is not empty
/// at the end (`lisa` added an entry meanwhile, or something below was
/// moved aside), is not recursed into but moved aside in the directory that
/// holds it, which is the kernel account's ([`move_aside`], #243 re-review:
/// recursing into one failed with `EACCES`, and every undo and recovery
/// after it). With [`Closed::Fail`] that is an error.
///
/// A temporary name left by a crash (`.andromeda-removing-*`) is drift the
/// next scan reports.
fn remove_tree(parent: &OwnedFd, name: &CStr, path: &str, closed: Closed) -> Result<(), LisaError> {
    let mut remover = Remover {
        top: parent,
        parked: Vec::new(),
        count: 0,
        closed,
    };
    remover.remove(parent, name, path, 0)?;
    // A bound on the parked directories too: `lisa` nesting new ones into
    // them as fast as they go would otherwise keep the lock held (#250
    // re-review NOTE).
    for _ in 0..MAX_SCAN_ENTRIES {
        let Some(parked) = remover.parked.pop() else {
            return Ok(());
        };
        remover.remove(parent, &parked, path, 0)?;
    }
    if remover.parked.is_empty() {
        return Ok(());
    }
    Err(LisaError::Unsafe {
        path: path.to_owned(),
        why: "keeps growing while it is removed".into(),
    })
}

struct Remover<'a> {
    top: &'a OwnedFd,
    /// Directories moved up into `top`, still to be removed.
    parked: Vec<CString>,
    count: u64,
    closed: Closed,
}

impl Remover<'_> {
    fn remove(
        &mut self,
        dir: &OwnedFd,
        name: &CStr,
        path: &str,
        depth: usize,
    ) -> Result<(), LisaError> {
        // A link or a file goes with its name; only a directory is entered.
        match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => return Ok(()),
            // A directory: Linux says EISDIR, macOS and the BSDs EPERM.
            Err(Errno::ISDIR | Errno::PERM) => {}
            Err(err) => return Err(io_err(path)(err)),
        }
        if depth >= MAX_DEPTH {
            let parked = CString::new(format!(
                ".andromeda-removing-{}-{}",
                std::process::id(),
                self.count
            ))
            .unwrap_or_default();
            self.count += 1;
            return match rustix::fs::renameat(dir, name, self.top, parked.as_c_str()) {
                Ok(()) => {
                    self.parked.push(parked);
                    Ok(())
                }
                Err(Errno::NOENT) => Ok(()),
                Err(err) => Err(io_err(path)(err)),
            };
        }
        let sub = match rustix::fs::openat(dir, name, DIR_FLAGS, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(()),
            // Replaced by a link or a file meanwhile: that goes, unfollowed.
            Err(err) if blocked(err) => {
                return match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
                    Ok(()) | Err(Errno::NOENT) => Ok(()),
                    Err(err) => Err(io_err(path)(err)),
                };
            }
            Err(err) if denied(err) && self.closed == Closed::MoveAside => {
                return move_aside(dir, name, path);
            }
            Err(err) => return Err(io_err(path)(err)),
        };
        // Only the kernel account's own directory is entered.
        if self.closed == Closed::MoveAside
            && rustix::fs::fstat(&sub).map_err(io_err(path))?.st_uid
                != rustix::process::geteuid().as_raw()
        {
            drop(sub);
            return move_aside(dir, name, path);
        }
        // Each read starts from the top again: what was removed is gone,
        // and every name either goes, is moved aside, or fails the removal.
        for _ in 0..REMOVE_ROUNDS {
            let (batch, _) = match raw_names(&sub, REMOVE_BATCH) {
                Ok(read) => read,
                Err(err) if denied(err) && self.closed == Closed::MoveAside => {
                    drop(sub);
                    return move_aside(dir, name, path);
                }
                Err(err) => return Err(io_err(path)(err)),
            };
            // What was moved aside here stays (the directory then goes aside
            // too): it is not taken again.
            let batch: Vec<CString> = batch
                .into_iter()
                .filter(|child| {
                    self.closed != Closed::MoveAside
                        || !child.to_bytes().starts_with(ASIDE.as_bytes())
                })
                .collect();
            if batch.is_empty() {
                break;
            }
            for child in batch {
                let shown = format!("{path}/{}", child.to_string_lossy());
                self.remove(&sub, &child, &shown, depth + 1)?;
            }
        }
        drop(sub);
        match rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            // Not empty: something was moved aside in it, or `lisa` added
            // an entry meanwhile. The whole directory goes aside.
            Err(Errno::NOTEMPTY | Errno::EXIST) if self.closed == Closed::MoveAside => {
                move_aside(dir, name, path)
            }
            Err(err) => Err(io_err(path)(err)),
        }
    }
}

/// Where [`move_aside`] puts what it moves: a name T11 does not track, so
/// the drift scan (T08-13) reports it; apart from the names
/// [`remove_tree`] parks directories under while it removes them.
const ASIDE: &str = ".andromeda-removing-aside-";

/// Move `name` out of the way within `parent`, a directory of the kernel
/// account's, which may rename anything in it, under a fresh [`ASIDE`]
/// name. Nothing is replaced: a name taken is skipped.
fn move_aside(parent: &OwnedFd, name: &CStr, path: &str) -> Result<(), LisaError> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    for _ in 0..64 {
        let aside = format!(
            "{ASIDE}{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        match rustix::fs::statat(parent, aside.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => {}
            Ok(_) => continue,
            Err(err) => return Err(io_err(path)(err)),
        }
        match rustix::fs::renameat(parent, name, parent, aside.as_str()) {
            Ok(()) | Err(Errno::NOENT) => return Ok(()),
            // The name was taken meanwhile.
            Err(Errno::EXIST | Errno::NOTEMPTY | Errno::ISDIR | Errno::NOTDIR) => {}
            Err(err) => return Err(io_err(path)(err)),
        }
    }
    Err(LisaError::Unsafe {
        path: path.to_owned(),
        why: "could not be moved out of the way".into(),
    })
}

/// What a path holds.
#[derive(Debug, PartialEq, Eq)]
enum Found {
    Absent,
    File(Vec<u8>),
    /// A regular file of this size, not read: it cannot be what is wanted.
    Sized(u64),
    /// A link, a directory or a special file.
    Other,
}

/// Look at `path`: what is there, reading a regular file only when its size
/// is `want_len` (or at most [`MAX_READ`] when `want_len` is `None`).
fn look(root: &Path, path: &str, how: WalkMode, want_len: Option<u64>) -> Result<Found, LisaError> {
    let walk = match walk(root, path, how)? {
        Reach::Reached(walk) => walk,
        Reach::Missing | Reach::Blocked => return Ok(Found::Absent),
    };
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = match rustix::fs::openat(walk.parent(), walk.name(), flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(Found::Absent),
        Err(err) if blocked(err) || denied(err) => return Ok(Found::Other),
        Err(err) => return Err(io_err(path)(err)),
    };
    let stat = rustix::fs::fstat(&fd).map_err(io_err(path))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Ok(Found::Other);
    }
    let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
    if size != want_len.unwrap_or(size) || size > MAX_READ {
        return Ok(Found::Sized(size));
    }
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(MAX_READ + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| LisaError::Io {
            path: path.to_owned(),
            source,
        })?;
    Ok(Found::File(bytes))
}

/// Whether what is at `path` is `want`.
fn holds(found: &Found, want: Option<&[u8]>) -> bool {
    match (found, want) {
        (Found::Absent, None) => true,
        (Found::File(have), Some(want)) => have.as_slice() == want,
        _ => false,
    }
}

/// Strictly: whether `path` holds `want`. A link, a directory or a file
/// where a directory belongs, or a directory not the kernel account's, on
/// the way or at the path, is refused.
pub(crate) fn strict_holds(
    root: &Path,
    path: &str,
    want: Option<&[u8]>,
) -> Result<bool, LisaError> {
    let found = look(root, path, WalkMode::Strict, want.map(|w| w.len() as u64))?;
    if found == Found::Other {
        return Err(LisaError::Unsafe {
            path: path.to_owned(),
            why: "is a symbolic link, a directory or a special file".into(),
        });
    }
    Ok(holds(&found, want))
}

/// Before anything is written: every path is generation content, reached
/// strictly, and holds what `before` says. Returns the paths whose content
/// differs (drift, §4.9: left to the drift scan, never overwritten here).
pub(crate) fn preflight(root: &Path, changes: &[Change]) -> Result<Vec<String>, LisaError> {
    let mut drifted = Vec::new();
    for change in changes {
        check_tracked(&change.path)?;
        let before = change.before.as_ref().map(|(_, b)| b.as_slice());
        if !strict_holds(root, &change.path, before)? {
            drifted.push(change.path.clone());
        }
    }
    Ok(drifted)
}

/// What a tracked path holds on disk now, reached strictly: the `before`
/// of a rollback from a generation whose own content cannot be read (T08
/// §4.10). A directory, a link or a special file there is refused.
pub(crate) fn disk_content(root: &Path, path: &str) -> Result<Option<(u32, Vec<u8>)>, LisaError> {
    check_tracked(path)?;
    match look(root, path, WalkMode::Strict, None)? {
        Found::Absent => Ok(None),
        Found::File(bytes) => Ok(Some((expected_mode(path, 0o644), bytes))),
        Found::Sized(_) | Found::Other => Err(LisaError::Unsafe {
            path: path.to_owned(),
            why: "not a regular file of the kernel account".into(),
        }),
    }
}

/// The order a set of changes is written in: removals first, the deepest
/// first, then the rest by path, so a file that replaces a directory (or
/// the other way round) in one change finds its place free.
pub(crate) fn order(changes: &[Change]) -> Vec<usize> {
    let mut removals: Vec<usize> = (0..changes.len())
        .filter(|i| changes[*i].after.is_none())
        .collect();
    removals.sort_by(|a, b| changes[*b].path.cmp(&changes[*a].path));
    let puts = (0..changes.len()).filter(|i| changes[*i].after.is_some());
    removals.into_iter().chain(puts).collect()
}

/// The forward pass of step 6, in [`order`]: each path is checked against
/// `before` right before it is written, so an edit `lisa` made since the
/// preflight is never overwritten (the window left is between that check
/// and the rename). Returns the indices written; on failure, the error and
/// the indices written before it, for [`undo`].
pub(crate) fn forward(
    root: &Path,
    groups: Groups,
    changes: &[Change],
) -> Result<Vec<usize>, (LisaError, Vec<usize>)> {
    let mut written = Vec::new();
    for i in order(changes) {
        let change = &changes[i];
        let step = (|| {
            check_tracked(&change.path)?;
            let before = change.before.as_ref().map(|(_, b)| b.as_slice());
            let found = look(
                root,
                &change.path,
                WalkMode::Checked,
                before.map(|b| b.len() as u64),
            )?;
            if !holds(&found, before) {
                return Err(LisaError::Drift {
                    path: change.path.clone(),
                });
            }
            set(root, groups, &change.path, change.after.as_ref())
        })();
        if let Err(err) = step {
            return Err((err, written));
        }
        written.push(i);
    }
    Ok(written)
}

/// Put back what [`forward`] wrote (`written`, in reverse), repairing.
pub(crate) fn undo(
    root: &Path,
    groups: Groups,
    changes: &[Change],
    written: &[usize],
) -> Result<(), LisaError> {
    for i in written.iter().rev() {
        let change = &changes[*i];
        set(root, groups, &change.path, change.before.as_ref())?;
    }
    Ok(())
}

/// A path and what it must hold.
pub(crate) type Target = (String, Option<(u32, Vec<u8>)>);

/// Make each path hold its target, repairing (recovery). Removals first.
pub(crate) fn align(root: &Path, groups: Groups, targets: &[Target]) -> Result<(), LisaError> {
    for (path, _) in targets {
        check_tracked(path)?;
    }
    write_targets(root, groups, targets)
}

/// As [`align`], for a revert of drift: generation content, and the
/// factory's system skills under `skills/andromeda-*` (T11 §4.12; the
/// drift scan puts them back between starts, where P3 does at a start).
pub(crate) fn restore(root: &Path, groups: Groups, targets: &[Target]) -> Result<(), LisaError> {
    for (path, _) in targets {
        if !system_skill(path) {
            check_tracked(path)?;
        }
    }
    write_targets(root, groups, targets)
}

fn write_targets(root: &Path, groups: Groups, targets: &[Target]) -> Result<(), LisaError> {
    let mut ordered: Vec<&Target> = targets.iter().collect();
    ordered.sort_by(|a, b| match (&a.1, &b.1) {
        (None, Some(_)) => std::cmp::Ordering::Less,
        (Some(_), None) => std::cmp::Ordering::Greater,
        (None, None) => b.0.cmp(&a.0),
        (Some(_), Some(_)) => a.0.cmp(&b.0),
    });
    for (path, want) in ordered {
        set(root, groups, path, want.as_ref())?;
    }
    Ok(())
}

/// Write or remove one path, repairing whatever is in the way.
fn set(
    root: &Path,
    groups: Groups,
    path: &str,
    want: Option<&(u32, Vec<u8>)>,
) -> Result<(), LisaError> {
    match want {
        Some((bits, bytes)) => put(root, groups, path, *bits, bytes),
        None => remove(root, path),
    }
}

/// The table's mode, plus execute wherever it grants read when the
/// generation marks the file executable; and the table's group.
fn file_mode(path: &str, manifest_mode: u32) -> (u32, Option<Account>) {
    let ownership = classify(Path::new(path)).ok().and_then(|c| c.ownership);
    let base = ownership.and_then(|o| o.file_mode).unwrap_or(0o644);
    let exec = if manifest_mode & 0o111 == 0 {
        0
    } else {
        (base & 0o444) >> 2
    };
    (base | exec, ownership.map(|o| o.group))
}

/// The mode bits [`align`] gives `path` for a generation's `manifest_mode`.
pub(crate) fn expected_mode(path: &str, manifest_mode: u32) -> u32 {
    file_mode(path, manifest_mode).0
}

fn put(root: &Path, groups: Groups, path: &str, bits: u32, bytes: &[u8]) -> Result<(), LisaError> {
    let Reach::Reached(walk) = walk(root, path, WalkMode::Repair(groups))? else {
        return Err(LisaError::Unsafe {
            path: path.to_owned(),
            why: "its directory could not be made".into(),
        });
    };
    let (parent, name) = (walk.parent(), walk.name());
    // A directory where the file belongs goes first: rename would refuse.
    if let Ok(stat) = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
        && FileType::from_raw_mode(stat.st_mode) == FileType::Directory
    {
        remove_entry(parent, name, path)?;
    }
    let tmp = format!(".{name}.andromeda-{}.tmp", std::process::id());
    match rustix::fs::unlinkat(parent, tmp.as_str(), AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(err) => return Err(io_err(path)(err)),
    }
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::openat(parent, tmp.as_str(), flags, mode(0o600)).map_err(io_err(path))?;
    let (want_mode, group) = file_mode(path, bits);
    let mut file = std::fs::File::from(fd);
    let written = (|| -> Result<(), Errno> {
        if let Some(group) = group {
            rustix::fs::fchown(&file, None, Some(Gid::from_raw(groups.of(group))))?;
        }
        rustix::fs::fchmod(&file, mode(want_mode))?;
        file.write_all(bytes).map_err(|e| errno(&e))?;
        rustix::fs::fsync(&file)?;
        // A link at the name is replaced, never followed.
        rustix::fs::renameat(parent, tmp.as_str(), parent, name)?;
        rustix::fs::fsync(parent)
    })();
    if let Err(err) = written {
        let _ = rustix::fs::unlinkat(parent, tmp.as_str(), AtFlags::empty());
        return Err(io_err(path)(err));
    }
    Ok(())
}

/// Remove a tracked path. One that cannot be reached (something not a
/// directory on the way) is already absent from the tree.
fn remove(root: &Path, path: &str) -> Result<(), LisaError> {
    let Reach::Reached(walk) = walk(root, path, WalkMode::Look)? else {
        return Ok(());
    };
    remove_entry(walk.parent(), walk.name(), path)?;
    rustix::fs::fsync(walk.parent()).map_err(io_err(path))?;
    remove_empty_parents(&walk)
}

/// Empty directories of the content go too; the root, `skills/` and
/// `plugins/` stay (T04's LISA preflight keeps them).
fn remove_empty_parents(walk: &Walk) -> Result<(), LisaError> {
    for depth in (1..walk.segments.len().saturating_sub(1)).rev() {
        let segment = walk.segments[depth].as_str();
        match rustix::fs::unlinkat(&walk.dirs[depth], segment, AtFlags::REMOVEDIR) {
            Ok(()) => {}
            Err(Errno::NOTEMPTY | Errno::EXIST | Errno::NOENT) => break,
            Err(err) => return Err(io_err(&walk.segments[..=depth].join("/"))(err)),
        }
    }
    Ok(())
}

// The drift scan (T08-13).

/// How deep, in segments below `LISA_HOME`, the drift scan descends: a
/// directory at this depth is reported whole. Removal holds at most as
/// many levels at once ([`remove_tree`]). `lisa` can nest directories
/// without limit, and each level costs a descriptor and a stack frame.
pub(crate) const MAX_DEPTH: usize = 32;

/// How many directory entries one drift scan looks at, on top of the
/// files of the generation: `lisa` can create entries without limit, and
/// the scan holds the store's lock. A directory below `skills/<slug>`
/// with more is reported whole; past the budget, nothing more is looked
/// at.
pub(crate) const MAX_SCAN_ENTRIES: usize = 16_384;

/// A regular file's owner, permission bits, size and number of names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStat {
    pub mode: u32,
    pub uid: u32,
    pub size: u64,
    pub links: u64,
}

/// What sits at a path, seen without following a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Node {
    Absent,
    File(FileStat),
    Link,
    Directory,
    /// A FIFO, socket or device.
    Other,
}

#[allow(clippy::useless_conversion)] // the stat field types differ by platform
fn node_of(stat: &rustix::fs::Stat) -> Node {
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => Node::File(FileStat {
            mode: u32::from(stat.st_mode) & 0o7777,
            uid: stat.st_uid,
            size: u64::try_from(stat.st_size).unwrap_or(0),
            links: u64::from(stat.st_nlink),
        }),
        FileType::Directory => Node::Directory,
        FileType::Symlink => Node::Link,
        _ => Node::Other,
    }
}

/// Where a path's directory stands.
pub(crate) enum Parent {
    /// A directory on the way does not exist: neither does the path.
    Missing,
    /// A directory on the way is a link or not a directory. The scan
    /// reports that directory itself; nothing below it is looked at.
    Blocked,
    /// The directory holding the path, opened without following links,
    /// and the path's last name.
    Open(OwnedFd, String),
}

pub(crate) fn parent(root: &Path, path: &str) -> Result<Parent, LisaError> {
    match walk(root, path, WalkMode::Look) {
        Ok(Reach::Missing) => Ok(Parent::Missing),
        Ok(Reach::Blocked) | Err(LisaError::Unsafe { .. }) => Ok(Parent::Blocked),
        Ok(Reach::Reached(mut walk)) => {
            let name = walk.segments.pop().unwrap_or_default();
            let dir = walk.dirs.pop().ok_or_else(|| LisaError::Unsafe {
                path: path.to_owned(),
                why: "has no directory".into(),
            })?;
            Ok(Parent::Open(dir, name))
        }
        Err(err) => Err(err),
    }
}

/// What `name` in `dir` is, without following it.
pub(crate) fn stat_at(dir: &OwnedFd, name: &str, path: &str) -> Result<Node, LisaError> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(node_of(&stat)),
        Err(Errno::NOENT) => Ok(Node::Absent),
        Err(err) => Err(io_err(path)(err)),
    }
}

/// Whether `name` in `dir` is a directory whose entries can all be read
/// within `limit`: one `lisa` closed to the kernel, or filled past the
/// limit, is not.
pub(crate) fn listable(dir: &OwnedFd, name: &str, path: &str, limit: usize) -> bool {
    match open_dir_at(dir, name, path) {
        Ok(Some(sub)) => matches!(raw_names(&sub, limit), Ok((_, false))),
        _ => false,
    }
}

/// `name` in `dir` opened as a directory, never through a link; `None`
/// when it is gone.
pub(crate) fn open_dir_at(
    dir: &OwnedFd,
    name: &str,
    path: &str,
) -> Result<Option<OwnedFd>, LisaError> {
    match rustix::fs::openat(dir, name, DIR_FLAGS, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP | Errno::NOTDIR) => Err(LisaError::Unsafe {
            path: path.to_owned(),
            why: "is a symbolic link or a file where a directory belongs".into(),
        }),
        Err(err) => Err(io_err(path)(err)),
    }
}

/// At most `limit` names in `dir`, without `.` and `..`, from its start
/// (a fresh descriptor each time); and whether there are more.
fn raw_names(dir: &OwnedFd, limit: usize) -> Result<(Vec<CString>, bool), Errno> {
    let mut stream = rustix::fs::Dir::read_from(dir)?;
    let mut out = Vec::new();
    while let Some(entry) = stream.read() {
        let name = entry?.file_name().to_owned();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        if out.len() == limit {
            return Ok((out, true));
        }
        out.push(name);
    }
    Ok((out, false))
}

/// At most `limit` names in `dir`, sorted, without `.` and `..`, and
/// whether there are more. A name that is not UTF-8 (so not a path T11
/// classifies) comes as `Err`, as its bytes.
pub(crate) fn names(
    dir: &OwnedFd,
    path: &str,
    limit: usize,
) -> Result<(Vec<Result<String, CString>>, bool), LisaError> {
    let (raw, more) = raw_names(dir, limit).map_err(io_err(path))?;
    let mut out: Vec<Result<String, CString>> = raw
        .into_iter()
        .map(|name| {
            name.into_string()
                .map_err(std::ffi::IntoStringError::into_cstring)
        })
        .collect();
    out.sort();
    Ok((out, more))
}

/// Whether `name` in `dir` is a directory with nothing in it.
pub(crate) fn empty_dir(dir: &OwnedFd, name: &str, path: &str) -> bool {
    match open_dir_at(dir, name, path) {
        Ok(Some(sub)) => matches!(raw_names(&sub, 1), Ok((names, false)) if names.is_empty()),
        _ => false,
    }
}

/// Rescue's clearing of `LISA_HOME` (F07 §3.8): remove everything under
/// `root` but the paths in `keep` (relative to it; each kept whole,
/// whatever it is now) and the directories on the way to them, which are
/// descended into, never removed; so are the directories in `structure`.
/// Through descriptors only, never through a link, with [`remove_tree`]
/// and [`Closed::MoveAside`]: a directory `lisa` closed is moved aside in
/// the kernel's directory that holds it. Returns the top of each removed
/// subtree, sorted.
pub(crate) fn remove_untracked(
    root: &Path,
    keep: &[String],
    structure: &[&str],
) -> Result<Vec<String>, LisaError> {
    let mut removed = Vec::new();
    walk_untracked(root, keep, structure, &mut |dir, raw, path| {
        remove_tree(dir, raw, path, Closed::MoveAside)?;
        removed.push(path.to_owned());
        Ok(())
    })?;
    removed.sort();
    Ok(removed)
}

/// What [`remove_untracked`] would remove, removing nothing (the same
/// walk): every entry it would remove, a removed directory and everything
/// in it, each with whether it is a directory, sorted. A directory that
/// cannot be opened is an error, never taken for an empty one. At most
/// [`MAX_SCAN_ENTRIES`] entries.
pub(crate) fn untracked(
    root: &Path,
    keep: &[String],
    structure: &[&str],
) -> Result<Vec<(String, bool)>, LisaError> {
    let mut found = Vec::new();
    walk_untracked(root, keep, structure, &mut |dir, raw, path| {
        list_tree(dir, raw, path, &mut found, 0)
    })?;
    found.sort();
    Ok(found)
}

/// `name` in `dir` and everything below it, into `found`.
fn list_tree(
    dir: &OwnedFd,
    raw: &CStr,
    path: &str,
    found: &mut Vec<(String, bool)>,
    depth: usize,
) -> Result<(), LisaError> {
    if found.len() >= MAX_SCAN_ENTRIES || depth >= MAX_DEPTH {
        return Err(LisaError::Unsafe {
            path: path.to_owned(),
            why: format!("holds more than {MAX_SCAN_ENTRIES} entries or is nested too deep"),
        });
    }
    let Ok(name) = raw.to_str() else {
        found.push((path.to_owned(), false));
        return Ok(());
    };
    if !matches!(stat_at(dir, name, path)?, Node::Directory) {
        found.push((path.to_owned(), false));
        return Ok(());
    }
    found.push((path.to_owned(), true));
    // A directory that cannot be opened is not taken for an empty one.
    let Some(sub) = open_dir_at(dir, name, path)? else {
        // Gone meanwhile.
        return Ok(());
    };
    let (entries, more) = names(&sub, path, MAX_SCAN_ENTRIES)?;
    if more {
        return Err(LisaError::Unsafe {
            path: path.to_owned(),
            why: format!("has more than {MAX_SCAN_ENTRIES} entries"),
        });
    }
    for entry in entries {
        let raw = match entry {
            Ok(name) => CString::new(name).map_err(|_| LisaError::Unsafe {
                path: path.to_owned(),
                why: "has a NUL in a name".into(),
            })?,
            Err(raw) => raw,
        };
        let below = format!("{path}/{}", raw.to_string_lossy());
        list_tree(&sub, &raw, &below, found, depth + 1)?;
    }
    Ok(())
}

/// The walk of [`remove_untracked`]: `untracked` is called for each entry
/// it does not keep (and so does not descend into).
fn walk_untracked(
    root: &Path,
    keep: &[String],
    structure: &[&str],
    untracked: &mut dyn FnMut(&OwnedFd, &CStr, &str) -> Result<(), LisaError>,
) -> Result<(), LisaError> {
    let keep: BTreeSet<&str> = keep.iter().map(String::as_str).collect();
    let mut on_way: BTreeSet<String> = structure.iter().map(|s| (*s).to_owned()).collect();
    for path in &keep {
        let mut at = 0;
        while let Some(slash) = path[at..].find('/') {
            on_way.insert(path[..at + slash].to_owned());
            at += slash + 1;
        }
    }
    let top = open_root(root)?;
    clear_below(&top, "", &keep, &on_way, untracked, 0)
}

fn clear_below(
    dir: &OwnedFd,
    prefix: &str,
    keep: &BTreeSet<&str>,
    on_way: &BTreeSet<String>,
    untracked: &mut dyn FnMut(&OwnedFd, &CStr, &str) -> Result<(), LisaError>,
    depth: usize,
) -> Result<(), LisaError> {
    let shown = if prefix.is_empty() { "." } else { prefix };
    if depth >= MAX_DEPTH {
        return Err(LisaError::Unsafe {
            path: shown.to_owned(),
            why: "is nested too deep to clear".into(),
        });
    }
    let (entries, more) = names(dir, shown, MAX_SCAN_ENTRIES)?;
    if more {
        return Err(LisaError::Unsafe {
            path: shown.to_owned(),
            why: format!("has more than {MAX_SCAN_ENTRIES} entries"),
        });
    }
    for entry in entries {
        let (raw, name) = match entry {
            Ok(name) => (
                CString::new(name.as_bytes()).map_err(|_| LisaError::Unsafe {
                    path: format!("{prefix}/{name}"),
                    why: "has a NUL in its name".into(),
                })?,
                name,
            ),
            // Not UTF-8: no path T11 classifies, so never kept.
            Err(raw) => {
                let name = raw.to_string_lossy().into_owned();
                (raw, name)
            }
        };
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if keep.contains(path.as_str()) {
            continue;
        }
        if on_way.contains(&path) && matches!(stat_at(dir, &name, &path)?, Node::Directory) {
            if let Some(sub) = open_dir_at(dir, &name, &path)? {
                clear_below(&sub, &path, keep, on_way, untracked, depth + 1)?;
            }
            continue;
        }
        untracked(dir, &raw, &path)?;
    }
    Ok(())
}

/// Remove the directory `name` in `dir` only if it is empty at that
/// moment: `unlinkat(REMOVEDIR)` refuses one with anything in it, so what
/// `lisa` writes between a check and the removal is not lost (#250
/// re-review). `false`: not empty, not a directory, or gone; left to the
/// next scan.
pub(crate) fn remove_empty_dir(dir: &OwnedFd, name: &str, path: &str) -> Result<bool, LisaError> {
    match rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR) {
        Ok(()) => {
            rustix::fs::fsync(dir).map_err(io_err(path))?;
            Ok(true)
        }
        Err(Errno::NOTEMPTY | Errno::EXIST | Errno::NOTDIR | Errno::NOENT) => Ok(false),
        Err(err) => Err(io_err(path)(err)),
    }
}

/// Remove the entry `name` (raw bytes: a name that is not UTF-8) in the
/// directory `parent` of `LISA_HOME` (`skills` or a directory below it), and
/// all below it, never following a link (#250 re-review: such names only
/// took the scan's budget, and nothing removed them).
pub(crate) fn remove_raw(root: &Path, parent: &str, name: &CStr) -> Result<bool, LisaError> {
    if parent != "skills" {
        if !parent.starts_with("skills/") {
            return Err(LisaError::Unsafe {
                path: parent.to_owned(),
                why: "only skills/ and what is below it are cleared of names that are not UTF-8"
                    .into(),
            });
        }
        // Plain segments only (no `.`, `..` or empty ones), a tracked path.
        check_revertable(parent)?;
    }
    let shown = format!("{parent}/{}", name.to_string_lossy());
    let Reach::Reached(walk) = walk(root, &format!("{parent}/x"), WalkMode::Look)? else {
        return Ok(false);
    };
    let dir = walk.parent();
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => return Ok(false),
        Err(err) => return Err(io_err(&shown)(err)),
        Ok(_) => {}
    }
    remove_tree(dir, name, &shown, Closed::Fail)?;
    rustix::fs::fsync(dir).map_err(io_err(&shown))?;
    Ok(true)
}

/// A regular file's content, or why it was not read.
pub(crate) enum Content {
    Bytes(FileStat, Vec<u8>),
    /// Over the limit: not read.
    TooLarge(FileStat),
    /// Not a regular file with a single name: never read. A second name
    /// may be a file outside `LISA_HOME` that `lisa` linked here.
    Not(Node),
}

/// Read `name` in `dir`, opened without following a link, if it is a
/// regular file with one name and at most `limit` bytes.
pub(crate) fn read_at(
    dir: &OwnedFd,
    name: &str,
    path: &str,
    limit: u64,
) -> Result<Content, LisaError> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = match rustix::fs::openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(Content::Not(Node::Absent)),
        Err(Errno::LOOP) => return Ok(Content::Not(Node::Link)),
        Err(err) => return Err(io_err(path)(err)),
    };
    let node = node_of(&rustix::fs::fstat(&fd).map_err(io_err(path))?);
    let stat = match node {
        Node::File(stat) if stat.links == 1 => stat,
        other => return Ok(Content::Not(other)),
    };
    if stat.size > limit {
        return Ok(Content::TooLarge(stat));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(stat.size).unwrap_or(0));
    std::fs::File::from(fd)
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| LisaError::Io {
            path: path.to_owned(),
            source,
        })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Ok(Content::TooLarge(stat));
    }
    Ok(Content::Bytes(stat, bytes))
}

/// The target a link names (read from the link, never followed), for the
/// audit; empty when it cannot be read.
pub(crate) fn link_target(dir: &OwnedFd, name: &str) -> String {
    rustix::fs::readlinkat(dir, name, Vec::new())
        .map(|target| target.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// A path the scan can have found: relative, no empty, `.` or `..` segment
/// (so no trailing slash), no NUL. Unlike a change's paths, any other
/// byte a name on disk may hold is allowed, so that a strange name `lisa`
/// chose can still be reverted.
fn plain(path: &str) -> Result<Vec<&str>, LisaError> {
    let bad = path.is_empty()
        || path.contains('\0')
        || path
            .split('/')
            .any(|segment| matches!(segment, "" | "." | ".."));
    if bad {
        return Err(LisaError::Unsafe {
            path: path.to_owned(),
            why: "not a plain relative path".into(),
        });
    }
    segments(Path::new(path)).map_err(|err| LisaError::Unsafe {
        path: path.to_owned(),
        why: err.to_string(),
    })
}

/// Only free content (`skills/<slug>/SKILL.md`) is adopted.
pub(crate) fn check_free(path: &str) -> Result<(), LisaError> {
    plain(path)?;
    match classify(Path::new(path)).map(|c| c.category) {
        Ok(Category::Free) => Ok(()),
        Ok(category) => Err(LisaError::NotTracked {
            path: path.to_owned(),
            category,
        }),
        Err(err) => Err(LisaError::Unsafe {
            path: path.to_owned(),
            why: err.to_string(),
        }),
    }
}

/// What a revert may remove or replace: generation content, a skill's own
/// directory (`skills/<slug>`), what T11 refuses (`tool.js`,
/// `approved.json`, a refused name: removed, T11 §4.2.4 P4) and anything
/// under the Ring 0 skill prefix `skills/andromeda-*` (T11 §4.12: what is
/// not the factory's is removed). Never `LISA_HOME`, `skills/` or
/// `plugins/` themselves, `plugins/andromeda/**`, a Ring 0 fixed path or
/// an untracked one.
pub(crate) fn check_revertable(path: &str) -> Result<(), LisaError> {
    let parts = plain(path)?;
    let category = classify(Path::new(path))
        .map_err(|err| LisaError::Unsafe {
            path: path.to_owned(),
            why: err.to_string(),
        })?
        .category;
    match (category, parts.as_slice()) {
        (Category::Protected | Category::Free | Category::Denied, _)
        | (Category::Structural, ["skills", _]) => Ok(()),
        (Category::Immutable, _) if system_skill(path) => Ok(()),
        (category, _) => Err(LisaError::NotTracked {
            path: path.to_owned(),
            category,
        }),
    }
}

/// Remove whatever is at `path`: a file, a link (never what it names), or
/// a directory and everything below it, each level opened without
/// following a link. Then the directories left empty below `skills/` and
/// `plugins/`.
pub(crate) fn remove_any(root: &Path, path: &str) -> Result<(), LisaError> {
    check_revertable(path)?;
    let Reach::Reached(walk) = walk(root, path, WalkMode::Look)? else {
        return Ok(());
    };
    let name = CString::new(walk.name()).map_err(|_| LisaError::Unsafe {
        path: path.to_owned(),
        why: "has a NUL byte".into(),
    })?;
    remove_tree(walk.parent(), &name, path, Closed::Fail)?;
    rustix::fs::fsync(walk.parent()).map_err(io_err(path))?;
    remove_empty_parents(&walk)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #250 re-review: an empty skill directory goes only while it is
    /// empty. One `lisa` wrote into after the check stays with what it
    /// holds; something else, or nothing, under the name is left alone.
    #[test]
    fn an_empty_directory_goes_only_while_empty() {
        let root = std::env::temp_dir().join(format!("andromeda-empty-dir-{}", std::process::id()));
        std::fs::create_dir_all(root.join("full")).unwrap();
        std::fs::create_dir_all(root.join("empty")).unwrap();
        std::fs::write(root.join("full/SKILL.md"), b"x").unwrap();
        std::fs::write(root.join("file"), b"x").unwrap();
        let dir = open_root(&root).unwrap();
        assert!(!remove_empty_dir(&dir, "full", "skills/full").unwrap());
        assert!(root.join("full/SKILL.md").exists());
        assert!(!remove_empty_dir(&dir, "file", "skills/file").unwrap());
        assert!(root.join("file").exists());
        assert!(!remove_empty_dir(&dir, "gone", "skills/gone").unwrap());
        assert!(remove_empty_dir(&dir, "empty", "skills/empty").unwrap());
        assert!(!root.join("empty").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
