//! The LISA domain on disk (T08 §4.8 step 6, T11 §4.12): make the tracked
//! files under `LISA_HOME` hold what a generation says.
//!
//! `lisa` can write in some of these directories (`skills/<slug>/` is 2770
//! without the sticky bit; the root and `skills/` take new entries), so it
//! can put a symbolic link or a directory where a tracked file or
//! directory belongs. Every step therefore goes through directory handles
//! opened with `O_NOFOLLOW`: nothing here is ever reached through a link,
//! and a link where a directory belongs is refused, not followed.

use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use andromeda_lisa::layout::{Account, Category, classify};
use rustix::fs::{AtFlags, CWD, FileType, Gid, Mode, OFlags};
use rustix::io::Errno;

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
    /// Something other than a plain directory or file sits on the path.
    #[error("{path}: {why}")]
    Unsafe { path: String, why: String },
    /// A generation names a path that is not generation content.
    #[error("{path}: not generation content ({category:?})")]
    NotTracked { path: String, category: Category },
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

fn open_root(root: &Path) -> Result<OwnedFd, LisaError> {
    rustix::fs::openat(CWD, root, DIR_FLAGS, Mode::empty()).map_err(|err| LisaError::Io {
        path: root.display().to_string(),
        source: err.into(),
    })
}

/// `None` when a directory on the way is missing and `create` is not given.
fn walk(root: &Path, path: &str, create: Option<Groups>) -> Result<Option<Walk>, LisaError> {
    let segments: Vec<String> = path.split('/').map(str::to_owned).collect();
    let mut dirs = vec![open_root(root)?];
    for depth in 0..segments.len().saturating_sub(1) {
        let prefix = segments[..=depth].join("/");
        let segment = segments[depth].as_str();
        let parent = &dirs[depth];
        let opened = match rustix::fs::openat(parent, segment, DIR_FLAGS, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => match create {
                None => return Ok(None),
                Some(groups) => make_dir(parent, segment, &prefix, groups)?,
            },
            Err(Errno::LOOP | Errno::NOTDIR) => {
                return Err(LisaError::Unsafe {
                    path: prefix,
                    why: "is a symbolic link or a file where a directory belongs".into(),
                });
            }
            Err(err) => return Err(io_err(&prefix)(err)),
        };
        dirs.push(opened);
    }
    Ok(Some(Walk { dirs, segments }))
}

/// A directory with the group and mode T11 gives `prefix`.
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
    let dir_mode = ownership.dir_mode.unwrap_or(0o750);
    rustix::fs::mkdirat(parent, name, mode(0o700)).map_err(io_err(prefix))?;
    let fd = rustix::fs::openat(parent, name, DIR_FLAGS, Mode::empty()).map_err(io_err(prefix))?;
    // The group first: changing it may clear the set-group-ID bit.
    rustix::fs::fchown(&fd, None, Some(Gid::from_raw(groups.of(ownership.group))))
        .map_err(io_err(prefix))?;
    rustix::fs::fchmod(&fd, mode(dir_mode)).map_err(io_err(prefix))?;
    rustix::fs::fsync(parent).map_err(io_err(prefix))?;
    Ok(fd)
}

/// What is at `path` now: `None` when absent. A link, a directory or
/// anything but a regular file there is refused.
pub(crate) fn read(root: &Path, path: &str) -> Result<Option<Vec<u8>>, LisaError> {
    let Some(walk) = walk(root, path, None)? else {
        return Ok(None);
    };
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = match rustix::fs::openat(walk.parent(), walk.name(), flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => {
            return Err(LisaError::Unsafe {
                path: path.to_owned(),
                why: "is a symbolic link".into(),
            });
        }
        Err(err) => return Err(io_err(path)(err)),
    };
    let stat = rustix::fs::fstat(&fd).map_err(io_err(path))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(LisaError::Unsafe {
            path: path.to_owned(),
            why: "is not a regular file".into(),
        });
    }
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .read_to_end(&mut bytes)
        .map_err(|source| LisaError::Io {
            path: path.to_owned(),
            source,
        })?;
    Ok(Some(bytes))
}

/// Before anything is written: every path is generation content, reached
/// without links, and holds what `before` says. Returns the paths whose
/// content differs (drift, §4.9: left to the drift scan, never overwritten
/// here).
pub(crate) fn preflight(root: &Path, changes: &[Change]) -> Result<Vec<String>, LisaError> {
    let mut drifted = Vec::new();
    for change in changes {
        check_tracked(&change.path)?;
        let now = read(root, &change.path)?;
        if now.as_deref() != change.before.as_ref().map(|(_, b)| b.as_slice()) {
            drifted.push(change.path.clone());
        }
    }
    Ok(drifted)
}

/// A path and what it must hold.
pub(crate) type Target = (String, Option<(u32, Vec<u8>)>);

/// Make each path hold its target: write it (a temporary file renamed in
/// the same directory) or remove it, then remove directories left empty
/// below `skills/` and `plugins/`. Stops at the first failure.
pub(crate) fn align(root: &Path, groups: Groups, targets: &[Target]) -> Result<(), LisaError> {
    for (path, want) in targets {
        check_tracked(path)?;
        match want {
            Some((bits, bytes)) => put(root, groups, path, *bits, bytes)?,
            None => remove(root, path)?,
        }
    }
    Ok(())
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

fn put(root: &Path, groups: Groups, path: &str, bits: u32, bytes: &[u8]) -> Result<(), LisaError> {
    let walk = walk(root, path, Some(groups))?.ok_or_else(|| LisaError::Unsafe {
        path: path.to_owned(),
        why: "its directory could not be made".into(),
    })?;
    let (parent, name) = (walk.parent(), walk.name());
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
        // A directory in the way makes this fail; a link there is
        // replaced, never followed.
        rustix::fs::renameat(parent, tmp.as_str(), parent, name)?;
        rustix::fs::fsync(parent)
    })();
    if let Err(err) = written {
        let _ = rustix::fs::unlinkat(parent, tmp.as_str(), AtFlags::empty());
        return Err(io_err(path)(err));
    }
    Ok(())
}

fn remove(root: &Path, path: &str) -> Result<(), LisaError> {
    let Some(walk) = walk(root, path, None)? else {
        return Ok(());
    };
    match rustix::fs::unlinkat(walk.parent(), walk.name(), AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(Errno::ISDIR | Errno::PERM) => {
            return Err(LisaError::Unsafe {
                path: path.to_owned(),
                why: "is a directory where a file belongs".into(),
            });
        }
        Err(err) => return Err(io_err(path)(err)),
    }
    rustix::fs::fsync(walk.parent()).map_err(io_err(path))?;
    // Empty directories of the content go too; the root, `skills/` and
    // `plugins/` stay (T04's LISA preflight keeps them).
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
