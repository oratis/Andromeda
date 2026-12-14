//! Descriptor-only file work. Every step opens one path component in an
//! already open directory without following a link, so a directory that
//! another account controls cannot lead root anywhere else: a link where a
//! file or directory should be is refused, never followed (#319's rule for
//! work on the volume as root; Track C's "never follow links").

use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat};

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// A link is never followed: say so rather than "too many levels".
fn no_link(e: rustix::io::Errno) -> io::Error {
    if e == rustix::io::Errno::LOOP || e == rustix::io::Errno::NOTDIR {
        io::Error::other("a symbolic link or not a directory, which is never followed")
    } else {
        e.into()
    }
}

/// Open the directory at `path`, its last component without following a
/// link (the components above it are the configured volume path).
pub(crate) fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    rustix::fs::open(path, dir_flags(), Mode::empty()).map_err(no_link)
}

/// Open directory `name` in `dir`.
pub(crate) fn open_dir_at(dir: BorrowedFd<'_>, name: &str) -> io::Result<OwnedFd> {
    one(name)?;
    rustix::fs::openat(dir, name, dir_flags(), Mode::empty()).map_err(no_link)
}

/// Open the directory at the relative `path` below `dir`, one component at
/// a time.
pub(crate) fn open_dir_path(dir: BorrowedFd<'_>, path: &str) -> io::Result<OwnedFd> {
    let mut parts = path.split('/');
    let first = parts.next().unwrap_or("");
    let mut fd = open_dir_at(dir, first)?;
    for part in parts {
        fd = open_dir_at(fd.as_fd(), part)?;
    }
    Ok(fd)
}

/// Open regular file `name` in `dir` for reading: never a link, a device, a
/// fifo or a file with another name (a hard link could be anyone's file).
pub(crate) fn open_file_at(dir: BorrowedFd<'_>, name: &str) -> io::Result<(File, Stat)> {
    one(name)?;
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(no_link)?;
    let stat = rustix::fs::fstat(&fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(io::Error::other("not a regular file"));
    }
    if stat.st_nlink != 1 {
        return Err(io::Error::other(format!(
            "a file with {} names (a hard link)",
            stat.st_nlink
        )));
    }
    Ok((File::from(fd), stat))
}

/// What `name` in `dir` is, without following a link; `None` when absent.
pub(crate) fn stat_at(dir: BorrowedFd<'_>, name: &str) -> io::Result<Option<Stat>> {
    one(name)?;
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Whether `name` in `dir` (stat `stat`, not followed) is a mount point:
/// on another device than `dir`, or (Linux, where `statx` says) a mount
/// root, as a bind mount of the same filesystem is.
pub(crate) fn is_mount_point(dir: BorrowedFd<'_>, name: &str, stat: &Stat) -> io::Result<bool> {
    let parent = rustix::fs::fstat(dir)?;
    if dev(stat) != dev(&parent) {
        return Ok(true);
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{StatxAttributes, StatxFlags};
        match rustix::fs::statx(
            dir,
            name,
            AtFlags::NO_AUTOMOUNT | AtFlags::SYMLINK_NOFOLLOW,
            StatxFlags::empty(),
        ) {
            Ok(x) if x.stx_attributes_mask.contains(StatxAttributes::MOUNT_ROOT) => {
                return Ok(x.stx_attributes.contains(StatxAttributes::MOUNT_ROOT));
            }
            Ok(_) | Err(rustix::io::Errno::NOSYS) => {}
            Err(e) => return Err(e.into()),
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = name;
    Ok(false)
}

/// The kind of a stat.
pub(crate) fn kind(stat: &Stat) -> FileType {
    FileType::from_raw_mode(stat.st_mode)
}

/// Permission bits of a stat (`st_mode` is 16 bits on macOS, 32 on Linux).
#[allow(clippy::unnecessary_cast, clippy::cast_lossless)]
pub(crate) fn mode(stat: &Stat) -> u32 {
    (stat.st_mode as u32) & 0o7777
}

/// The device of a stat (signed on macOS).
#[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
pub(crate) fn dev(stat: &Stat) -> u64 {
    stat.st_dev as u64
}

/// `name` has the extension `ext` (exactly, as the stores write it).
pub(crate) fn has_ext(name: &str, ext: &str) -> bool {
    Path::new(name).extension().is_some_and(|e| e == ext)
}

/// The names in `dir`, sorted, `.` and `..` aside. A name that is not UTF-8
/// is refused (an archive path is UTF-8).
pub(crate) fn list(dir: BorrowedFd<'_>) -> io::Result<Vec<String>> {
    let fd = rustix::fs::openat(dir, ".", dir_flags(), Mode::empty())?;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::new(fd)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        let name = std::str::from_utf8(name)
            .map_err(|_| io::Error::other("a file name that is not UTF-8"))?;
        names.push(name.to_owned());
    }
    names.sort();
    Ok(names)
}

/// Make directory `name` in `dir` (it must not exist), owned by `uid:gid`
/// with `mode`, and open it.
pub(crate) fn mkdir_at(
    dir: BorrowedFd<'_>,
    name: &str,
    mode: u32,
    (uid, gid): (u32, u32),
) -> io::Result<OwnedFd> {
    one(name)?;
    rustix::fs::mkdirat(dir, name, Mode::from_raw_mode(0o700))?;
    let fd = open_dir_at(dir, name)?;
    own(&fd, mode, uid, gid)?;
    Ok(fd)
}

/// Create file `name` in `dir` (it must not exist), owned by `uid:gid` with
/// `mode`.
pub(crate) fn create_at(
    dir: BorrowedFd<'_>,
    name: &str,
    mode: u32,
    (uid, gid): (u32, u32),
) -> io::Result<File> {
    one(name)?;
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?;
    own(&fd, mode, uid, gid)?;
    Ok(File::from(fd))
}

/// Owner first, mode after: a change of owner can clear set-id bits.
fn own(fd: &OwnedFd, mode: u32, uid: u32, gid: u32) -> io::Result<()> {
    rustix::fs::fchown(
        fd,
        Some(rustix::process::Uid::from_raw(uid)),
        Some(rustix::process::Gid::from_raw(gid)),
    )?;
    #[allow(clippy::unnecessary_cast, clippy::cast_possible_truncation)]
    let raw = mode as rustix::fs::RawMode;
    rustix::fs::fchmod(fd, Mode::from_raw_mode(raw))?;
    Ok(())
}

/// Rename `from` in `from_dir` to `to` in `to_dir`.
pub(crate) fn rename_at(
    from_dir: BorrowedFd<'_>,
    from: &str,
    to_dir: BorrowedFd<'_>,
    to: &str,
) -> io::Result<()> {
    one(from)?;
    one(to)?;
    rustix::fs::renameat(from_dir, from, to_dir, to)?;
    Ok(())
}

/// Remove `name` in `dir` and everything below it, by descriptor; absent is
/// fine. A link is removed, never followed, and a mount point is never
/// descended into (#424 review): what is mounted there is another
/// filesystem's, and the removal stops with an error.
pub(crate) fn remove_tree_at(dir: BorrowedFd<'_>, name: &str) -> io::Result<()> {
    let Some(stat) = stat_at(dir, name)? else {
        return Ok(());
    };
    if kind(&stat) == FileType::Directory {
        if is_mount_point(dir, name, &stat)? {
            return Err(io::Error::other(format!(
                "{name} is a mount point, which is never removed"
            )));
        }
        let sub = open_dir_at(dir, name)?;
        for child in list(sub.as_fd())? {
            remove_tree_at(sub.as_fd(), &child)?;
        }
        rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR)?;
    } else {
        rustix::fs::unlinkat(dir, name, AtFlags::empty())?;
    }
    Ok(())
}

/// Sync a directory (or file) by descriptor.
pub(crate) fn sync(fd: BorrowedFd<'_>) -> io::Result<()> {
    rustix::fs::fsync(fd)?;
    Ok(())
}

/// `name` is one component: no `/`, not empty, `.` or `..`.
fn one(name: &str) -> io::Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(io::Error::other(format!(
            "{name:?} is not a single file name"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `/dev` is a mount of its own wherever these run (devfs on macOS,
    /// devtmpfs or a container's tmpfs on Linux); a fresh directory is not.
    #[test]
    fn a_mount_point_is_told_from_a_directory() {
        let root = open_dir(Path::new("/")).unwrap();
        let dev = stat_at(root.as_fd(), "dev").unwrap().unwrap();
        assert!(is_mount_point(root.as_fd(), "dev", &dev).unwrap());
        let tmp = tempfile::tempdir().unwrap();
        let dir = open_dir(tmp.path()).unwrap();
        mkdirat_plain(&dir, "sub");
        let sub = stat_at(dir.as_fd(), "sub").unwrap().unwrap();
        assert!(!is_mount_point(dir.as_fd(), "sub", &sub).unwrap());
    }

    fn mkdirat_plain(dir: &OwnedFd, name: &str) {
        rustix::fs::mkdirat(dir, name, Mode::from_raw_mode(0o700)).unwrap();
    }
}
