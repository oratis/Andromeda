//! Read-only access to the host for posture probes (T07 §4.1).
//!
//! Every probe reads through [`HostFs`] and [`SysQuery`], so tests run the
//! same code against a fixture directory. Probes never fork, write, use the
//! network or need privileges.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Default read limit for a probed file.
pub const MAX_READ_BYTES: usize = 64 * 1024;

/// The type of a file, without following symlinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Regular,
    Dir,
    Symlink,
    CharDev { major: u32, minor: u32 },
    Other,
}

/// Read-only host filesystem.
pub trait HostFs: Send + Sync {
    /// Read a UTF-8 text file of at most `max_bytes`.
    ///
    /// # Errors
    /// The file is missing or unreadable, larger than `max_bytes`, or not UTF-8.
    fn read(&self, path: &Path, max_bytes: usize) -> io::Result<String>;
    fn exists(&self, path: &Path) -> bool;
    /// Entry names of a directory, sorted.
    ///
    /// # Errors
    /// The directory is missing or unreadable.
    fn list(&self, path: &Path) -> io::Result<Vec<String>>;
    fn kind(&self, path: &Path) -> Option<FileKind>;
    fn owner_uid(&self, path: &Path) -> Option<u32>;
}

/// Facts that are not files.
pub trait SysQuery: Send + Sync {
    /// The Landlock ABI the kernel offers, if any.
    fn landlock_abi(&self) -> Option<u8>;
    fn euid(&self) -> u32;
    fn available_parallelism(&self) -> Option<u32>;
}

/// Read a trimmed, non-empty value. Missing, oversized or empty files are `None`.
pub fn read_trimmed(fs: &dyn HostFs, path: &Path) -> Option<String> {
    fs.read(path, MAX_READ_BYTES)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn bounded(mut reader: impl Read, max_bytes: usize) -> io::Result<String> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take(u64::try_from(max_bytes).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("larger than {max_bytes} bytes"),
        ));
    }
    String::from_utf8(bytes).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

#[cfg(unix)]
fn kind_of(meta: &std::fs::Metadata) -> FileKind {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        FileKind::Symlink
    } else if file_type.is_dir() {
        FileKind::Dir
    } else if file_type.is_file() {
        FileKind::Regular
    } else if file_type.is_char_device() {
        let rdev = meta.rdev();
        // Linux `MAJOR`/`MINOR` encoding of `dev_t`.
        let major =
            u32::try_from(((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff)).unwrap_or(u32::MAX);
        let minor = u32::try_from((rdev & 0xff) | ((rdev >> 12) & !0xff)).unwrap_or(u32::MAX);
        FileKind::CharDev { major, minor }
    } else {
        FileKind::Other
    }
}

#[cfg(not(unix))]
fn kind_of(meta: &std::fs::Metadata) -> FileKind {
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        FileKind::Symlink
    } else if file_type.is_dir() {
        FileKind::Dir
    } else if file_type.is_file() {
        FileKind::Regular
    } else {
        FileKind::Other
    }
}

#[cfg(unix)]
fn owner_of(meta: &std::fs::Metadata) -> u32 {
    std::os::unix::fs::MetadataExt::uid(meta)
}

#[cfg(not(unix))]
fn owner_of(_meta: &std::fs::Metadata) -> u32 {
    0
}

/// The real host.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealFs;

impl HostFs for RealFs {
    fn read(&self, path: &Path, max_bytes: usize) -> io::Result<String> {
        bounded(std::fs::File::open(path)?, max_bytes)
    }

    fn exists(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok()
    }

    fn list(&self, path: &Path) -> io::Result<Vec<String>> {
        let mut names: Vec<String> = std::fs::read_dir(path)?
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        Ok(names)
    }

    fn kind(&self, path: &Path) -> Option<FileKind> {
        std::fs::symlink_metadata(path).ok().map(|m| kind_of(&m))
    }

    fn owner_uid(&self, path: &Path) -> Option<u32> {
        std::fs::symlink_metadata(path).ok().map(|m| owner_of(&m))
    }
}

/// Landlock ABI by kernel version (T06 §4.9.4); used only when the kernel
/// lists Landlock among its active security modules.
#[must_use]
pub fn landlock_abi_for_release(release: &str) -> Option<u8> {
    let mut parts = release
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .map(|p| p.parse::<u32>().ok());
    let version = (parts.next()??, parts.next()??);
    let table = [
        ((6, 12), 6),
        ((6, 10), 5),
        ((6, 7), 4),
        ((6, 2), 3),
        ((5, 19), 2),
        ((5, 13), 1),
    ];
    table
        .iter()
        .find(|(min, _)| version >= *min)
        .map(|(_, abi)| *abi)
}

/// Landlock ABI as far as files can tell: Landlock must be an active LSM,
/// and the ABI follows from the kernel release. The helper's report, which
/// comes from an actually restricted process, takes precedence (T07 §4.3.3).
pub fn landlock_abi_from_files(fs: &dyn HostFs) -> Option<u8> {
    let lsm = read_trimmed(fs, Path::new("/sys/kernel/security/lsm"))?;
    if !lsm.split(',').any(|m| m == "landlock") {
        return None;
    }
    landlock_abi_for_release(&read_trimmed(fs, Path::new("/proc/sys/kernel/osrelease"))?)
}

/// The real host's non-file facts.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealSys;

impl SysQuery for RealSys {
    fn landlock_abi(&self) -> Option<u8> {
        landlock_abi_from_files(&RealFs)
    }

    fn euid(&self) -> u32 {
        // Effective UID is the second field of `Uid:` in /proc/self/status.
        read_trimmed(&RealFs, Path::new("/proc/self/status"))
            .and_then(|status| {
                status
                    .lines()
                    .find_map(|l| l.strip_prefix("Uid:"))
                    .and_then(|ids| ids.split_whitespace().nth(1)?.parse().ok())
            })
            .unwrap_or(u32::MAX)
    }

    fn available_parallelism(&self) -> Option<u32> {
        std::thread::available_parallelism()
            .ok()
            .and_then(|n| u32::try_from(n.get()).ok())
    }
}

/// A fixture tree: the absolute path `/x` maps to `root/x`. Files are
/// reported as owned by `owner` (root by default) because fixtures cannot be
/// root-owned in a checkout. Every path a probe touches is recorded, so
/// tests can assert what was never read.
#[derive(Debug)]
pub struct FixtureFs {
    root: PathBuf,
    owner: u32,
    char_devices: BTreeMap<PathBuf, (u32, u32)>,
    touched: Mutex<Vec<PathBuf>>,
}

impl FixtureFs {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            owner: 0,
            char_devices: BTreeMap::new(),
            touched: Mutex::new(Vec::new()),
        }
    }

    /// Declare a character device that a checkout cannot contain.
    #[must_use]
    pub fn with_char_device(mut self, path: impl Into<PathBuf>, major: u32, minor: u32) -> Self {
        self.char_devices.insert(path.into(), (major, minor));
        self
    }

    /// Report every file as owned by `owner`.
    #[must_use]
    pub const fn with_owner(mut self, owner: u32) -> Self {
        self.owner = owner;
        self
    }

    /// Every path probed so far.
    pub fn touched(&self) -> Vec<PathBuf> {
        self.touched
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn map(&self, path: &Path) -> PathBuf {
        self.touched
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(path.to_owned());
        self.root.join(path.strip_prefix("/").unwrap_or(path))
    }
}

impl HostFs for FixtureFs {
    fn read(&self, path: &Path, max_bytes: usize) -> io::Result<String> {
        bounded(std::fs::File::open(self.map(path))?, max_bytes)
    }

    fn exists(&self, path: &Path) -> bool {
        self.char_devices.contains_key(path) || std::fs::symlink_metadata(self.map(path)).is_ok()
    }

    fn list(&self, path: &Path) -> io::Result<Vec<String>> {
        RealFs.list(&self.map(path))
    }

    fn kind(&self, path: &Path) -> Option<FileKind> {
        if let Some((major, minor)) = self.char_devices.get(path) {
            return Some(FileKind::CharDev {
                major: *major,
                minor: *minor,
            });
        }
        RealFs.kind(&self.map(path))
    }

    fn owner_uid(&self, path: &Path) -> Option<u32> {
        self.exists(path).then_some(self.owner)
    }
}

/// Non-file facts for a fixture.
#[derive(Debug, Clone, Default)]
pub struct FixtureSys {
    pub landlock_abi: Option<u8>,
    pub euid: u32,
    pub available_parallelism: Option<u32>,
}

impl SysQuery for FixtureSys {
    fn landlock_abi(&self) -> Option<u8> {
        self.landlock_abi
    }

    fn euid(&self) -> u32 {
        self.euid
    }

    fn available_parallelism(&self) -> Option<u32> {
        self.available_parallelism
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (PathBuf, FixtureFs) {
        let root = std::env::temp_dir().join(format!("andromeda-hostfs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("proc/sys/kernel")).unwrap();
        std::fs::create_dir_all(root.join("sys/kernel/security")).unwrap();
        std::fs::write(root.join("proc/sys/kernel/osrelease"), "6.1.0-28-amd64\n").unwrap();
        std::fs::write(
            root.join("sys/kernel/security/lsm"),
            "lockdown,capability,landlock,yama\n",
        )
        .unwrap();
        std::fs::write(root.join("big"), "x".repeat(100)).unwrap();
        let fs = FixtureFs::new(&root).with_char_device("/dev/kvm", 10, 232);
        (root, fs)
    }

    #[test]
    fn fixture_paths_map_under_the_root_and_are_recorded() {
        let (root, fs) = fixture();
        assert_eq!(
            read_trimmed(&fs, Path::new("/proc/sys/kernel/osrelease")).as_deref(),
            Some("6.1.0-28-amd64")
        );
        assert_eq!(
            fs.kind(Path::new("/dev/kvm")),
            Some(FileKind::CharDev {
                major: 10,
                minor: 232
            })
        );
        assert_eq!(fs.kind(Path::new("/proc")), Some(FileKind::Dir));
        assert_eq!(fs.owner_uid(Path::new("/proc")), Some(0));
        assert_eq!(fs.owner_uid(Path::new("/nope")), None);
        assert_eq!(fs.list(Path::new("/sys/kernel")).unwrap(), ["security"]);
        assert!(fs.read(Path::new("/big"), 99).is_err());
        assert_eq!(fs.read(Path::new("/big"), 100).unwrap().len(), 100);
        assert_eq!(landlock_abi_from_files(&fs), Some(2));
        assert!(
            fs.touched()
                .contains(&PathBuf::from("/sys/kernel/security/lsm"))
        );
        std::fs::write(root.join("sys/kernel/security/lsm"), "capability,yama\n").unwrap();
        assert_eq!(landlock_abi_from_files(&fs), None);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn landlock_abi_follows_the_kernel_release() {
        for (release, abi) in [
            ("5.10.0", None),
            ("5.13.0", Some(1)),
            ("5.19.17", Some(2)),
            ("6.1.0-28-amd64", Some(2)),
            ("6.2.0", Some(3)),
            ("6.8.0-117-generic", Some(4)),
            ("6.10.3", Some(5)),
            ("6.12.48-amd64", Some(6)),
            ("7.0.1", Some(6)),
            ("garbage", None),
        ] {
            assert_eq!(landlock_abi_for_release(release), abi, "{release}");
        }
    }

    #[test]
    fn the_real_host_is_readable() {
        let sys = RealSys;
        assert!(sys.available_parallelism().is_some());
        assert!(!RealFs.exists(Path::new("/definitely/not/here")));
        assert_eq!(RealFs.kind(Path::new("/")), Some(FileKind::Dir));
    }
}
