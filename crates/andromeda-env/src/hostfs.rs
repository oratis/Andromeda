//! Read-only access to the host for posture probes (T07 §4.1).
//!
//! Every probe reads through [`HostFs`] and [`SysQuery`], so tests run the
//! same code against a fixture directory. Probes never fork, write, use the
//! network or need privileges.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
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
    /// Read a regular file of at most `max_bytes`. Anything else (a FIFO, a
    /// device, a directory) is refused before it is opened: opening a FIFO
    /// blocks and opening a device can have side effects.
    ///
    /// # Errors
    /// The file is missing or unreadable, not a regular file, or larger
    /// than `max_bytes`.
    fn read_bytes(&self, path: &Path, max_bytes: usize) -> io::Result<Vec<u8>>;
    /// [`HostFs::read_bytes`] of a UTF-8 file.
    ///
    /// # Errors
    /// As [`HostFs::read_bytes`], or the file is not UTF-8.
    fn read(&self, path: &Path, max_bytes: usize) -> io::Result<String> {
        String::from_utf8(self.read_bytes(path, max_bytes)?)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }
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
    /// This process's effective UID, `None` when it cannot be read. Never a
    /// sentinel: an unknown UID must not pass the "three distinct non-zero
    /// UIDs" check of the posture decision (T07 §4.5).
    fn euid(&self) -> Option<u32>;
    fn available_parallelism(&self) -> Option<u32>;
}

/// Read a trimmed, non-empty value. Missing, oversized or empty files are `None`.
pub fn read_trimmed(fs: &dyn HostFs, path: &Path) -> Option<String> {
    fs.read(path, MAX_READ_BYTES)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn bounded(mut reader: impl Read, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take(u64::try_from(max_bytes).map_or(u64::MAX, |max| max.saturating_add(1)))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("larger than {max_bytes} bytes"),
        ));
    }
    Ok(bytes)
}

/// Read `path` only if it is a regular file. The type is checked before the
/// open, so a FIFO or a device is never opened, and again on the open
/// handle. Swapping in a FIFO between the two needs write access to the
/// probed location, which for posture probes is root's.
fn read_regular(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let not_regular = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{}: not a regular file", path.display()),
        )
    };
    if !std::fs::metadata(path)?.is_file() {
        return Err(not_regular());
    }
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(not_regular());
    }
    bounded(file, max_bytes)
}

/// Split a Linux `dev_t` into major and minor numbers, with the masks of
/// glibc's `gnu_dev_major` and `gnu_dev_minor`.
#[must_use]
pub const fn linux_dev_numbers(rdev: u64) -> (u32, u32) {
    let major = ((rdev & 0x0000_0000_000f_ff00) >> 8) | ((rdev & 0xffff_f000_0000_0000) >> 32);
    let minor = (rdev & 0x0000_0000_0000_00ff) | ((rdev & 0x0000_0fff_fff0_0000) >> 12);
    // The masks leave at most 32 bits in each.
    #[allow(clippy::cast_possible_truncation)]
    (major as u32, minor as u32)
}

/// Major and minor numbers of a character device, for the platforms whose
/// `dev_t` encoding is decoded here. Elsewhere the device is reported as
/// [`FileKind::Other`], so no probe mistakes it for a known device.
#[cfg(unix)]
fn char_dev_numbers(rdev: u64) -> Option<(u32, u32)> {
    if cfg!(any(target_os = "linux", target_os = "android")) {
        Some(linux_dev_numbers(rdev))
    } else if cfg!(any(target_os = "macos", target_os = "ios")) {
        // `major()`/`minor()` of <sys/types.h>: a 32-bit dev_t, 8 + 24 bits.
        let rdev = u32::try_from(rdev & 0xffff_ffff).ok()?;
        Some((rdev >> 24, rdev & 0x00ff_ffff))
    } else {
        None
    }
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
    } else if file_type.is_char_device()
        && let Some((major, minor)) = char_dev_numbers(meta.rdev())
    {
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
    fn read_bytes(&self, path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
        read_regular(path, max_bytes)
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

/// This process's effective UID: the second field of `Uid:` in
/// `/proc/self/status`. `None` when the file or the field cannot be read.
pub fn euid_from_files(fs: &dyn HostFs) -> Option<u32> {
    let status = fs
        .read(Path::new("/proc/self/status"), MAX_READ_BYTES)
        .ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// The real host's non-file facts.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealSys;

impl SysQuery for RealSys {
    fn landlock_abi(&self) -> Option<u8> {
        landlock_abi_from_files(&RealFs)
    }

    fn euid(&self) -> Option<u32> {
        euid_from_files(&RealFs)
    }

    fn available_parallelism(&self) -> Option<u32> {
        std::thread::available_parallelism()
            .ok()
            .and_then(|n| u32::try_from(n.get()).ok())
    }
}

/// A fixture tree: the absolute path `/x` maps to `root/x`, and nothing
/// outside `root` is ever read. Files are reported as owned by `owner` (root
/// by default) because fixtures cannot be root-owned in a checkout; single
/// paths can be given another owner. Every path a probe touches is
/// recorded, declared devices included, so tests can assert what was never
/// read.
#[derive(Debug)]
pub struct FixtureFs {
    root: PathBuf,
    owner: u32,
    owners: BTreeMap<PathBuf, u32>,
    char_devices: BTreeMap<PathBuf, (u32, u32)>,
    touched: Mutex<Vec<PathBuf>>,
}

impl FixtureFs {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            owner: 0,
            owners: BTreeMap::new(),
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

    /// Report the file at `path` as owned by `owner`.
    #[must_use]
    pub fn with_owner_at(mut self, path: impl Into<PathBuf>, owner: u32) -> Self {
        self.owners.insert(path.into(), owner);
        self
    }

    /// Every path probed so far.
    pub fn touched(&self) -> Vec<PathBuf> {
        self.touched
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn record(&self, path: &Path) {
        self.touched
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(path.to_owned());
    }

    fn device(&self, path: &Path) -> Option<FileKind> {
        self.char_devices
            .get(path)
            .map(|&(major, minor)| FileKind::CharDev { major, minor })
    }

    /// Map an absolute fixture path to the real path under `root`. Paths
    /// with `.` or `..` components are refused, and so is anything that
    /// resolves outside `root`, such as an absolute symlink copied in from
    /// a real host. `follow_last` resolves a symlink in the last component
    /// too (read, list); otherwise the link itself is meant (exists, kind,
    /// owner).
    fn resolve(&self, path: &Path, follow_last: bool) -> io::Result<PathBuf> {
        let refused = |why: &str| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{}: {why}", path.display()),
            )
        };
        let text = path
            .to_str()
            .ok_or_else(|| refused("fixture paths are UTF-8"))?;
        let rest = text
            .strip_prefix('/')
            .ok_or_else(|| refused("fixture paths are absolute"))?;
        let mut relative = PathBuf::new();
        for part in rest.split('/').filter(|p| !p.is_empty()) {
            let mut components = Path::new(part).components();
            if !matches!(
                (components.next(), components.next()),
                (Some(Component::Normal(_)), None)
            ) {
                return Err(refused("fixture paths have no . or .. components"));
            }
            relative.push(part);
        }
        let root = self.root.canonicalize()?;
        let joined = root.join(&relative);
        let resolved = match joined.file_name() {
            Some(name) if !follow_last && !relative.as_os_str().is_empty() => {
                joined.parent().unwrap_or(&root).canonicalize()?.join(name)
            }
            _ => joined.canonicalize()?,
        };
        if resolved.starts_with(&root) {
            Ok(resolved)
        } else {
            Err(refused("resolves outside the fixture"))
        }
    }

    fn lstat(&self, path: &Path) -> io::Result<std::fs::Metadata> {
        std::fs::symlink_metadata(self.resolve(path, false)?)
    }
}

impl HostFs for FixtureFs {
    fn read_bytes(&self, path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
        self.record(path);
        read_regular(&self.resolve(path, true)?, max_bytes)
    }

    fn exists(&self, path: &Path) -> bool {
        self.record(path);
        self.device(path).is_some() || self.lstat(path).is_ok()
    }

    fn list(&self, path: &Path) -> io::Result<Vec<String>> {
        self.record(path);
        RealFs.list(&self.resolve(path, true)?)
    }

    fn kind(&self, path: &Path) -> Option<FileKind> {
        self.record(path);
        self.device(path)
            .or_else(|| self.lstat(path).ok().map(|m| kind_of(&m)))
    }

    fn owner_uid(&self, path: &Path) -> Option<u32> {
        self.record(path);
        (self.device(path).is_some() || self.lstat(path).is_ok())
            .then(|| self.owners.get(path).copied().unwrap_or(self.owner))
    }
}

/// Non-file facts for a fixture. The effective UID is unknown by default.
#[derive(Debug, Clone, Default)]
pub struct FixtureSys {
    pub landlock_abi: Option<u8>,
    pub euid: Option<u32>,
    pub available_parallelism: Option<u32>,
}

impl SysQuery for FixtureSys {
    fn landlock_abi(&self) -> Option<u8> {
        self.landlock_abi
    }

    fn euid(&self) -> Option<u32> {
        self.euid
    }

    fn available_parallelism(&self) -> Option<u32> {
        self.available_parallelism
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    /// A fresh directory; fixture roots go below it, so a test can put a
    /// "host" file next to the fixture that must stay out of reach.
    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "andromeda-hostfs-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fixture() -> (PathBuf, FixtureFs) {
        let root = scratch().join("root");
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
        std::fs::write(root.join("latin1"), b"caf\xe9\n").unwrap();
        assert_eq!(
            fs.read_bytes(Path::new("/latin1"), 100).unwrap(),
            b"caf\xe9\n"
        );
        assert_eq!(
            fs.read(Path::new("/latin1"), 100).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        // The largest limit must not overflow the one-byte look-ahead.
        assert_eq!(fs.read(Path::new("/big"), usize::MAX).unwrap().len(), 100);
        assert_eq!(landlock_abi_from_files(&fs), Some(2));
        assert!(
            fs.touched()
                .contains(&PathBuf::from("/sys/kernel/security/lsm"))
        );
        std::fs::write(root.join("sys/kernel/security/lsm"), "capability,yama\n").unwrap();
        assert_eq!(landlock_abi_from_files(&fs), None);
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }

    #[test]
    fn per_path_owners_override_the_default() {
        let (root, fs) = fixture();
        std::fs::write(root.join("user-file"), "").unwrap();
        let fs = fs.with_owner_at("/user-file", 1000);
        assert_eq!(fs.owner_uid(Path::new("/user-file")), Some(1000));
        assert_eq!(fs.owner_uid(Path::new("/big")), Some(0));
        assert_eq!(fs.owner_uid(Path::new("/dev/kvm")), Some(0));
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }

    #[test]
    fn declared_devices_are_recorded_as_probed() {
        let (root, _) = fixture();
        let devices = || FixtureFs::new(&root).with_char_device("/dev/kvm", 10, 232);
        let kvm = Path::new("/dev/kvm");
        let fs = devices();
        assert!(fs.exists(kvm));
        assert_eq!(fs.touched(), [kvm]);
        let fs = devices();
        assert!(fs.kind(kvm).is_some());
        assert_eq!(fs.touched(), [kvm]);
        let fs = devices();
        assert_eq!(fs.owner_uid(kvm), Some(0));
        assert_eq!(fs.touched(), [kvm]);
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }

    #[test]
    fn unknown_euid_is_none_not_a_sentinel() {
        let (root, fs) = fixture();
        assert_eq!(euid_from_files(&fs), None);
        std::fs::create_dir_all(root.join("proc/self")).unwrap();
        for garbage in ["", "Name:\tx\n", "Uid:\t1000\n", "Uid:\t1000\tx\t1\t1\n"] {
            std::fs::write(root.join("proc/self/status"), garbage).unwrap();
            assert_eq!(euid_from_files(&fs), None, "{garbage:?}");
        }
        std::fs::write(
            root.join("proc/self/status"),
            "Name:\tandromedad\nUid:\t1000\t950\t950\t950\nGid:\t1\t1\t1\t1\n",
        )
        .unwrap();
        assert_eq!(euid_from_files(&fs), Some(950));
        assert_eq!(FixtureSys::default().euid(), None);
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }

    #[test]
    fn fixture_paths_cannot_leave_the_root() {
        let (root, fs) = fixture();
        let host = root.parent().unwrap();
        std::fs::write(host.join("secret"), "host data\n").unwrap();
        for path in [
            "/../secret",
            "/proc/../../secret",
            "/proc/sys/../../../secret",
            "/./big",
            "/proc/./sys/kernel/osrelease",
            "big",
            "proc/sys/kernel/osrelease",
        ] {
            let path = Path::new(path);
            assert!(fs.read(path, MAX_READ_BYTES).is_err(), "{}", path.display());
            assert!(!fs.exists(path), "{}", path.display());
            assert_eq!(fs.kind(path), None, "{}", path.display());
            assert_eq!(fs.owner_uid(path), None, "{}", path.display());
            assert!(fs.list(path).is_err(), "{}", path.display());
            assert!(fs.touched().contains(&path.to_owned()));
        }
        assert_eq!(fs.read(Path::new("//big"), 100).unwrap().len(), 100);
        std::fs::remove_dir_all(host).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_resolve_only_inside_the_root() {
        use std::os::unix::fs::symlink;
        let (root, fs) = fixture();
        let host = root.parent().unwrap().canonicalize().unwrap();
        std::fs::write(host.join("secret"), "host data\n").unwrap();
        std::fs::create_dir_all(root.join("etc")).unwrap();
        // Absolute links, as `cp -a` of a real host would copy them.
        symlink(host.join("secret"), root.join("etc/absolute")).unwrap();
        symlink(&host, root.join("hostdir")).unwrap();
        // Relative links: one stays inside, one climbs out.
        symlink("../proc/sys/kernel/osrelease", root.join("etc/inside")).unwrap();
        symlink("../../secret", root.join("etc/climbs")).unwrap();

        for path in ["/etc/absolute", "/etc/climbs", "/hostdir/secret"] {
            let path = Path::new(path);
            assert!(fs.read(path, MAX_READ_BYTES).is_err(), "{}", path.display());
        }
        assert!(fs.list(Path::new("/hostdir")).is_err());
        // Through a linked directory, nothing is visible at all.
        let through = Path::new("/hostdir/secret");
        assert!(!fs.exists(through));
        assert_eq!(fs.kind(through), None);
        assert_eq!(fs.owner_uid(through), None);
        // The link itself is inside the root and may be inspected.
        assert_eq!(fs.kind(Path::new("/etc/absolute")), Some(FileKind::Symlink));
        assert_eq!(
            fs.read(Path::new("/etc/inside"), MAX_READ_BYTES).unwrap(),
            "6.1.0-28-amd64\n"
        );
        std::fs::remove_dir_all(host).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn only_regular_files_are_opened() {
        let (root, fs) = fixture();
        let fifo = root.join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        // Opening a FIFO for reading blocks until a writer appears, so the
        // reads run on a thread that must answer promptly.
        let (tx, rx) = std::sync::mpsc::channel();
        let real_path = fifo.clone();
        std::thread::spawn(move || {
            let fixture = fs.read(Path::new("/fifo"), MAX_READ_BYTES).is_err();
            let real = RealFs.read(&real_path, MAX_READ_BYTES).is_err();
            tx.send((fixture, real)).unwrap();
        });
        let refused = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("reading a FIFO blocked");
        assert_eq!(refused, (true, true));
        assert!(RealFs.read(&root, MAX_READ_BYTES).is_err());
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }

    #[test]
    fn linux_device_numbers_split_like_glibc() {
        // glibc's gnu_dev_makedev.
        fn makedev(major: u64, minor: u64) -> u64 {
            ((major & 0xfff) << 8)
                | ((major & !0xfff) << 32)
                | (minor & 0xff)
                | ((minor & !0xff) << 12)
        }
        for (major, minor) in [
            (10, 232),
            (0, 0),
            (4096, 1),
            (0xfff, 0xff),
            (0x12345, 0x00ab_cdef),
            (0xffff_ffff, 0xffff_ffff),
        ] {
            assert_eq!(
                linux_dev_numbers(makedev(u64::from(major), u64::from(minor))),
                (major, minor),
                "{major}:{minor}"
            );
        }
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
        if cfg!(target_os = "linux") {
            assert!(sys.euid().is_some());
        }
    }
}
