//! Mount classification and personal data (T07 §4.3.5). Rules apply top
//! down; the first match decides. What cannot be proven harmless counts as
//! personal data.

use std::io;
use std::path::{Component, Path, PathBuf};

use super::mountinfo::{self, MountEntry};
use crate::hostfs::{FileKind, HostFs};
use crate::report::{MountClass, MountFinding, Reliability};

/// The rule for a mount point that is not UTF-8 (M0). The report shows it
/// with U+FFFD for the invalid bytes, a path that cannot match the real
/// one, so the mount can never be hidden by its path: it is personal data
/// that cannot be waived, and it keeps the posture from claiming
/// `PersonalDataHidden` (T07 §4.3.5, §4.5).
pub const NOT_UTF8_RULE: &str = "M0 mount point is not UTF-8";
/// At or under a path the deployment configuration declares personal (M1).
pub const DECLARED_RULE: &str = "M1 declared personal";
/// A shared folder, network share, removable medium or FUSE filesystem
/// (M2).
pub const SHARED_FS_RULE: &str = "M2 shared, network or removable filesystem";
/// A bind out of a host user's home directory (M3).
pub const HOME_BIND_RULE: &str = "M3 host home directory bind";
/// A whole filesystem where a host keeps user data (M3b).
pub const HOST_DATA_RULE: &str = "M3b host data directory";
/// System plumbing (M4).
pub const SYSTEM_RULE: &str = "M4 system mount";
/// `ANDROMEDA_HOME` or the workspace, as a whole filesystem or a container
/// volume (M5).
pub const OURS_RULE: &str = "M5 Andromeda volume";
/// A workspace mount that holds a home directory, a tree of homes or a
/// host root (M5h): our path, someone's personal data. Applied by
/// [`mounts`], which can look inside, to the workspace's M3, M5, M6 and M7
/// mounts (an M3 or M6 one keeps its reliability).
pub const WORKSPACE_HOME_RULE: &str = "M5h workspace holds a home or a host root";
/// A bind whose source is neither a whole filesystem nor a container
/// volume (M6). A named volume is known by the spelling of its root
/// ([`VOLUME_PREFIXES`], the rootless shapes) or, for Docker, by the data
/// root the mount table itself shows ([`docker_data_root`]).
pub const UNKNOWN_BIND_RULE: &str = "M6 bind of unknown origin";
/// Anything else: reported, nothing concluded (M7).
pub const OTHER_RULE: &str = "M7 other";

/// Every rule a finding can carry, in evaluation order: those
/// [`classify_one`] returns, and M5h, which [`mounts`] applies after it.
pub const RULES: &[&str] = &[
    NOT_UTF8_RULE,
    DECLARED_RULE,
    SHARED_FS_RULE,
    HOME_BIND_RULE,
    HOST_DATA_RULE,
    SYSTEM_RULE,
    OURS_RULE,
    WORKSPACE_HOME_RULE,
    UNKNOWN_BIND_RULE,
    OTHER_RULE,
];

/// The personal-data rules a Ring 1 `not_personal` entry may waive: the
/// detected ones. An allow list, so any other rule, M0, M1 and the macOS
/// guest's future `host_declared` (T07 §4.11) included, cannot be waived.
pub const WAIVABLE_RULES: &[&str] = &[
    SHARED_FS_RULE,
    HOME_BIND_RULE,
    HOST_DATA_RULE,
    WORKSPACE_HOME_RULE,
    UNKNOWN_BIND_RULE,
];

/// Whether a Ring 1 `not_personal` entry may waive a personal mount found
/// by `rule`.
#[must_use]
pub fn waivable(rule: &str) -> bool {
    WAIVABLE_RULES.contains(&rule)
}

/// Filesystems used for folders shared from a host, network shares and
/// removable media (M2). Every other FUSE filesystem counts too, except
/// the system ones ([`PSEUDO_FS`], [`DATA_SYSTEM_FS`]) and those under
/// [`KERNEL_TREES`].
pub const SHARED_FS: &[&str] = &[
    "virtiofs",
    "9p",
    "vboxsf",
    "vmhgfs",
    "fuse.vmhgfs-fuse",
    "prl_fs",
    "fakeowner",
    "fuse.grpcfuse",
    "fuse.sshfs",
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "smbfs",
    "ceph",
    "glusterfs",
    "afs",
    "lustre",
    "beegfs",
    "gpfs",
    "fuseblk",
    "vfat",
    "exfat",
    "ntfs",
    "ntfs3",
];
/// The EFI system partition: `vfat` at or under these is not removable
/// media.
pub const ESP_POINTS: &[&str] = &["/boot", "/efi"];
/// Kernel interfaces: every mount at or under them is system plumbing,
/// such as a runtime's `/dev/null` and tmpfs masks over `/proc/kcore` or
/// `/sys/firmware` (M4).
pub const KERNEL_TREES: &[&str] = &["/proc", "/sys"];
/// Pseudo filesystems that hold no user files, whatever their root (M4).
pub const PSEUDO_FS: &[&str] = &[
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "mqueue",
    "cgroup",
    "cgroup2",
    "securityfs",
    "debugfs",
    "tracefs",
    "bpf",
    "hugetlbfs",
    "nsfs",
    "fusectl",
    "fuse.lxcfs",
];
/// Filesystems that can hold data: system only when mounted whole (root
/// `/`). A bind out of one, such as an SSH agent socket from a tmpfs
/// `$XDG_RUNTIME_DIR`, falls through to the later rules (M4).
pub const DATA_SYSTEM_FS: &[&str] = &["tmpfs", "overlay", "fuse.fuse-overlayfs", "autofs"];
/// Mount points that are system plumbing when a whole filesystem is
/// mounted there (M4). `/` is, whatever its root (a btrfs or ostree root
/// is a subvolume or deployment path).
pub const SYSTEM_POINTS: &[&str] = &["/dev", "/run", "/tmp"];
/// Single files and secret directories container runtimes bind in (M4).
pub const RUNTIME_BINDS: &[&str] = &[
    "/etc/hosts",
    "/etc/hostname",
    "/etc/resolv.conf",
    "/run/.containerenv",
    "/run/secrets",
    "/var/run/secrets/kubernetes.io/serviceaccount",
];
/// Where a host keeps user data: a whole filesystem mounted at or under
/// one of these (`-v /home:/home` with `/home` on its own partition,
/// `-v /:/host`, toolbox's `/run/host`, the `-v /:/hostfs` and
/// `-v /:/rootfs` of monitoring agents, removable disks) is personal
/// (M3b).
pub const HOST_DATA_POINTS: &[&str] = &[
    "/home",
    "/Users",
    "/root",
    "/host",
    "/hostfs",
    "/rootfs",
    "/run/host",
    "/media",
    "/run/media",
    "/mnt",
];
/// What a home directory holds and a project does not (M5h): keys,
/// credential stores, cloud logins, shell histories, a browser profile and
/// a keyring. A directory where its name is telling, otherwise the file
/// itself, so that a project's `.docker/` build files or `azd`'s `.azure/`
/// do not count. A heuristic: a home with none of these (only
/// `Documents/`, say) that `andromedad` can list is not found.
pub const HOME_MARKERS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".password-store",
    ".netrc",
    ".git-credentials",
    ".aws/credentials",
    ".aws/config",
    ".azure/azureProfile.json",
    ".config/gcloud",
    ".kube/config",
    ".docker/config.json",
    ".bash_history",
    ".zsh_history",
    ".local/share/keyrings",
    ".mozilla",
];
/// What a host's root filesystem holds (M5h: `-v /:/workspace`).
pub const HOST_ROOT_MARKERS: &[&str] = &["etc/passwd"];
/// Most top-level entries of a workspace M5h looks into; the rest are
/// noted as not checked.
pub const MAX_WORKSPACE_ENTRIES: usize = 1024;
/// Where container runtimes keep named volumes; binds from here are not
/// host data (M6). A root reads like this only while the directory is on
/// the host's root filesystem: the kernel writes the path inside the
/// filesystem, so a data directory on a disk of its own loses the front of
/// it (`/docker/volumes/…` when `/var/lib` is that disk). For Docker,
/// [`docker_data_root`] finds the directory wherever it is.
pub const VOLUME_PREFIXES: &[&str] = &[
    "/var/lib/docker/volumes/",
    "/var/lib/containers/storage/volumes/",
    "/var/lib/kubelet/",
];
/// Where rootless Podman and Docker keep named volumes, relative to the
/// home (`/home/<user>` or `/root`); a volume is `<dir>/<name>/_data`.
pub const ROOTLESS_VOLUME_DIRS: &[&str] = &[
    ".local/share/containers/storage/volumes",
    ".local/share/docker/volumes",
];
/// The files Docker binds into every container out of its own directory
/// for that container, `<data root>/containers/<id>/`: the mount point and
/// the file's name there. They are how [`docker_data_root`] finds the data
/// root.
pub const DOCKER_RUNTIME_FILES: &[(&str, &str)] = &[
    ("/etc/hostname", "hostname"),
    ("/etc/hosts", "hosts"),
    ("/etc/resolv.conf", "resolv.conf"),
];
/// Length of a Docker container id, a SHA-256 in lowercase hex.
pub const DOCKER_ID_LEN: usize = 64;

/// The data root of the Docker daemon that runs this container, as the
/// mount table shows it (see [`docker_data_root`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerDataRoot {
    /// `major:minor` of the filesystem that holds it.
    pub device: String,
    /// Its path inside that filesystem: `/var/lib/docker` on the host's
    /// root filesystem, `/docker` when it is that directory of another
    /// disk (Colima binds its data disk's to `/var/lib/docker`) or
    /// `/var/lib` is a disk of its own, `/` when the data root is a
    /// filesystem of its own.
    pub path: PathBuf,
}

/// Whether `finding` is a mount that cannot be hidden by its reported path.
#[must_use]
pub fn unhideable(finding: &MountFinding) -> bool {
    finding.rule == NOT_UTF8_RULE
}

/// What the classification needs besides the mount table.
#[derive(Debug, Clone)]
pub struct MountContext {
    /// Deployment configuration `[posture] personal_mounts` (M1).
    pub declared_personal: Vec<PathBuf>,
    /// `ANDROMEDA_HOME` and every spelling of the workspace (M5).
    pub ours: Vec<PathBuf>,
    /// Every spelling of the workspace, also in `ours`: mounts at or under
    /// it are looked into for a home or a host root (M5h).
    pub workspace: Vec<PathBuf>,
    /// Every spelling of the agent account's home, `.home` in the
    /// workspace (00 §2): the workspace's own data, where tools leave
    /// `.ssh/known_hosts` and `.gnupg`. M5h does not look into it as a
    /// directory of a workspace mount. A mount of its own at it is looked
    /// into like any other: it may be a whole home
    /// (`-v ~:/workspace/.home` with the home its own filesystem).
    pub tool_home: Vec<PathBuf>,
}

/// `path` is one of `prefixes` or under one, by path components.
fn under_any(path: &Path, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| path.starts_with(p))
}

fn host_home(root: &str) -> bool {
    if ["/home/", "/Users/", "/root/"]
        .iter()
        .any(|p| root.starts_with(p))
    {
        return true;
    }
    // WSL: /mnt/<drive letter>/Users/...
    let bytes = root.as_bytes();
    root.starts_with("/mnt/")
        && bytes.get(5).is_some_and(u8::is_ascii_lowercase)
        && root
            .get(6..)
            .is_some_and(|rest| rest.starts_with("/Users/"))
}

/// An absolute path without `..`. The kernel writes canonical paths, so a
/// root with `..` is never trusted to be inside a volume directory.
fn canonical(path: &Path) -> bool {
    path.components()
        .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

/// `<name>/_data`, optionally followed by a path inside the volume: what
/// is left of a named volume's root after its volumes directory.
fn volume_data_dir(rest: &Path) -> bool {
    let mut parts = rest.components();
    matches!(parts.next(), Some(Component::Normal(_)))
        && matches!(parts.next(), Some(Component::Normal(d)) if d == "_data")
}

/// A rootless named volume: `/home/<user>/<dir>/<name>/_data` or
/// `/root/<dir>/<name>/_data` with `<dir>` from [`ROOTLESS_VOLUME_DIRS`],
/// optionally followed by a path inside the volume.
fn rootless_volume(root: &Path) -> bool {
    if !canonical(root) {
        return false;
    }
    let rest = if let Ok(rest) = root.strip_prefix("/root") {
        rest
    } else if let Ok(rest) = root.strip_prefix("/home") {
        let mut parts = rest.components();
        let Some(Component::Normal(_)) = parts.next() else {
            return false;
        };
        parts.as_path()
    } else {
        return false;
    };
    ROOTLESS_VOLUME_DIRS
        .iter()
        .any(|dir| rest.strip_prefix(dir).is_ok_and(volume_data_dir))
}

/// The data root `root` lies in when it is Docker's own file `file` of a
/// container: `<data root>/containers/<id>/<file>`, the id
/// [`DOCKER_ID_LEN`] lowercase hex digits.
fn docker_container_file(root: &str, file: &str) -> Option<PathBuf> {
    let path = Path::new(root);
    if !path.has_root() || !canonical(path) {
        return None;
    }
    let container = path.parent()?;
    let containers = container.parent()?;
    let id = container.file_name()?.to_str()?;
    let shaped = path.file_name()? == file
        && containers.file_name()? == "containers"
        && id.len() == DOCKER_ID_LEN
        && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !shaped {
        return None;
    }
    containers.parent().map(Path::to_owned)
}

/// Where the Docker daemon that runs this container keeps its data, read
/// off the binds it makes itself: [`DOCKER_RUNTIME_FILES`] come from
/// `<data root>/containers/<id>/`, so their roots give the data root's
/// path inside its filesystem and their device says which filesystem.
/// That holds wherever the data root is: on a disk of its own (Colima's
/// `/docker`, a `/var` or `/var/lib` partition), in a btrfs subvolume,
/// under a `data-root` from `daemon.json` or under `userns-remap`'s
/// `<uid>.<gid>`.
///
/// `None` without such a bind (another runtime, or the operator bound
/// files of their own over all three), and when two of them disagree: the
/// data root is then unknown, and only [`VOLUME_PREFIXES`] and the
/// rootless shapes name a volume.
#[must_use]
pub fn docker_data_root(entries: &[MountEntry]) -> Option<DockerDataRoot> {
    let mut found: Option<DockerDataRoot> = None;
    for entry in entries {
        let Some(path) = DOCKER_RUNTIME_FILES
            .iter()
            .find(|(point, _)| entry.mount_point == Path::new(point))
            .and_then(|(_, file)| docker_container_file(&entry.root, file))
        else {
            continue;
        };
        let this = DockerDataRoot {
            device: entry.device.clone(),
            path,
        };
        match &found {
            None => found = Some(this),
            Some(first) if *first == this => {}
            Some(_) => return None,
        }
    }
    found
}

/// A named volume of the Docker daemon whose data root is `docker`:
/// `<data root>/volumes/<name>/_data` on the data root's own filesystem,
/// optionally followed by a path inside the volume. Nothing else on the
/// host has such a root, whatever its path there: a bind of a host
/// directory passes only if it is that directory of the daemon.
fn docker_volume(entry: &MountEntry, docker: &DockerDataRoot) -> bool {
    let root = Path::new(&entry.root);
    entry.device == docker.device
        && canonical(root)
        && root
            .strip_prefix(docker.path.join("volumes"))
            .is_ok_and(volume_data_dir)
}

/// A named volume by the spelling of its root alone: [`VOLUME_PREFIXES`]
/// or a rootless one.
fn spelled_volume(root: &str) -> bool {
    let path = Path::new(root);
    canonical(path)
        && (VOLUME_PREFIXES.iter().any(|p| root.starts_with(p)) || rootless_volume(path))
}

/// A container runtime's named volume: by the spelling of its root
/// ([`spelled_volume`]), or in the data root the table shows for Docker
/// ([`docker_volume`]).
fn volume_root(entry: &MountEntry, docker: Option<&DockerDataRoot>) -> bool {
    spelled_volume(&entry.root) || docker.is_some_and(|d| docker_volume(entry, d))
}

fn shared_fs(fstype: &str, point: &Path) -> bool {
    if SHARED_FS.contains(&fstype) {
        return !(fstype == "vfat" && under_any(point, ESP_POINTS));
    }
    (fstype == "fuse" || fstype.starts_with("fuse."))
        && !PSEUDO_FS.contains(&fstype)
        && !DATA_SYSTEM_FS.contains(&fstype)
        && !under_any(point, KERNEL_TREES)
}

fn system(entry: &MountEntry) -> bool {
    let point = entry.mount_point.as_path();
    let fstype = entry.fstype.as_str();
    let whole = entry.root == "/";
    point == Path::new("/")
        || under_any(point, KERNEL_TREES)
        || PSEUDO_FS.contains(&fstype)
        || (whole
            && (SYSTEM_POINTS.iter().any(|p| point == Path::new(p))
                || DATA_SYSTEM_FS.contains(&fstype)))
        || under_any(point, RUNTIME_BINDS)
}

/// Classify one mount (rules M0–M7). M7 concludes nothing, so it has no
/// reliability. `docker` is what the rest of the table shows about
/// Docker's data root ([`docker_data_root`]); without it a named volume is
/// known by the spelling of its root alone.
#[must_use]
pub fn classify_one(
    entry: &MountEntry,
    ctx: &MountContext,
    docker: Option<&DockerDataRoot>,
) -> (MountClass, &'static str, Option<Reliability>) {
    let point = entry.mount_point.as_path();
    // Fail closed: what cannot be named exactly cannot be shown harmless.
    if point.to_str().is_none() {
        return (
            MountClass::Personal,
            NOT_UTF8_RULE,
            Some(Reliability::Medium),
        );
    }
    if ctx.declared_personal.iter().any(|d| point.starts_with(d)) {
        return (MountClass::Personal, DECLARED_RULE, Some(Reliability::High));
    }
    if shared_fs(&entry.fstype, point) {
        return (
            MountClass::Personal,
            SHARED_FS_RULE,
            Some(Reliability::High),
        );
    }
    // A named volume kept under a home (rootless, or a data root there) is
    // the runtime's data, not the home's.
    let home_volume =
        rootless_volume(Path::new(&entry.root)) || docker.is_some_and(|d| docker_volume(entry, d));
    if host_home(&entry.root) && !home_volume {
        return (
            MountClass::Personal,
            HOME_BIND_RULE,
            Some(Reliability::High),
        );
    }
    let whole = entry.root == "/";
    if whole && under_any(point, HOST_DATA_POINTS) {
        return (
            MountClass::Personal,
            HOST_DATA_RULE,
            Some(Reliability::Medium),
        );
    }
    if system(entry) {
        return (MountClass::System, SYSTEM_RULE, Some(Reliability::High));
    }
    // M6 decides before M5: being our path does not vouch for the source.
    let unknown_bind = !whole && !volume_root(entry, docker);
    if !unknown_bind && ctx.ours.iter().any(|o| point == o) {
        return (MountClass::Ours, OURS_RULE, Some(Reliability::High));
    }
    if unknown_bind {
        return (
            MountClass::Personal,
            UNKNOWN_BIND_RULE,
            Some(Reliability::Medium),
        );
    }
    (MountClass::Other, OTHER_RULE, None)
}

/// Why the workspace mount at `point` looks like a home directory, a tree
/// of homes or a host root (M5h); empty when it does not. Looks at the top
/// level for [`HOME_MARKERS`] and [`HOST_ROOT_MARKERS`], and one level down
/// for [`HOME_MARKERS`] (`-v /home:/workspace` with `/home` on its own
/// partition), skipping a top-level directory that is the agent account's
/// home (`skip`, the spellings of [`MountContext::tool_home`], compared by
/// whole path: `.homex` or `alice/.home` is not skipped): nothing in it
/// counts. A mount at the agent's home itself (`point` one of `skip`) is
/// looked into like any other. A top-level entry that is a symlink is not
/// looked into; a symlinked directory on the way to a marker
/// (`.aws -> elsewhere`) is followed, which can only add a hit. What cannot
/// be checked is not shown harmless: a workspace that cannot be listed, or
/// a top-level directory that cannot be (the home of another account
/// usually is not readable by `andromedad`), counts too, unless it does not exist (gone
/// between the listing and the check, or not visible from here: nothing
/// there to hide); `lost+found` is skipped, every filesystem root on ext4
/// has one. The result names markers, never the entries they were found
/// in (user names).
#[must_use]
pub fn home_markers(fs: &dyn HostFs, point: &Path, skip: &[PathBuf]) -> Vec<String> {
    let mut found: Vec<String> = HOME_MARKERS
        .iter()
        .chain(HOST_ROOT_MARKERS)
        .filter(|m| fs.exists(&point.join(m)))
        .map(|m| (*m).to_owned())
        .collect();
    let names = match fs.list(point) {
        Ok(names) => names,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return found,
        Err(_) => {
            found.push("a workspace that cannot be listed".to_owned());
            return found;
        }
    };
    let mut add = |marker: String| {
        if !found.contains(&marker) {
            found.push(marker);
        }
    };
    for name in names.iter().take(MAX_WORKSPACE_ENTRIES) {
        let child = point.join(name);
        // Skips the agent's home only as a directory of this mount. A
        // mount at or under the home is looked into in full (#127
        // re-review): `-v /home:/workspace/.home` still shows `*/.ssh`.
        if name == "lost+found" || skip.contains(&child) || fs.kind(&child) != Some(FileKind::Dir) {
            continue;
        }
        match fs.list(&child) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                add("a top-level directory that cannot be listed".to_owned());
                continue;
            }
        }
        for marker in HOME_MARKERS {
            if fs.exists(&child.join(marker)) {
                add(format!("*/{marker}"));
            }
        }
    }
    if names.len() > MAX_WORKSPACE_ENTRIES {
        add(format!(
            "more than {MAX_WORKSPACE_ENTRIES} top-level entries (the rest not checked)"
        ));
    }
    found
}

/// Classify a parsed mount table. A mount point that is not UTF-8 is
/// reported with U+FFFD for the invalid bytes (rule M0). Docker's data
/// root is taken from the table itself ([`docker_data_root`]).
#[must_use]
pub fn classify(entries: &[MountEntry], ctx: &MountContext) -> Vec<MountFinding> {
    classify_with(entries, ctx, docker_data_root(entries).as_ref())
}

fn classify_with(
    entries: &[MountEntry],
    ctx: &MountContext,
    docker: Option<&DockerDataRoot>,
) -> Vec<MountFinding> {
    entries
        .iter()
        .map(|entry| {
            let (class, rule, reliability) = classify_one(entry, ctx, docker);
            MountFinding {
                mount_point: PathBuf::from(entry.mount_point.to_string_lossy().into_owned()),
                fstype: entry.fstype.clone(),
                root: entry.root.clone(),
                class,
                rule: rule.to_owned(),
                reliability,
            }
        })
        .collect()
}

/// Read and classify `/proc/self/mountinfo`. `None` when the table cannot
/// be read, exceeds [`mountinfo::MAX_BYTES`], has a line it cannot parse
/// or lists no mount: the mounts are unknown, and an empty or partial list
/// would claim there is no other personal data. The table is read as bytes,
/// so a mount point that is not UTF-8 does not make it unknown: it is noted
/// and classified as personal data that cannot be hidden (M0). A declared
/// personal path with no mount at or under it is noted too; it stays
/// personal data (see [`personal_mounts`]). A whole filesystem or volume
/// at or under the workspace (M5, M7) that holds a home or a host root
/// ([`home_markers`]) is personal data (M5h), with a note naming the
/// markers.
pub fn mounts(
    fs: &dyn HostFs,
    ctx: &MountContext,
    notes: &mut Vec<String>,
) -> Option<Vec<MountFinding>> {
    let (entries, malformed) = match mountinfo::read(fs) {
        Ok(parsed) => parsed,
        Err(err) => {
            notes.push(format!(
                "{}: {err}; the mounts are unknown",
                mountinfo::PATH
            ));
            return None;
        }
    };
    if malformed > 0 {
        notes.push(format!(
            "{}: {malformed} lines could not be parsed; the mounts are unknown",
            mountinfo::PATH
        ));
        return None;
    }
    if entries.is_empty() {
        notes.push(format!(
            "{} lists no mounts; the mounts are unknown",
            mountinfo::PATH
        ));
        return None;
    }
    for entry in entries.iter().filter(|e| e.mount_point.to_str().is_none()) {
        notes.push(format!(
            "mount point {} is not UTF-8 (shown with U+FFFD); it counts as personal data that cannot be hidden",
            entry.mount_point.to_string_lossy()
        ));
    }
    for declared in &ctx.declared_personal {
        if !entries.iter().any(|e| e.mount_point.starts_with(declared)) {
            notes.push(format!(
                "declared personal path {} has no mount at or under it; it counts as personal data as declared",
                declared.display()
            ));
        }
    }
    let docker = docker_data_root(&entries);
    if let Some(docker) = &docker {
        // Say what vouched for a volume its root's spelling does not show.
        let points: Vec<String> = entries
            .iter()
            .filter(|e| !spelled_volume(&e.root) && docker_volume(e, docker))
            .map(|e| e.mount_point.to_string_lossy().into_owned())
            .collect();
        if !points.is_empty() {
            let counted = if points.len() == 1 {
                "counted as a Docker named volume: its root is"
            } else {
                "counted as Docker named volumes: their roots are"
            };
            notes.push(format!(
                "{} {counted} in the volumes directory of Docker's data root, {} on filesystem {}, which Docker's own binds of {} show",
                points.join(", "),
                docker.path.display(),
                docker.device,
                DOCKER_RUNTIME_FILES
                    .iter()
                    .map(|(point, _)| *point)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    let mut findings = classify_with(&entries, ctx, docker.as_ref());
    for finding in &mut findings {
        let at_workspace = ctx
            .workspace
            .iter()
            .any(|w| finding.mount_point.starts_with(w));
        // M3 and M6 are personal already, but a home or a host root there
        // gets M5h's reason and advice too (#174 review): `-v ~:/workspace`
        // with `/home` on its own partition is an M6 bind (root `/alice`).
        let looked_into = [OURS_RULE, OTHER_RULE, UNKNOWN_BIND_RULE, HOME_BIND_RULE];
        if !at_workspace || !looked_into.contains(&finding.rule.as_str()) {
            continue;
        }
        let markers = home_markers(fs, &finding.mount_point, &ctx.tool_home);
        if markers.is_empty() {
            continue;
        }
        notes.push(format!(
            "workspace mount {} looks like a home directory or a host root ({}); it counts as personal data. Mount a project directory as the workspace, not a home or a whole disk",
            finding.mount_point.display(),
            markers.join(", ")
        ));
        if finding.class != MountClass::Personal {
            finding.reliability = Some(Reliability::Medium);
        }
        finding.class = MountClass::Personal;
        WORKSPACE_HOME_RULE.clone_into(&mut finding.rule);
    }
    Some(findings)
}

/// The deployment's declared personal paths in the one spelling the
/// executor accepts (T06 `check_path`): lexically normalized, without `.`
/// and repeated or trailing `/`, sorted and deduplicated. T04 refuses
/// relative paths and `..`; a path that still cannot be normalized is kept
/// as given, and [`declared_unhideable`] reports it.
#[must_use]
pub fn normalized_declared(raw: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = raw
        .iter()
        .map(|p| andromeda_core::normalized_absolute(p).unwrap_or_else(|| p.clone()))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Why T06 cannot hide the declared path `path` (normalized), `None` when
/// it can. The launcher opens every hidden path with
/// `RESOLVE_NO_SYMLINKS` and counts one it cannot open as not hidden (T06
/// §4.11, `hidden_paths_resolve`), so the path must exist and no
/// component on the way may be a symlink (Fedora Silverblue's `/home ->
/// var/home`). A component that cannot be checked counts as missing.
#[must_use]
pub fn declared_unhideable(fs: &dyn HostFs, path: &Path) -> Option<&'static str> {
    // Spellings, not `Path` values: `Path` equality ignores `.` and a
    // trailing `/`.
    let normalized = andromeda_core::normalized_absolute(path);
    if normalized.as_ref().map(|p| p.as_os_str()) != Some(path.as_os_str()) {
        return Some("is not a normalized absolute path");
    }
    let mut prefix = PathBuf::from("/");
    for part in path.components().skip(1) {
        prefix.push(part);
        match fs.kind(&prefix) {
            None => return Some("does not exist or cannot be checked"),
            Some(FileKind::Symlink) => return Some("has a symlink on the way"),
            Some(_) => {}
        }
    }
    None
}

/// The posture's `personal_mounts`: every mount classified as personal,
/// minus the waivable ones (see [`waivable`]) under a Ring 1
/// `not_personal` entry, plus every declared path. Declared paths count
/// whatever the mount layout, the waivers or whether the mount table is
/// known (`findings` empty); M0 mounts cannot be waived. Sorted and
/// deduplicated.
#[must_use]
pub fn personal_mounts(
    findings: &[MountFinding],
    declared: &[PathBuf],
    not_personal: &[PathBuf],
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = findings
        .iter()
        .filter(|f| f.class == MountClass::Personal)
        .filter(|f| {
            !waivable(&f.rule) || !not_personal.iter().any(|w| f.mount_point.starts_with(w))
        })
        .map(|f| f.mount_point.clone())
        .chain(declared.iter().cloned())
        .collect();
    out.sort();
    out.dedup();
    out
}
