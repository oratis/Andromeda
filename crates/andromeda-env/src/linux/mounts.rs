//! Mount classification and personal data (T07 §4.3.5). Rules apply top
//! down; the first match decides. What cannot be proven harmless counts as
//! personal data.

use std::path::{Path, PathBuf};

use super::mountinfo::{self, MountEntry};
use crate::hostfs::HostFs;
use crate::report::{MountClass, MountFinding, Reliability};

/// Filesystems used for folders shared from a host (M2).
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
];
/// Pseudo and system filesystems (M4).
pub const SYSTEM_FS: &[&str] = &[
    "proc",
    "sysfs",
    "tmpfs",
    "devtmpfs",
    "devpts",
    "mqueue",
    "cgroup",
    "cgroup2",
    "overlay",
    "securityfs",
    "debugfs",
    "tracefs",
    "bpf",
    "hugetlbfs",
    "autofs",
];
/// Mount points that are system plumbing (M4).
pub const SYSTEM_POINTS: &[&str] = &["/", "/proc", "/sys", "/dev", "/run", "/tmp"];
/// Single files and secret directories container runtimes bind in (M4).
pub const RUNTIME_BINDS: &[&str] = &[
    "/etc/hosts",
    "/etc/hostname",
    "/etc/resolv.conf",
    "/run/secrets",
    "/var/run/secrets/kubernetes.io/serviceaccount",
];
/// Where container runtimes keep named volumes; binds from here are not
/// host data (M6).
pub const VOLUME_PREFIXES: &[&str] = &[
    "/var/lib/docker/volumes/",
    "/var/lib/containers/storage/volumes/",
    "/var/lib/kubelet/",
];

/// What the classification needs besides the mount table.
#[derive(Debug, Clone)]
pub struct MountContext {
    /// Deployment configuration `[posture] personal_mounts` (M1).
    pub declared_personal: Vec<PathBuf>,
    /// `ANDROMEDA_HOME` and every spelling of the workspace (M5).
    pub ours: Vec<PathBuf>,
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

/// Classify one mount (rules M1–M7). M7 concludes nothing, so it has no
/// reliability.
#[must_use]
pub fn classify_one(
    entry: &MountEntry,
    ctx: &MountContext,
) -> (MountClass, &'static str, Option<Reliability>) {
    let point = entry.mount_point.as_path();
    if ctx.declared_personal.iter().any(|d| point.starts_with(d)) {
        return (
            MountClass::Personal,
            "M1 declared personal",
            Some(Reliability::High),
        );
    }
    if SHARED_FS.contains(&entry.fstype.as_str()) {
        return (
            MountClass::Personal,
            "M2 shared folder filesystem",
            Some(Reliability::High),
        );
    }
    if host_home(&entry.root) {
        return (
            MountClass::Personal,
            "M3 host home directory bind",
            Some(Reliability::High),
        );
    }
    if SYSTEM_POINTS.iter().any(|p| point == Path::new(p))
        || SYSTEM_FS.contains(&entry.fstype.as_str())
        || RUNTIME_BINDS.iter().any(|p| point.starts_with(p))
    {
        return (
            MountClass::System,
            "M4 system mount",
            Some(Reliability::High),
        );
    }
    if ctx.ours.iter().any(|o| point == o) {
        return (
            MountClass::Ours,
            "M5 Andromeda volume",
            Some(Reliability::High),
        );
    }
    if entry.root != "/" && !VOLUME_PREFIXES.iter().any(|p| entry.root.starts_with(p)) {
        return (
            MountClass::Personal,
            "M6 bind of unknown origin",
            Some(Reliability::Medium),
        );
    }
    (MountClass::Other, "M7 other", None)
}

/// Classify a parsed mount table.
#[must_use]
pub fn classify(entries: &[MountEntry], ctx: &MountContext) -> Vec<MountFinding> {
    entries
        .iter()
        .map(|entry| {
            let (class, rule, reliability) = classify_one(entry, ctx);
            MountFinding {
                mount_point: entry.mount_point.clone(),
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
/// be read or exceeds [`mountinfo::MAX_BYTES`]: the mounts are unknown, and
/// an empty list would claim there is no personal data. The table is read
/// as bytes, so a mount point that is not UTF-8 does not make it unknown.
pub fn mounts(
    fs: &dyn HostFs,
    ctx: &MountContext,
    notes: &mut Vec<String>,
) -> Option<Vec<MountFinding>> {
    match mountinfo::read(fs) {
        Ok((entries, malformed)) => {
            if malformed > 0 {
                notes.push(format!(
                    "{malformed} malformed mountinfo lines were skipped"
                ));
            }
            Some(classify(&entries, ctx))
        }
        Err(err) => {
            notes.push(format!(
                "/proc/self/mountinfo: {err}; the mounts are unknown"
            ));
            None
        }
    }
}

/// The posture's `personal_mounts`: every mount classified as personal,
/// minus detected ones (M2, M3, M6) under a Ring 1 `not_personal` entry.
/// Declared mounts (M1) cannot be waived. Sorted and deduplicated.
#[must_use]
pub fn personal_mounts(findings: &[MountFinding], not_personal: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = findings
        .iter()
        .filter(|f| f.class == MountClass::Personal)
        .filter(|f| {
            f.rule.starts_with("M1") || !not_personal.iter().any(|w| f.mount_point.starts_with(w))
        })
        .map(|f| f.mount_point.clone())
        .collect();
    out.sort();
    out.dedup();
    out
}
