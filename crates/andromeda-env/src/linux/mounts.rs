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

/// The rule for a mount point that is not UTF-8 (M0). The report shows it
/// with U+FFFD for the invalid bytes, a path that cannot match the real
/// one, so the mount can never be hidden by its path: it is personal data
/// that cannot be waived, and it keeps the posture from claiming
/// `PersonalDataHidden` (T07 §4.3.5, §4.5).
pub const NOT_UTF8_RULE: &str = "M0 mount point is not UTF-8";
/// At or under a path the deployment configuration declares personal (M1).
pub const DECLARED_RULE: &str = "M1 declared personal";
/// A folder shared from a host (M2).
pub const SHARED_FS_RULE: &str = "M2 shared folder filesystem";
/// A bind out of a host user's home directory (M3).
pub const HOME_BIND_RULE: &str = "M3 host home directory bind";
/// System plumbing (M4).
pub const SYSTEM_RULE: &str = "M4 system mount";
/// `ANDROMEDA_HOME` or the workspace (M5).
pub const OURS_RULE: &str = "M5 Andromeda volume";
/// A bind whose source is not a container volume (M6).
pub const UNKNOWN_BIND_RULE: &str = "M6 bind of unknown origin";
/// Anything else: reported, nothing concluded (M7).
pub const OTHER_RULE: &str = "M7 other";

/// Every rule [`classify_one`] can return, in evaluation order.
pub const RULES: &[&str] = &[
    NOT_UTF8_RULE,
    DECLARED_RULE,
    SHARED_FS_RULE,
    HOME_BIND_RULE,
    SYSTEM_RULE,
    OURS_RULE,
    UNKNOWN_BIND_RULE,
    OTHER_RULE,
];

/// The personal-data rules a Ring 1 `not_personal` entry may waive: the
/// detected ones. An allow list, so any other rule, M0, M1 and the macOS
/// guest's future `host_declared` (T07 §4.11) included, cannot be waived.
pub const WAIVABLE_RULES: &[&str] = &[SHARED_FS_RULE, HOME_BIND_RULE, UNKNOWN_BIND_RULE];

/// Whether a Ring 1 `not_personal` entry may waive a personal mount found
/// by `rule`.
#[must_use]
pub fn waivable(rule: &str) -> bool {
    WAIVABLE_RULES.contains(&rule)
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

/// Classify one mount (rules M0–M7). M7 concludes nothing, so it has no
/// reliability.
#[must_use]
pub fn classify_one(
    entry: &MountEntry,
    ctx: &MountContext,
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
    if SHARED_FS.contains(&entry.fstype.as_str()) {
        return (
            MountClass::Personal,
            SHARED_FS_RULE,
            Some(Reliability::High),
        );
    }
    if host_home(&entry.root) {
        return (
            MountClass::Personal,
            HOME_BIND_RULE,
            Some(Reliability::High),
        );
    }
    if SYSTEM_POINTS.iter().any(|p| point == Path::new(p))
        || SYSTEM_FS.contains(&entry.fstype.as_str())
        || RUNTIME_BINDS.iter().any(|p| point.starts_with(p))
    {
        return (MountClass::System, SYSTEM_RULE, Some(Reliability::High));
    }
    if ctx.ours.iter().any(|o| point == o) {
        return (MountClass::Ours, OURS_RULE, Some(Reliability::High));
    }
    if entry.root != "/" && !VOLUME_PREFIXES.iter().any(|p| entry.root.starts_with(p)) {
        return (
            MountClass::Personal,
            UNKNOWN_BIND_RULE,
            Some(Reliability::Medium),
        );
    }
    (MountClass::Other, OTHER_RULE, None)
}

/// Classify a parsed mount table. A mount point that is not UTF-8 is
/// reported with U+FFFD for the invalid bytes (rule M0).
#[must_use]
pub fn classify(entries: &[MountEntry], ctx: &MountContext) -> Vec<MountFinding> {
    entries
        .iter()
        .map(|entry| {
            let (class, rule, reliability) = classify_one(entry, ctx);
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
/// personal data (see [`personal_mounts`]).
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
    Some(classify(&entries, ctx))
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
