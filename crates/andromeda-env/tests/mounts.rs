//! Mount classification M1–M7 and personal mounts (T07 §4.3.5).

use std::path::PathBuf;

use andromeda_env::linux::mountinfo::MountEntry;
use andromeda_env::linux::mounts::{MountContext, classify, classify_one, personal_mounts};
use andromeda_env::report::{MountClass, Reliability};

fn entry(point: &str, root: &str, fstype: &str) -> MountEntry {
    MountEntry {
        mount_point: point.into(),
        root: root.into(),
        fstype: fstype.into(),
        source: "x".into(),
    }
}

fn ctx(declared: &[&str]) -> MountContext {
    MountContext {
        declared_personal: declared.iter().map(PathBuf::from).collect(),
        ours: [
            "/var/lib/andromeda",
            "/workspace",
            "/var/lib/andromeda/workspace",
        ]
        .iter()
        .map(PathBuf::from)
        .collect(),
    }
}

/// `(mount point, root, fstype, class, rule, reliability)`.
const CASES: &[(&str, &str, &str, MountClass, &str, Reliability)] = &[
    (
        "/srv/photos/2024",
        "/",
        "ext4",
        MountClass::Personal,
        "M1",
        Reliability::High,
    ),
    (
        "/mnt/host/Projects",
        "/",
        "virtiofs",
        MountClass::Personal,
        "M2",
        Reliability::High,
    ),
    (
        "/code",
        "/",
        "fuse.grpcfuse",
        MountClass::Personal,
        "M2",
        Reliability::High,
    ),
    (
        "/workspace",
        "/home/alice/code",
        "ext4",
        MountClass::Personal,
        "M3",
        Reliability::High,
    ),
    (
        "/data",
        "/Users/bob/data",
        "ext4",
        MountClass::Personal,
        "M3",
        Reliability::High,
    ),
    (
        "/data",
        "/mnt/c/Users/bob",
        "9p",
        MountClass::Personal,
        "M2",
        Reliability::High,
    ),
    (
        "/data",
        "/mnt/c/Users/bob",
        "ext4",
        MountClass::Personal,
        "M3",
        Reliability::High,
    ),
    (
        "/",
        "/",
        "overlay",
        MountClass::System,
        "M4",
        Reliability::High,
    ),
    (
        "/dev/shm",
        "/",
        "tmpfs",
        MountClass::System,
        "M4",
        Reliability::High,
    ),
    (
        "/etc/hosts",
        "/var/lib/docker/containers/abc/hosts",
        "ext4",
        MountClass::System,
        "M4",
        Reliability::High,
    ),
    (
        "/run/secrets/token",
        "/x",
        "ext4",
        MountClass::System,
        "M4",
        Reliability::High,
    ),
    (
        "/workspace",
        "/var/lib/docker/volumes/ws/_data",
        "ext4",
        MountClass::Ours,
        "M5",
        Reliability::High,
    ),
    (
        "/var/lib/andromeda",
        "/",
        "ext4",
        MountClass::Ours,
        "M5",
        Reliability::High,
    ),
    (
        "/data",
        "/srv/data",
        "ext4",
        MountClass::Personal,
        "M6",
        Reliability::Medium,
    ),
    (
        "/cache",
        "/var/lib/docker/volumes/cache/_data",
        "ext4",
        MountClass::Other,
        "M7",
        Reliability::Medium,
    ),
    (
        "/pvc",
        "/",
        "ext4",
        MountClass::Other,
        "M7",
        Reliability::Medium,
    ),
];

#[test]
fn each_rule_matches_its_case() {
    let c = ctx(&["/srv/photos"]);
    for &(point, root, fstype, class, rule, reliability) in CASES {
        let e = entry(point, root, fstype);
        let (got_class, got_rule, got_rel) = classify_one(&e, &c);
        assert_eq!(
            (got_class, &got_rule[..2], got_rel),
            (class, rule, reliability),
            "{e:?}"
        );
    }
}

#[test]
fn personal_mounts_honour_waivers_except_for_declarations() {
    let c = ctx(&["/srv/photos"]);
    let findings = classify(
        &[
            entry("/srv/photos", "/", "ext4"),
            entry("/data", "/srv/data", "ext4"),
            entry("/mnt/host/Projects", "/", "virtiofs"),
            entry("/data", "/srv/data", "ext4"),
            entry("/", "/", "overlay"),
        ],
        &c,
    );
    assert_eq!(
        personal_mounts(&findings, &[]),
        [
            PathBuf::from("/data"),
            "/mnt/host/Projects".into(),
            "/srv/photos".into()
        ]
    );
    // not_personal removes detected mounts but never a declared one.
    assert_eq!(
        personal_mounts(
            &findings,
            &["/data".into(), "/srv".into(), "/mnt/host".into()]
        ),
        [PathBuf::from("/srv/photos")]
    );
}
