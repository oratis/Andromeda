//! Mount classification M1–M7 and personal mounts (T07 §4.3.5).

mod support;

use std::path::PathBuf;

use andromeda_env::linux::mountinfo::{self, MountEntry};
use andromeda_env::linux::mounts::{MountContext, classify, classify_one, mounts, personal_mounts};
use andromeda_env::report::{MountClass, Reliability};
use support::Tree;

fn entry(point: &str, root: &str, fstype: &str) -> MountEntry {
    MountEntry {
        mount_point: point.into(),
        root: root.into(),
        fstype: fstype.into(),
        source: "x".into(),
        super_options: "rw".into(),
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
type Case = (
    &'static str,
    &'static str,
    &'static str,
    MountClass,
    &'static str,
    Option<Reliability>,
);

const CASES: &[Case] = &[
    (
        "/srv/photos/2024",
        "/",
        "ext4",
        MountClass::Personal,
        "M1",
        Some(Reliability::High),
    ),
    (
        "/mnt/host/Projects",
        "/",
        "virtiofs",
        MountClass::Personal,
        "M2",
        Some(Reliability::High),
    ),
    (
        "/code",
        "/",
        "fuse.grpcfuse",
        MountClass::Personal,
        "M2",
        Some(Reliability::High),
    ),
    (
        "/workspace",
        "/home/alice/code",
        "ext4",
        MountClass::Personal,
        "M3",
        Some(Reliability::High),
    ),
    (
        "/data",
        "/Users/bob/data",
        "ext4",
        MountClass::Personal,
        "M3",
        Some(Reliability::High),
    ),
    (
        "/data",
        "/mnt/c/Users/bob",
        "9p",
        MountClass::Personal,
        "M2",
        Some(Reliability::High),
    ),
    (
        "/data",
        "/mnt/c/Users/bob",
        "ext4",
        MountClass::Personal,
        "M3",
        Some(Reliability::High),
    ),
    (
        "/",
        "/",
        "overlay",
        MountClass::System,
        "M4",
        Some(Reliability::High),
    ),
    (
        "/dev/shm",
        "/",
        "tmpfs",
        MountClass::System,
        "M4",
        Some(Reliability::High),
    ),
    (
        "/etc/hosts",
        "/var/lib/docker/containers/abc/hosts",
        "ext4",
        MountClass::System,
        "M4",
        Some(Reliability::High),
    ),
    (
        "/run/secrets/token",
        "/x",
        "ext4",
        MountClass::System,
        "M4",
        Some(Reliability::High),
    ),
    (
        "/workspace",
        "/var/lib/docker/volumes/ws/_data",
        "ext4",
        MountClass::Ours,
        "M5",
        Some(Reliability::High),
    ),
    (
        "/var/lib/andromeda",
        "/",
        "ext4",
        MountClass::Ours,
        "M5",
        Some(Reliability::High),
    ),
    (
        "/data",
        "/srv/data",
        "ext4",
        MountClass::Personal,
        "M6",
        Some(Reliability::Medium),
    ),
    (
        "/cache",
        "/var/lib/docker/volumes/cache/_data",
        "ext4",
        MountClass::Other,
        "M7",
        None,
    ),
    ("/pvc", "/", "ext4", MountClass::Other, "M7", None),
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

const HOME_BIND: &str = "40 36 8:1 /home/alice/code /workspace rw - ext4 /dev/sda1 rw\n";

/// At least `size` bytes of system mounts, then a host home bind as the
/// last line, where a truncated read would lose it.
fn padded_table(size: usize) -> String {
    let line =
        "50 36 0:40 / /run/x rw - tmpfs tmpfs rw,lowerdir=/var/lib/docker/overlay2/l/ABCDEFGHIJ\n";
    let mut text = line.repeat(size / line.len() + 1);
    text.push_str(HOME_BIND);
    text
}

#[test]
fn a_large_mount_table_is_read_to_the_end() {
    // Well above the 1 MiB the readers used before, within the cap.
    let tree = Tree::new().file("/proc/self/mountinfo", &padded_table(3 << 20));
    let mut notes = Vec::new();
    let found = mounts(&tree.fs(), &ctx(&[]), &mut notes).expect("the table is readable");
    assert_eq!(personal_mounts(&found, &[]), [PathBuf::from("/workspace")]);
    assert_eq!(notes, Vec::<String>::new());
}

#[test]
fn an_unreadable_mount_table_is_unknown_not_empty() {
    let missing = Tree::new();
    let oversized = Tree::new().file("/proc/self/mountinfo", &padded_table(mountinfo::MAX_BYTES));
    let not_a_file = Tree::new().dir("/proc/self/mountinfo");
    for tree in [missing, oversized, not_a_file] {
        let mut notes = Vec::new();
        assert_eq!(mounts(&tree.fs(), &ctx(&[]), &mut notes), None);
        assert!(
            notes.iter().any(|n| n.contains("the mounts are unknown")),
            "{notes:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_mount_point_that_is_not_utf8_is_known_personal_and_noted() {
    use andromeda_env::linux::boundary::{BoundaryContext, signals};
    use andromeda_env::linux::mounts::{NOT_UTF8_RULE, unhideable};
    // A removable disk labelled in Latin-1: the kernel does not escape it.
    let tree = Tree::new().bytes(
        "/proc/self/mountinfo",
        b"36 35 0:30 / / rw - overlay overlay rw\n\
          60 36 0:50 / /media/alice/caf\xe9 rw,nosuid - tmpfs tmpfs rw\n\
          40 36 8:1 /home/alice/code /workspace rw - ext4 /dev/sda1 rw\n",
    );
    let mut notes = Vec::new();
    let found = mounts(&tree.fs(), &ctx(&[]), &mut notes).expect("the table is known");
    assert_eq!(found.len(), 3);
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].contains("/media/alice/caf\u{fffd} is not UTF-8"),
        "{notes:?}"
    );
    // Rendered with U+FFFD, and personal even though tmpfs would be M4.
    let odd = &found[1];
    assert_eq!(odd.mount_point, PathBuf::from("/media/alice/caf\u{fffd}"));
    assert_eq!(
        (odd.class, odd.rule.as_str(), odd.reliability),
        (
            MountClass::Personal,
            NOT_UTF8_RULE,
            Some(Reliability::Medium)
        )
    );
    assert!(unhideable(odd));
    assert!(!unhideable(&found[2]));
    // It cannot be waived; the host home bind next to it is still personal.
    let waived = personal_mounts(&found, &[PathBuf::from("/media"), "/workspace".into()]);
    assert_eq!(waived, [PathBuf::from("/media/alice/caf\u{fffd}")]);
    assert_eq!(
        personal_mounts(&found, &[]),
        [
            PathBuf::from("/media/alice/caf\u{fffd}"),
            PathBuf::from("/workspace")
        ]
    );
    // The report stays serializable.
    assert!(serde_json::to_string(&found).is_ok());
    // The overlay root still counts as boundary evidence.
    let ctx = BoundaryContext {
        arch: "x86_64",
        host_channel_vsock: false,
    };
    let mut notes = Vec::new();
    let ids: Vec<String> = signals(&tree.fs(), &ctx, &mut notes)
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert_eq!(ids, ["overlay_root"]);
    assert_eq!(notes, Vec::<String>::new());
}
