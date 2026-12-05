//! Mount classification M0–M7 and personal mounts (T07 §4.3.5).

mod support;

use std::collections::BTreeSet;
use std::path::PathBuf;

use andromeda_env::linux::mountinfo::{self, MountEntry};
use andromeda_env::linux::mounts::{
    DECLARED_RULE, HOME_BIND_RULE, MountContext, NOT_UTF8_RULE, OTHER_RULE, OURS_RULE, RULES,
    SHARED_FS_RULE, SYSTEM_RULE, UNKNOWN_BIND_RULE, WAIVABLE_RULES, classify, classify_one, mounts,
    personal_mounts, waivable,
};
use andromeda_env::report::{MountClass, MountFinding, Reliability};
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

fn paths(list: &[&str]) -> Vec<PathBuf> {
    list.iter().map(PathBuf::from).collect()
}

/// `(mount point, root, fstype, rule)`; the class and reliability follow
/// from the rule.
type Case = (&'static str, &'static str, &'static str, &'static str);

const CASES: &[Case] = &[
    ("/srv/photos/2024", "/", "ext4", DECLARED_RULE),
    ("/mnt/host/Projects", "/", "virtiofs", SHARED_FS_RULE),
    ("/code", "/", "fuse.grpcfuse", SHARED_FS_RULE),
    ("/workspace", "/home/alice/code", "ext4", HOME_BIND_RULE),
    ("/data", "/Users/bob/data", "ext4", HOME_BIND_RULE),
    ("/data", "/mnt/c/Users/bob", "9p", SHARED_FS_RULE),
    ("/data", "/mnt/c/Users/bob", "ext4", HOME_BIND_RULE),
    ("/", "/", "overlay", SYSTEM_RULE),
    ("/dev/shm", "/", "tmpfs", SYSTEM_RULE),
    (
        "/etc/hosts",
        "/var/lib/docker/containers/abc/hosts",
        "ext4",
        SYSTEM_RULE,
    ),
    ("/run/secrets/token", "/x", "ext4", SYSTEM_RULE),
    (
        "/workspace",
        "/var/lib/docker/volumes/ws/_data",
        "ext4",
        OURS_RULE,
    ),
    ("/var/lib/andromeda", "/", "ext4", OURS_RULE),
    ("/data", "/srv/data", "ext4", UNKNOWN_BIND_RULE),
    (
        "/cache",
        "/var/lib/docker/volumes/cache/_data",
        "ext4",
        OTHER_RULE,
    ),
    ("/pvc", "/", "ext4", OTHER_RULE),
];

fn expected(rule: &str) -> (MountClass, Option<Reliability>) {
    match rule {
        DECLARED_RULE | SHARED_FS_RULE | HOME_BIND_RULE => {
            (MountClass::Personal, Some(Reliability::High))
        }
        NOT_UTF8_RULE | UNKNOWN_BIND_RULE => (MountClass::Personal, Some(Reliability::Medium)),
        SYSTEM_RULE => (MountClass::System, Some(Reliability::High)),
        OURS_RULE => (MountClass::Ours, Some(Reliability::High)),
        OTHER_RULE => (MountClass::Other, None),
        other => panic!("unknown rule {other}"),
    }
}

#[test]
fn each_rule_matches_its_case() {
    let c = ctx(&["/srv/photos"]);
    for &(point, root, fstype, rule) in CASES {
        let e = entry(point, root, fstype);
        let (class, reliability) = expected(rule);
        assert_eq!(classify_one(&e, &c), (class, rule, reliability), "{e:?}");
    }
}

#[cfg(unix)]
#[test]
fn every_rule_is_listed_and_reachable() {
    use std::os::unix::ffi::OsStringExt;
    let c = ctx(&["/srv/photos"]);
    let mut reached: BTreeSet<&str> = CASES
        .iter()
        .map(|&(point, root, fstype, _)| classify_one(&entry(point, root, fstype), &c).1)
        .collect();
    let mut odd = entry("/", "/", "tmpfs");
    odd.mount_point = std::ffi::OsString::from_vec(b"/media/caf\xe9".to_vec()).into();
    reached.insert(classify_one(&odd, &c).1);
    assert_eq!(reached, RULES.iter().copied().collect::<BTreeSet<_>>());
    assert_eq!(RULES.len(), reached.len(), "RULES has a duplicate");
}

#[test]
fn only_detected_rules_can_be_waived() {
    assert_eq!(
        WAIVABLE_RULES,
        [SHARED_FS_RULE, HOME_BIND_RULE, UNKNOWN_BIND_RULE]
    );
    for rule in RULES {
        assert_eq!(waivable(rule), WAIVABLE_RULES.contains(rule), "{rule}");
    }
    // An allow list: the macOS guest's host_declared (T07 §4.11) and any
    // rule not listed stay, even though they do not start with "M1".
    for rule in [
        NOT_UTF8_RULE,
        DECLARED_RULE,
        "host_declared",
        "M1",
        "M6",
        "",
    ] {
        assert!(!waivable(rule), "{rule}");
    }
    let finding = |point: &str, rule: &str| MountFinding {
        mount_point: point.into(),
        fstype: "virtiofs".into(),
        root: "/".into(),
        class: MountClass::Personal,
        rule: rule.into(),
        reliability: Some(Reliability::High),
    };
    let findings = [
        finding("/mnt/host/Projects", "host_declared"),
        finding("/mnt/host/Music", SHARED_FS_RULE),
    ];
    assert_eq!(
        personal_mounts(&findings, &[], &paths(&["/mnt/host"])),
        [PathBuf::from("/mnt/host/Projects")]
    );
}

#[test]
fn golden_rules_are_ones_the_classifier_returns() {
    fn rules<'a>(value: &'a serde_json::Value, out: &mut Vec<&'a str>) {
        match value {
            serde_json::Value::Object(map) => {
                for (key, v) in map {
                    match (key.as_str(), v) {
                        ("rule", serde_json::Value::String(s)) => out.push(s),
                        _ => rules(v, out),
                    }
                }
            }
            serde_json::Value::Array(items) => items.iter().for_each(|v| rules(v, out)),
            _ => {}
        }
    }
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let mut seen = 0;
    for file in std::fs::read_dir(&dir).unwrap() {
        let path = file.unwrap().path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mut found = Vec::new();
        rules(&value, &mut found);
        for rule in found {
            assert!(RULES.contains(&rule), "{}: {rule}", path.display());
            seen += 1;
        }
    }
    assert!(seen > 0, "no rule in {}", dir.display());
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
    let declared = paths(&["/srv/photos"]);
    assert_eq!(
        personal_mounts(&findings, &declared, &[]),
        paths(&["/data", "/mnt/host/Projects", "/srv/photos"])
    );
    // not_personal removes detected mounts but never a declared one.
    assert_eq!(
        personal_mounts(
            &findings,
            &declared,
            &paths(&["/data", "/srv", "/mnt/host"])
        ),
        paths(&["/srv/photos"])
    );
}

#[test]
fn declared_paths_are_personal_whatever_the_mounts() {
    let declared = paths(&["/data/personal"]);
    // Inside a bind of unknown origin that a Ring 1 waiver covers: the
    // mount goes, the declared path stays.
    let findings = classify(
        &[
            entry("/", "/", "overlay"),
            entry("/data", "/srv/data", "ext4"),
        ],
        &ctx(&["/data/personal"]),
    );
    assert_eq!(findings[1].rule, UNKNOWN_BIND_RULE);
    assert_eq!(
        personal_mounts(&findings, &declared, &paths(&["/data"])),
        declared
    );
    assert_eq!(
        personal_mounts(&findings, &declared, &paths(&["/"])),
        declared
    );
    // Inside the container's root filesystem, no waiver.
    let root_only = classify(&[entry("/", "/", "overlay")], &ctx(&["/data/personal"]));
    assert_eq!(personal_mounts(&root_only, &declared, &[]), declared);
    // The mount table unknown: no findings, the declaration still counts.
    assert_eq!(personal_mounts(&[], &declared, &paths(&["/"])), declared);
    // Sorted and deduplicated with the mounts.
    let both = classify(
        &[entry("/data/personal", "/srv/p", "ext4")],
        &ctx(&["/data/personal"]),
    );
    assert_eq!(
        personal_mounts(&both, &paths(&["/data/personal", "/a"]), &[]),
        paths(&["/a", "/data/personal"])
    );
}

#[test]
fn a_declared_path_without_a_mount_is_noted() {
    let tree = Tree::new().file(
        "/proc/self/mountinfo",
        "36 35 0:30 / / rw - overlay overlay rw\n\
         40 36 8:1 /srv/data /data rw - ext4 /dev/sda1 rw\n\
         41 36 8:1 / /srv/photos/2024 rw - ext4 /dev/sdb1 rw\n",
    );
    let c = ctx(&["/data/personal", "/srv/photos"]);
    let mut notes = Vec::new();
    let found = mounts(&tree.fs(), &c, &mut notes).expect("the table is known");
    assert_eq!(found[2].rule, DECLARED_RULE);
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].contains("declared personal path /data/personal has no mount"),
        "{notes:?}"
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
    assert_eq!(
        personal_mounts(&found, &[], &[]),
        [PathBuf::from("/workspace")]
    );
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

#[test]
fn a_malformed_or_empty_mount_table_is_unknown_not_partial() {
    // The home bind parses; the line after it does not. A partial table
    // would claim the unparsed line is no personal data.
    let partial = format!("36 35 0:30 / / rw - overlay overlay rw\n{HOME_BIND}41 36 8:1 /srv/x\n");
    for (table, says) in [
        (partial.as_str(), "1 lines could not be parsed"),
        ("garbage\n", "1 lines could not be parsed"),
        ("", "lists no mounts"),
        ("\n  \n", "lists no mounts"),
    ] {
        let tree = Tree::new().file("/proc/self/mountinfo", table);
        let mut notes = Vec::new();
        assert_eq!(mounts(&tree.fs(), &ctx(&[]), &mut notes), None, "{table:?}");
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].contains(says) && notes[0].ends_with("the mounts are unknown"),
            "{notes:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_mount_point_that_is_not_utf8_is_known_personal_and_noted() {
    use andromeda_env::linux::boundary::{BoundaryContext, signals};
    use andromeda_env::linux::mounts::unhideable;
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
    let waived = personal_mounts(&found, &[], &paths(&["/media", "/workspace"]));
    assert_eq!(waived, [PathBuf::from("/media/alice/caf\u{fffd}")]);
    assert_eq!(
        personal_mounts(&found, &[], &[]),
        paths(&["/media/alice/caf\u{fffd}", "/workspace"])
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
