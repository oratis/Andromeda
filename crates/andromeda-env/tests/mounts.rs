//! Mount classification M0–M7 and personal mounts (T07 §4.3.5).

mod support;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use andromeda_env::linux::mountinfo::{self, MountEntry};
use andromeda_env::linux::mounts::{
    DECLARED_RULE, HOME_BIND_RULE, HOME_MARKERS, HOST_DATA_RULE, MountContext, NOT_UTF8_RULE,
    OTHER_RULE, OURS_RULE, RULES, SHARED_FS_RULE, SYSTEM_RULE, UNKNOWN_BIND_RULE, WAIVABLE_RULES,
    WORKSPACE_HOME_RULE, classify, classify_one, home_markers, mounts, personal_mounts, waivable,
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
        workspace: paths(&["/workspace", "/var/lib/andromeda/workspace"]),
        tool_home: paths(&["/workspace/.home", "/var/lib/andromeda/workspace/.home"]),
    }
}

fn paths(list: &[&str]) -> Vec<PathBuf> {
    list.iter().map(PathBuf::from).collect()
}

/// `(mount point, root, fstype, rule)`; the class and reliability follow
/// from the rule.
type Case = (&'static str, &'static str, &'static str, &'static str);

const CASES: &[Case] = &[
    // M1, by path components.
    ("/srv/photos/2024", "/", "ext4", DECLARED_RULE),
    (
        "/srv/photos",
        "/var/lib/docker/volumes/p/_data",
        "ext4",
        DECLARED_RULE,
    ),
    ("/srv/photosx", "/", "ext4", OTHER_RULE),
    // M2: shared folders, network shares, removable media, FUSE.
    ("/mnt/host/Projects", "/", "virtiofs", SHARED_FS_RULE),
    ("/code", "/", "fuse.grpcfuse", SHARED_FS_RULE),
    ("/data", "/mnt/c/Users/bob", "9p", SHARED_FS_RULE),
    ("/data", "/", "fuse.rclone", SHARED_FS_RULE),
    ("/data", "/", "fuse.s3fs", SHARED_FS_RULE),
    ("/data", "/bucket", "fuse.gcsfuse", SHARED_FS_RULE),
    ("/Users/bob", "/", "fuse.osxfs", SHARED_FS_RULE),
    ("/data", "/", "fuse", SHARED_FS_RULE),
    ("/data", "/", "fuseblk", SHARED_FS_RULE),
    ("/data", "/", "vfat", SHARED_FS_RULE),
    ("/data", "/", "exfat", SHARED_FS_RULE),
    ("/data", "/", "ntfs", SHARED_FS_RULE),
    ("/data", "/", "ntfs3", SHARED_FS_RULE),
    ("/data", "/", "ceph", SHARED_FS_RULE),
    ("/data", "/", "glusterfs", SHARED_FS_RULE),
    ("/data", "/", "smbfs", SHARED_FS_RULE),
    // The EFI system partition is not removable media; a look-alike is.
    ("/boot/efi", "/", "vfat", OTHER_RULE),
    ("/efi", "/", "vfat", OTHER_RULE),
    ("/bootstrap", "/", "vfat", SHARED_FS_RULE),
    // System FUSE: lxcfs, the FUSE control fs, a FUSE container root and
    // anything under /proc or /sys.
    ("/proc/cpuinfo", "/proc/cpuinfo", "fuse.lxcfs", SYSTEM_RULE),
    (
        "/sys/devices/system/cpu/online",
        "/sys/devices/system/cpu/online",
        "fuse.lxcfs",
        SYSTEM_RULE,
    ),
    ("/var/lib/lxcfs", "/", "fuse.lxcfs", SYSTEM_RULE),
    ("/proc/meminfo", "/meminfo", "fuse.other", SYSTEM_RULE),
    ("/sys/fs/fuse/connections", "/", "fusectl", SYSTEM_RULE),
    ("/", "/", "fuse.fuse-overlayfs", SYSTEM_RULE),
    // M3, and look-alikes of a home root.
    ("/workspace", "/home/alice/code", "ext4", HOME_BIND_RULE),
    ("/data", "/Users/bob/data", "ext4", HOME_BIND_RULE),
    ("/data", "/mnt/c/Users/bob", "ext4", HOME_BIND_RULE),
    ("/data", "/root/notes", "ext4", HOME_BIND_RULE),
    ("/data", "/homework/x", "ext4", UNKNOWN_BIND_RULE),
    // Rootless named volumes are not home data; anything else there is.
    (
        "/workspace",
        "/home/alice/.local/share/containers/storage/volumes/ws/_data",
        "ext4",
        OURS_RULE,
    ),
    (
        "/var/lib/andromeda",
        "/home/alice/.local/share/docker/volumes/state/_data",
        "ext4",
        OURS_RULE,
    ),
    (
        "/cache",
        "/home/alice/.local/share/containers/storage/volumes/cache/_data",
        "ext4",
        OTHER_RULE,
    ),
    (
        "/cache",
        "/root/.local/share/docker/volumes/cache/_data/sub",
        "xfs",
        OTHER_RULE,
    ),
    (
        "/data",
        "/home/alice/.local/share/containers/x",
        "ext4",
        HOME_BIND_RULE,
    ),
    (
        "/data",
        "/home/alice/.local/share/containers/storage/volumes/v",
        "ext4",
        HOME_BIND_RULE,
    ),
    (
        "/workspace",
        "/home/alice/.local/share/containers/storage/volumes/../../../../code",
        "ext4",
        HOME_BIND_RULE,
    ),
    (
        "/workspace",
        "/home/alice/.local/share/containers/storage/volumes/v/_data/../../../../../../code",
        "ext4",
        HOME_BIND_RULE,
    ),
    (
        "/workspace",
        "/home/alice/projects/.local/share/docker/volumes/v/_data",
        "ext4",
        HOME_BIND_RULE,
    ),
    // M3b: a whole filesystem where a host keeps user data, by path
    // components.
    ("/home", "/", "ext4", HOST_DATA_RULE),
    ("/home/alice", "/", "btrfs", HOST_DATA_RULE),
    ("/Users", "/", "ext4", HOST_DATA_RULE),
    ("/root", "/", "ext4", HOST_DATA_RULE),
    ("/host", "/", "ext4", HOST_DATA_RULE),
    ("/run/host", "/", "xfs", HOST_DATA_RULE),
    ("/run/host/tmp", "/", "tmpfs", HOST_DATA_RULE),
    ("/media/alice/usb", "/", "ext4", HOST_DATA_RULE),
    ("/run/media/alice/usb", "/", "ext4", HOST_DATA_RULE),
    ("/mnt", "/", "ext4", HOST_DATA_RULE),
    ("/mnt/data", "/", "xfs", HOST_DATA_RULE),
    ("/homework/x", "/", "ext4", OTHER_RULE),
    ("/mediax", "/", "ext4", OTHER_RULE),
    ("/hostfs", "/", "ext4", HOST_DATA_RULE),
    ("/rootfs", "/", "xfs", HOST_DATA_RULE),
    ("/hostfsx", "/", "ext4", OTHER_RULE),
    ("/run/hostx", "/", "ext4", OTHER_RULE),
    // M4.
    ("/", "/", "overlay", SYSTEM_RULE),
    ("/", "/@", "btrfs", SYSTEM_RULE),
    ("/dev", "/", "tmpfs", SYSTEM_RULE),
    ("/dev/shm", "/", "tmpfs", SYSTEM_RULE),
    ("/tmp", "/", "tmpfs", SYSTEM_RULE),
    ("/tmp", "/", "ext4", SYSTEM_RULE),
    ("/scratch", "/", "tmpfs", SYSTEM_RULE),
    (
        "/etc/hosts",
        "/var/lib/docker/containers/abc/hosts",
        "ext4",
        SYSTEM_RULE,
    ),
    (
        "/etc/hosts",
        "/containers/storage/overlay-containers/abc/userdata/hosts",
        "tmpfs",
        SYSTEM_RULE,
    ),
    (
        "/run/.containerenv",
        "/containers/overlay-containers/abc/userdata/.containerenv",
        "tmpfs",
        SYSTEM_RULE,
    ),
    ("/run/secrets/token", "/x", "ext4", SYSTEM_RULE),
    ("/proc/kcore", "/null", "tmpfs", SYSTEM_RULE),
    ("/proc/asound", "/", "tmpfs", SYSTEM_RULE),
    ("/sys/firmware", "/", "tmpfs", SYSTEM_RULE),
    ("/sys/fs/cgroup", "/docker/abc", "cgroup2", SYSTEM_RULE),
    ("/dev/null", "/null", "devtmpfs", SYSTEM_RULE),
    ("/run/netns/x", "net:[4026531840]", "nsfs", SYSTEM_RULE),
    // Look-alikes of a runtime bind.
    ("/etc/hostsx", "/x", "ext4", UNKNOWN_BIND_RULE),
    ("/run/secretsX", "/x", "ext4", UNKNOWN_BIND_RULE),
    // A bind out of a filesystem that can hold data is not system, nor is
    // a bind at a system mount point.
    ("/ssh-agent", "/keyring/ssh", "tmpfs", UNKNOWN_BIND_RULE),
    ("/root/.gnupg", "/gnupg", "tmpfs", UNKNOWN_BIND_RULE),
    ("/data", "/data", "tmpfs", UNKNOWN_BIND_RULE),
    ("/data", "/srv/x", "overlay", UNKNOWN_BIND_RULE),
    ("/data", "/x", "autofs", UNKNOWN_BIND_RULE),
    ("/data", "/x", "fuse.fuse-overlayfs", UNKNOWN_BIND_RULE),
    ("/tmp", "/srv/scratch", "ext4", UNKNOWN_BIND_RULE),
    ("/run", "/x", "tmpfs", UNKNOWN_BIND_RULE),
    // M5 only for a whole filesystem or a container volume; any other
    // bind at our path is M6.
    (
        "/workspace",
        "/var/lib/docker/volumes/ws/_data",
        "ext4",
        OURS_RULE,
    ),
    ("/workspace", "/", "ext4", OURS_RULE),
    ("/var/lib/andromeda", "/", "ext4", OURS_RULE),
    ("/workspace", "/alice/code", "ext4", UNKNOWN_BIND_RULE),
    (
        "/workspace",
        "/@home/alice/code",
        "btrfs",
        UNKNOWN_BIND_RULE,
    ),
    ("/workspace", "/root", "ext4", UNKNOWN_BIND_RULE),
    ("/workspace", "/home", "ext4", UNKNOWN_BIND_RULE),
    (
        "/var/lib/andromeda",
        "/alice/state",
        "xfs",
        UNKNOWN_BIND_RULE,
    ),
    (
        "/workspace",
        "/var/lib/docker/volumes/../../../home/alice",
        "ext4",
        UNKNOWN_BIND_RULE,
    ),
    // M6 and M7.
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
        NOT_UTF8_RULE | HOST_DATA_RULE | WORKSPACE_HOME_RULE | UNKNOWN_BIND_RULE => {
            (MountClass::Personal, Some(Reliability::Medium))
        }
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
    // M5h comes from `mounts`, which looks inside the workspace.
    let tree = Tree::new()
        .file(
            "/proc/self/mountinfo",
            "40 36 8:1 / /workspace rw - ext4 /dev/sdb rw\n",
        )
        .dir("/workspace/.ssh");
    let found = mounts(&tree.fs(), &c, &mut Vec::new()).expect("the table is known");
    let rules: Vec<&str> = found.iter().map(|f| f.rule.as_str()).collect();
    assert_eq!(rules, [WORKSPACE_HOME_RULE]);
    reached.insert(WORKSPACE_HOME_RULE);
    assert_eq!(reached, RULES.iter().copied().collect::<BTreeSet<_>>());
    assert_eq!(RULES.len(), reached.len(), "RULES has a duplicate");
}

#[test]
fn the_same_point_is_ours_or_personal_by_its_root() {
    // `docker run -v ~/code:/workspace` with /home on its own partition:
    // the root does not start with /home/, but it is a bind of unknown
    // origin, and being our path does not vouch for it.
    let c = ctx(&[]);
    let volume = classify(
        &[entry(
            "/workspace",
            "/var/lib/docker/volumes/ws/_data",
            "ext4",
        )],
        &c,
    );
    assert_eq!(volume[0].class, MountClass::Ours);
    assert_eq!(personal_mounts(&volume, &[], &[]), Vec::<PathBuf>::new());
    for root in ["/alice/code", "/@home/alice/code", "/root", "/home"] {
        let bind = classify(&[entry("/workspace", root, "ext4")], &c);
        assert_eq!(
            (bind[0].class, bind[0].rule.as_str()),
            (MountClass::Personal, UNKNOWN_BIND_RULE),
            "{root}"
        );
        assert_eq!(
            personal_mounts(&bind, &[], &[]),
            [PathBuf::from("/workspace")]
        );
    }
}

#[test]
fn only_detected_rules_can_be_waived() {
    assert_eq!(
        WAIVABLE_RULES,
        [
            SHARED_FS_RULE,
            HOME_BIND_RULE,
            HOST_DATA_RULE,
            WORKSPACE_HOME_RULE,
            UNKNOWN_BIND_RULE
        ]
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

/// Real tables: none of these runtimes' own mounts is personal data.
const DOCKER: &str = "\
625 624 0:51 / / rw,relatime master:301 - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/A:/var/lib/docker/overlay2/l/B,upperdir=/var/lib/docker/overlay2/x/diff,workdir=/var/lib/docker/overlay2/x/work
626 625 0:54 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
627 625 0:55 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755,inode64
628 627 0:56 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,gid=5,mode=620,ptmxmode=666
629 625 0:57 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro
630 629 0:30 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw,nsdelegate,memory_recursiveprot
631 627 0:53 / /dev/mqueue rw,nosuid,nodev,noexec,relatime - mqueue mqueue rw
632 627 0:58 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs shm rw,size=65536k,inode64
633 625 8:1 /var/lib/docker/containers/abc/resolv.conf /etc/resolv.conf rw,relatime - ext4 /dev/sda1 rw
634 625 8:1 /var/lib/docker/containers/abc/hostname /etc/hostname rw,relatime - ext4 /dev/sda1 rw
635 625 8:1 /var/lib/docker/containers/abc/hosts /etc/hosts rw,relatime - ext4 /dev/sda1 rw
636 625 8:1 /var/lib/docker/volumes/andromeda-state/_data /var/lib/andromeda rw,relatime master:1 - ext4 /dev/sda1 rw
637 625 8:1 /var/lib/docker/volumes/andromeda-work/_data /workspace rw,relatime master:1 - ext4 /dev/sda1 rw
584 626 0:54 /bus /proc/bus ro,nosuid,nodev,noexec,relatime - proc proc rw
587 626 0:54 /sys /proc/sys ro,nosuid,nodev,noexec,relatime - proc proc rw
588 626 0:54 /sysrq-trigger /proc/sysrq-trigger ro,nosuid,nodev,noexec,relatime - proc proc rw
589 626 0:59 / /proc/asound ro,relatime - tmpfs tmpfs ro,inode64
590 626 0:60 / /proc/acpi ro,relatime - tmpfs tmpfs ro,inode64
591 626 0:55 /null /proc/kcore rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755,inode64
592 626 0:55 /null /proc/keys rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755,inode64
593 626 0:55 /null /proc/timer_list rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755,inode64
594 629 0:61 / /sys/firmware ro,relatime - tmpfs tmpfs ro,inode64
";

const KUBERNETES: &str = "\
1 0 0:300 / / rw,relatime master:1 - overlay overlay rw,lowerdir=/var/lib/containerd/l/A
2 1 0:301 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
3 1 0:302 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755
4 3 0:303 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,gid=5,mode=620,ptmxmode=666
5 3 0:299 / /dev/mqueue rw,nosuid,nodev,noexec,relatime - mqueue mqueue rw
6 1 0:304 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro
7 6 0:30 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw
8 1 259:1 /var/lib/kubelet/pods/u/volumes/kubernetes.io~empty-dir/state /var/lib/andromeda rw,relatime - ext4 /dev/nvme0n1p1 rw
9 1 259:1 /var/lib/kubelet/pods/u/etc-hosts /etc/hosts rw,relatime - ext4 /dev/nvme0n1p1 rw
10 3 259:1 /var/lib/kubelet/pods/u/containers/andromeda/abc /dev/termination-log rw,relatime - ext4 /dev/nvme0n1p1 rw
11 1 259:1 /var/lib/containerd/io.containerd.grpc.v1.cri/sandboxes/abc/hostname /etc/hostname rw,relatime - ext4 /dev/nvme0n1p1 rw
12 1 259:1 /var/lib/containerd/io.containerd.grpc.v1.cri/sandboxes/abc/resolv.conf /etc/resolv.conf rw,relatime - ext4 /dev/nvme0n1p1 rw
13 3 0:298 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs shm rw,size=65536k
14 1 0:297 / /var/run/secrets/kubernetes.io/serviceaccount ro,relatime - tmpfs tmpfs rw,size=1048576k
15 1 8:16 / /workspace rw,relatime - ext4 /dev/sdb rw
16 2 0:302 /null /proc/kcore rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755
";

/// Rootless Podman with named volumes; `{root}` is the container root.
const PODMAN_ROOTLESS: &str = "\
{root}
1001 1000 0:82 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
1002 1000 0:83 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755,uid=1000,gid=1000,inode64
1003 1000 0:84 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs rw
1004 1002 0:85 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,gid=100004,mode=620,ptmxmode=666
1005 1002 0:79 / /dev/mqueue rw,nosuid,nodev,noexec,relatime - mqueue mqueue rw
1006 1000 0:39 /containers/overlay-containers/abc/userdata/.containerenv /run/.containerenv rw,nosuid,nodev,relatime - tmpfs tmpfs rw,size=1625548k,mode=700,uid=1000,gid=1000,inode64
1007 1000 0:39 /containers/overlay-containers/abc/userdata/hostname /etc/hostname rw,nosuid,nodev,relatime - tmpfs tmpfs rw,size=1625548k,mode=700,uid=1000,gid=1000,inode64
1008 1000 0:39 /containers/overlay-containers/abc/userdata/hosts /etc/hosts rw,nosuid,nodev,relatime - tmpfs tmpfs rw,size=1625548k,mode=700,uid=1000,gid=1000,inode64
1009 1000 0:39 /containers/overlay-containers/abc/userdata/resolv.conf /etc/resolv.conf rw,nosuid,nodev,relatime - tmpfs tmpfs rw,size=1625548k,mode=700,uid=1000,gid=1000,inode64
1010 1002 0:78 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs shm rw,size=64000k,uid=1000,gid=1000,inode64
1011 1000 8:2 /home/alice/.local/share/containers/storage/volumes/andromeda-state/_data /var/lib/andromeda rw,relatime - ext4 /dev/sda2 rw
1012 1000 8:2 /home/alice/.local/share/containers/storage/volumes/andromeda-work/_data /workspace rw,relatime - ext4 /dev/sda2 rw
1013 1003 0:30 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot
1014 1002 0:5 /null /dev/null rw,nosuid,noexec,relatime - devtmpfs devtmpfs rw,size=4096k,mode=755,inode64
1015 1002 0:5 /tty /dev/tty rw,nosuid,noexec,relatime - devtmpfs devtmpfs rw,size=4096k,mode=755,inode64
1016 1001 0:5 /null /proc/kcore ro,nosuid,noexec,relatime - devtmpfs devtmpfs rw,size=4096k,mode=755,inode64
1017 1001 0:86 / /proc/acpi ro,relatime - tmpfs tmpfs ro,size=0k,uid=1000,gid=1000,inode64
1018 1003 0:87 / /sys/firmware ro,relatime - tmpfs tmpfs ro,size=0k,uid=1000,gid=1000,inode64
";

#[test]
fn container_runtimes_add_no_personal_data() {
    let overlay = "1000 900 0:80 / / rw,relatime - overlay overlay rw,lowerdir=/home/alice/.local/share/containers/storage/overlay/l/A,userxattr";
    let fuse = "1000 900 0:80 / / rw,nodev,noatime - fuse.fuse-overlayfs fuse-overlayfs rw,user_id=0,group_id=0,default_permissions,allow_other";
    let tables = [
        ("docker", DOCKER.to_owned()),
        ("kubernetes", KUBERNETES.to_owned()),
        (
            "podman-rootless",
            PODMAN_ROOTLESS.replace("{root}", overlay),
        ),
        (
            "podman-rootless fuse-overlayfs",
            PODMAN_ROOTLESS.replace("{root}", fuse),
        ),
    ];
    for (name, table) in tables {
        let tree = Tree::new().file("/proc/self/mountinfo", &table);
        let mut notes = Vec::new();
        let found = mounts(&tree.fs(), &ctx(&[]), &mut notes).expect(name);
        assert_eq!(notes, Vec::<String>::new(), "{name}");
        assert_eq!(
            personal_mounts(&found, &[], &[]),
            Vec::<PathBuf>::new(),
            "{name}"
        );
        let ours: Vec<PathBuf> = found
            .iter()
            .filter(|f| f.class == MountClass::Ours)
            .map(|f| f.mount_point.clone())
            .collect();
        assert_eq!(ours, paths(&["/var/lib/andromeda", "/workspace"]), "{name}");
    }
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
    // Every golden below tests/golden, the fixtures' included.
    fn json_files(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                json_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "json") {
                out.push(path);
            }
        }
    }
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let mut files = Vec::new();
    json_files(&dir, &mut files);
    let mut seen = 0;
    for path in files {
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

/// A workspace mount of its own: a dedicated disk (root `/`).
const WORKSPACE_DISK: &str = "\
36 35 0:30 / / rw - overlay overlay rw
40 36 8:17 / /workspace rw - ext4 /dev/sdb1 rw
";

fn workspace_finding(fs: &dyn andromeda_env::hostfs::HostFs) -> (MountFinding, Vec<String>) {
    let mut notes = Vec::new();
    let found = mounts(fs, &ctx(&[]), &mut notes).expect("the table is known");
    let ws = found
        .into_iter()
        .find(|f| f.mount_point == Path::new("/workspace"))
        .expect("the workspace is listed");
    (ws, notes)
}

fn assert_home_like(fs: &dyn andromeda_env::hostfs::HostFs, marker: &str) {
    let (ws, notes) = workspace_finding(fs);
    assert_eq!(
        (ws.class, ws.rule.as_str(), ws.reliability),
        (
            MountClass::Personal,
            WORKSPACE_HOME_RULE,
            Some(Reliability::Medium)
        ),
        "{marker}"
    );
    assert_eq!(notes.len(), 1, "{marker}: {notes:?}");
    assert!(
        notes[0].contains("workspace mount /workspace looks like a home directory")
            && notes[0].contains(marker)
            && notes[0].contains("Mount a project directory"),
        "{marker}: {notes:?}"
    );
    assert_eq!(
        personal_mounts(std::slice::from_ref(&ws), &[], &[]),
        [PathBuf::from("/workspace")],
        "{marker}"
    );
}

/// The markers that are directories; the rest are files.
const DIR_MARKERS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".password-store",
    ".config/gcloud",
    ".local/share/keyrings",
    ".mozilla",
];

/// `-v ~:/workspace` with the home its own filesystem (systemd-homed, a
/// per-user ZFS dataset): each credential at the top level makes the
/// workspace personal data, though the path is ours and the root is `/`.
#[test]
fn a_workspace_that_is_a_home_is_personal() {
    for marker in HOME_MARKERS {
        let tree = Tree::new()
            .file("/proc/self/mountinfo", WORKSPACE_DISK)
            .file("/workspace/README.md", "x");
        let at = format!("/workspace/{marker}");
        let tree = if DIR_MARKERS.contains(marker) {
            tree.dir(&at)
        } else {
            tree.file(&at, "secret")
        };
        assert_home_like(&tree.fs(), marker);
    }
}

/// `-v /:/workspace`: a host root.
#[test]
fn a_workspace_that_is_a_host_root_is_personal() {
    let tree = Tree::new()
        .file("/proc/self/mountinfo", WORKSPACE_DISK)
        .file("/workspace/etc/passwd", "root:x:0:0::/root:/bin/sh\n")
        .dir("/workspace/usr/bin");
    assert_home_like(&tree.fs(), "etc/passwd");
}

/// `-v /home:/workspace` with `/home` on its own partition: homes one
/// level down, whether `andromedad` can read them or not.
#[test]
fn a_workspace_that_is_a_tree_of_homes_is_personal() {
    let tree = Tree::new()
        .file("/proc/self/mountinfo", WORKSPACE_DISK)
        .dir("/workspace/lost+found")
        .file("/workspace/alice/.kube/config", "x");
    assert_home_like(&tree.fs(), "*/.kube/config");

    // bob's home is 0700 and not ours: what cannot be read is not shown
    // harmless. The note never names bob.
    let tree = Tree::new()
        .file("/proc/self/mountinfo", WORKSPACE_DISK)
        .dir("/workspace/bob/Documents");
    let fs = Unlistable {
        inner: tree.fs(),
        path: PathBuf::from("/workspace/bob"),
    };
    assert_home_like(&fs, "a top-level directory that cannot be listed");
    let (_, notes) = workspace_finding(&fs);
    assert!(!notes[0].contains("bob"), "{notes:?}");
    // So is a workspace that cannot be listed at all.
    let fs = Unlistable {
        inner: tree.fs(),
        path: PathBuf::from("/workspace"),
    };
    assert_eq!(
        home_markers(&fs, Path::new("/workspace"), &[]),
        ["a workspace that cannot be listed"]
    );
}

/// The #127 re-review: the agent account's home is `/workspace/.home`
/// (00 §2), where `ssh`, `gpg` and `gcloud` leave their files. In the
/// recommended deployment (`-v andromeda-ws:/workspace`) the workspace
/// stays ours, whether `andromedad` can list `.home` or not; so does the
/// single-volume spelling. A real home at the workspace is still found
/// next to it. `.home` as a mount of its own is looked into like any other
/// workspace mount (second re-review): `-v ~:/workspace/.home` with the
/// home its own filesystem, or `-v /home:/workspace/.home`, is M5h, and
/// waiving `/workspace/.home` leaves `/workspace` alone.
#[test]
fn the_agents_own_home_is_not_a_home_like_workspace() {
    let agent_home = |tree: Tree| {
        tree.file(
            "/workspace/.home/.ssh/known_hosts",
            "github.com ssh-ed25519 x",
        )
        .dir("/workspace/.home/.gnupg")
        .file("/workspace/.home/.config/gcloud/credentials.db", "x")
        .file("/workspace/.home/.aws/config", "x")
        .file("/workspace/.home/.bash_history", "ls")
        .file("/workspace/app/src/main.rs", "x")
    };
    let tree = agent_home(Tree::new().file("/proc/self/mountinfo", WORKSPACE_DISK));
    let (ws, notes) = workspace_finding(&tree.fs());
    assert_eq!((ws.class, ws.rule.as_str()), (MountClass::Ours, OURS_RULE));
    assert_eq!(notes, Vec::<String>::new());
    // 0700 and owned by the agent: andromedad cannot list it.
    let fs = Unlistable {
        inner: tree.fs(),
        path: PathBuf::from("/workspace/.home"),
    };
    let (ws, notes) = workspace_finding(&fs);
    assert_eq!((ws.rule.as_str(), notes.len()), (OURS_RULE, 0), "{notes:?}");
    // The single-volume spelling.
    let single = Tree::new()
        .file("/var/lib/andromeda/workspace/.home/.ssh/id_ed25519", "x")
        .dir("/var/lib/andromeda/workspace/.home/.gnupg");
    let skip = paths(&["/workspace/.home", "/var/lib/andromeda/workspace/.home"]);
    assert_eq!(
        home_markers(
            &single.fs(),
            Path::new("/var/lib/andromeda/workspace"),
            &skip
        ),
        Vec::<String>::new()
    );

    // A real home at the workspace is still found next to `.home`.
    let tree =
        agent_home(Tree::new().file("/proc/self/mountinfo", WORKSPACE_DISK)).dir("/workspace/.ssh");
    assert_home_like(&tree.fs(), ".ssh");
    let tree = agent_home(Tree::new().file("/proc/self/mountinfo", WORKSPACE_DISK))
        .file("/workspace/alice/.zsh_history", "x");
    assert_home_like(&tree.fs(), "*/.zsh_history");

    // `.home` a whole filesystem of its own: a home, or a tree of homes.
    let own_mount = "36 35 0:30 / / rw - overlay overlay rw\n\
                     40 36 8:17 / /workspace rw - ext4 /dev/sdb1 rw\n\
                     41 40 8:33 / /workspace/.home rw - ext4 /dev/sdc1 rw\n";
    let a_home = agent_home(Tree::new().file("/proc/self/mountinfo", own_mount));
    let homes = Tree::new()
        .file("/proc/self/mountinfo", own_mount)
        .file("/workspace/.home/alice/.ssh/id_ed25519", "k")
        .file("/workspace/app/src/main.rs", "x");
    for (tree, marker) in [(a_home, ".ssh, .gnupg"), (homes, "*/.ssh")] {
        let mut notes = Vec::new();
        let found = mounts(&tree.fs(), &ctx(&[]), &mut notes).unwrap();
        let rules: Vec<_> = found
            .iter()
            .map(|f| (f.mount_point.to_str().unwrap(), f.class, f.rule.as_str()))
            .collect();
        assert_eq!(
            rules,
            [
                ("/", MountClass::System, SYSTEM_RULE),
                ("/workspace", MountClass::Ours, OURS_RULE),
                (
                    "/workspace/.home",
                    MountClass::Personal,
                    WORKSPACE_HOME_RULE
                ),
            ],
            "{marker}"
        );
        assert_eq!(found[2].reliability, Some(Reliability::Medium), "{marker}");
        assert_eq!(notes.len(), 1, "{marker}: {notes:?}");
        assert!(
            notes[0].starts_with("workspace mount /workspace/.home looks like a home")
                && notes[0].contains(marker),
            "{marker}: {notes:?}"
        );
        // An operator whose agent home is a dedicated disk waives just it.
        assert_eq!(
            personal_mounts(&found, &[], &[]),
            [PathBuf::from("/workspace/.home")]
        );
        assert_eq!(
            personal_mounts(&found, &[], &paths(&["/workspace/.home"])),
            Vec::<PathBuf>::new()
        );
    }
}

/// The skip is exactly the agent's home, by whole path: a directory whose
/// name only starts with `.home`, and a `.home` that is not the agent's
/// (in another whole filesystem under the workspace), are looked into.
#[test]
fn only_the_agents_own_home_is_skipped() {
    let tree = Tree::new()
        .file("/proc/self/mountinfo", WORKSPACE_DISK)
        .file("/workspace/.home/.ssh/known_hosts", "x")
        .file("/workspace/.homex/.ssh/id_ed25519", "k");
    assert_home_like(&tree.fs(), "*/.ssh");

    let tree = Tree::new()
        .file(
            "/proc/self/mountinfo",
            "36 35 0:30 / / rw - overlay overlay rw\n\
             40 36 8:17 / /workspace rw - ext4 /dev/sdb1 rw\n\
             41 40 8:33 / /workspace/alice rw - ext4 /dev/sdc1 rw\n",
        )
        .file("/workspace/.home/.ssh/known_hosts", "x")
        .file("/workspace/alice/.home/.ssh/id_ed25519", "k");
    let mut notes = Vec::new();
    let found = mounts(&tree.fs(), &ctx(&[]), &mut notes).unwrap();
    let rules: Vec<_> = found
        .iter()
        .map(|f| (f.mount_point.to_str().unwrap(), f.rule.as_str()))
        .collect();
    assert_eq!(
        rules,
        [
            ("/", SYSTEM_RULE),
            ("/workspace", OURS_RULE),
            ("/workspace/alice", WORKSPACE_HOME_RULE),
        ]
    );
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("*/.ssh"), "{notes:?}");
}

/// A named volume at the workspace and a whole filesystem under it are
/// looked into too; `ANDROMEDA_HOME` is not a workspace (LISA's home is in
/// it).
#[test]
fn every_workspace_mount_is_looked_into_and_nothing_else() {
    let tree = Tree::new()
        .file(
            "/proc/self/mountinfo",
            "36 35 0:30 / / rw - overlay overlay rw\n\
             40 36 8:1 /var/lib/docker/volumes/ws/_data /workspace rw - ext4 /dev/sda1 rw\n\
             41 40 8:33 / /workspace/old-laptop rw - ext4 /dev/sdc1 rw\n\
             42 36 8:1 /var/lib/docker/volumes/state/_data /var/lib/andromeda rw - ext4 /dev/sda1 rw\n",
        )
        .file("/workspace/.aws/credentials", "x")
        .file("/workspace/old-laptop/etc/passwd", "x")
        .file("/var/lib/andromeda/lisa/.ssh/known_hosts", "x")
        .file("/var/lib/andromeda/.ssh/config", "x");
    let mut notes = Vec::new();
    let found = mounts(&tree.fs(), &ctx(&[]), &mut notes).expect("the table is known");
    let rules: Vec<(&str, &str)> = found
        .iter()
        .map(|f| (f.mount_point.to_str().unwrap(), f.rule.as_str()))
        .collect();
    assert_eq!(
        rules,
        [
            ("/", SYSTEM_RULE),
            ("/workspace", WORKSPACE_HOME_RULE),
            ("/workspace/old-laptop", WORKSPACE_HOME_RULE),
            ("/var/lib/andromeda", OURS_RULE),
        ]
    );
    assert_eq!(notes.len(), 2, "{notes:?}");
}

/// Projects keep build files in `.docker/`, `azd` keeps `.azure/`, a
/// symlink may point anywhere: none of that is a home. Such a workspace
/// stays ours, with no note.
#[test]
fn a_project_workspace_stays_ours() {
    let tree = Tree::new()
        .file("/proc/self/mountinfo", WORKSPACE_DISK)
        .dir("/workspace/lost+found")
        .file("/workspace/app/.docker/Dockerfile", "FROM x")
        .file("/workspace/app/.azure/dev/.env", "x")
        .file("/workspace/app/.config/nvim/init.lua", "x")
        .file("/workspace/app/etc/app.conf", "x")
        .file("/workspace/app/src/main.rs", "x")
        .file("/workspace/notes.ssh", "x")
        .file("/workspace/.gitignore", ".ssh\n")
        .file("/elsewhere/.ssh/id_rsa", "x");
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        tree.path().join("elsewhere"),
        tree.path().join("workspace/link"),
    )
    .unwrap();
    let (ws, notes) = workspace_finding(&tree.fs());
    assert_eq!((ws.class, ws.rule.as_str()), (MountClass::Ours, OURS_RULE));
    assert_eq!(notes, Vec::<String>::new());
    // A mount point that is not visible from here: nothing to hide.
    let tree = Tree::new().file("/proc/self/mountinfo", WORKSPACE_DISK);
    let (ws, notes) = workspace_finding(&tree.fs());
    assert_eq!((ws.rule.as_str(), notes.len()), (OURS_RULE, 0));
}

/// The #174 review: `-v ~:/workspace` with `/home` on its own partition is
/// a bind (root `/alice`, M6) and `-v ~:/workspace` with the home on the
/// root filesystem a host home bind (root `/home/alice`, M3). Personal
/// either way, and now with M5h's reason and advice when the workspace
/// holds a home; the reliability stays the bind rule's. A project bound
/// from a home (`-v ~/code:/workspace`) stays M3.
#[test]
fn a_home_bound_at_the_workspace_says_so() {
    let at = |root: &str| {
        format!(
            "36 35 0:30 / / rw - overlay overlay rw\n40 36 8:17 {root} /workspace rw - ext4 /dev/sdb1 rw\n"
        )
    };
    for (root, reliability) in [
        ("/alice", Reliability::Medium),
        ("/home/alice", Reliability::High),
    ] {
        let tree = Tree::new()
            .file("/proc/self/mountinfo", &at(root))
            .file("/workspace/.ssh/id_ed25519", "k")
            .file("/workspace/.home/.ssh/known_hosts", "x");
        let (ws, notes) = workspace_finding(&tree.fs());
        assert_eq!(
            (ws.class, ws.rule.as_str(), ws.reliability),
            (MountClass::Personal, WORKSPACE_HOME_RULE, Some(reliability)),
            "{root}"
        );
        assert_eq!(notes.len(), 1, "{root}: {notes:?}");
    }
    let tree = Tree::new()
        .file("/proc/self/mountinfo", &at("/home/alice/code"))
        .file("/workspace/src/main.rs", "x");
    let (ws, notes) = workspace_finding(&tree.fs());
    assert_eq!((ws.rule.as_str(), notes.len()), (HOME_BIND_RULE, 0));
}

/// The operator can waive it (Ring 1 `not_personal`), as the other
/// detected rules.
#[test]
fn a_home_like_workspace_can_be_waived() {
    let tree = Tree::new()
        .file("/proc/self/mountinfo", WORKSPACE_DISK)
        .dir("/workspace/.gnupg");
    let (ws, _) = workspace_finding(&tree.fs());
    assert!(waivable(&ws.rule));
    assert_eq!(
        personal_mounts(&[ws], &[], &paths(&["/workspace"])),
        Vec::<PathBuf>::new()
    );
}

/// A fixture in which one directory cannot be listed or searched, as the
/// home of another account for `andromedad`, whoever runs the test.
struct Unlistable {
    inner: andromeda_env::hostfs::FixtureFs,
    path: PathBuf,
}

impl andromeda_env::hostfs::HostFs for Unlistable {
    fn read_bytes(&self, path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
        self.inner.read_bytes(path, max_bytes)
    }
    fn exists(&self, path: &Path) -> bool {
        if path != self.path && path.starts_with(&self.path) {
            return false;
        }
        self.inner.exists(path)
    }
    fn list(&self, path: &Path) -> std::io::Result<Vec<String>> {
        if path == self.path {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        self.inner.list(path)
    }
    fn kind(&self, path: &Path) -> Option<andromeda_env::hostfs::FileKind> {
        self.inner.kind(path)
    }
    fn owner_uid(&self, path: &Path) -> Option<u32> {
        self.inner.owner_uid(path)
    }
}
