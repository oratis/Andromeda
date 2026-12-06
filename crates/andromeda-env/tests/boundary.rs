//! Boundary signals and verdict (T07 §4.3.1, §4.4).

mod support;

use andromeda_core::MachineBoundary;
use andromeda_env::hostfs::FixtureFs;
use andromeda_env::linux::boundary::{BoundaryContext, decide, signals};
use support::Tree;

const OVERLAY_ROOT: &str = "36 35 0:30 / / rw,relatime - overlay overlay rw\n";
const EXT4_ROOT: &str = "26 1 8:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n";
const IDENTITY_MAP: &str = "         0          0 4294967295\n";
const NO_HYPERVISOR_FLAG: &str = "processor\t: 0\nflags\t\t: fpu vme sse2\n";

/// `(verdict, signal ids, notes)`.
fn probe(fs: &FixtureFs, arch: &str, vsock: bool) -> (MachineBoundary, Vec<String>, Vec<String>) {
    let ctx = BoundaryContext {
        arch,
        host_channel_vsock: vsock,
    };
    let mut notes = Vec::new();
    let found = signals(fs, &ctx, &mut notes);
    let ids = found.iter().map(|s| s.id.clone()).collect();
    (decide(&found, arch), ids, notes)
}

fn verdict(tree: &Tree, arch: &str, vsock: bool) -> (MachineBoundary, Vec<String>) {
    let (boundary, ids, _) = probe(&tree.fs(), arch, vsock);
    (boundary, ids)
}

fn x86(tree: &Tree) -> (MachineBoundary, Vec<String>) {
    verdict(tree, "x86_64", false)
}

/// A physical x86 server: vendor DMI and CPU flags without `hypervisor`.
const PHYSICAL_X86: [(&str, &str); 4] = [
    ("/sys/class/dmi/id/sys_vendor", "Dell Inc.\n"),
    ("/sys/class/dmi/id/product_name", "PowerEdge R650\n"),
    ("/sys/class/dmi/id/bios_vendor", "Dell Inc.\n"),
    ("/proc/cpuinfo", NO_HYPERVISOR_FLAG),
];

fn physical_x86(tree: Tree) -> Tree {
    physical_x86_but(tree, "")
}

/// [`PHYSICAL_X86`] with an unreadable directory where `broken` belongs.
fn physical_x86_but(mut tree: Tree, broken: &str) -> Tree {
    for (path, content) in PHYSICAL_X86 {
        tree = if path == broken {
            tree.dir(path)
        } else {
            tree.file(path, content)
        };
    }
    tree
}

fn kvm_dmi(tree: Tree) -> Tree {
    tree.file("/sys/class/dmi/id/sys_vendor", "QEMU\n")
        .file(
            "/sys/class/dmi/id/product_name",
            "Standard PC (Q35 + ICH9, 2009)\n",
        )
        .file("/sys/class/dmi/id/bios_vendor", "SeaBIOS\n")
}

#[test]
fn docker_with_andromeda_init() {
    let tree = Tree::new()
        .file("/proc/1/comm", "andromeda-init\n")
        .file("/.dockerenv", "")
        .file("/proc/self/mountinfo", OVERLAY_ROOT)
        .file("/proc/self/uid_map", IDENTITY_MAP)
        .file("/proc/self/cgroup", "0::/\n");
    let (boundary, ids) = x86(&tree);
    assert_eq!(boundary, MachineBoundary::Container);
    assert_eq!(
        ids,
        [
            "pid1_andromeda_init",
            "dockerenv",
            "overlay_root",
            "cgroupns_root"
        ]
    );
}

#[test]
fn podman_and_kubernetes() {
    let podman = Tree::new()
        .file("/run/.containerenv", "engine=\"podman\"\n")
        .file("/proc/self/uid_map", "0 1000 1\n1 100000 65536\n");
    let (boundary, ids) = x86(&podman);
    assert_eq!(boundary, MachineBoundary::Container);
    assert_eq!(ids, ["containerenv", "userns_mapped"]);
    let k8s = Tree::new().dir("/var/run/secrets/kubernetes.io/serviceaccount");
    assert_eq!(x86(&k8s).0, MachineBoundary::Container);
}

#[test]
fn medium_and_low_container_evidence_needs_company() {
    let one = Tree::new().file("/proc/self/mountinfo", OVERLAY_ROOT);
    assert_eq!(x86(&one).0, MachineBoundary::Unknown);
    let two = Tree::new()
        .file("/proc/self/mountinfo", OVERLAY_ROOT)
        .file("/proc/self/uid_map", "0 100000 65536\n");
    assert_eq!(x86(&two).0, MachineBoundary::Container);
    let low = Tree::new()
        .file("/proc/self/cgroup", "0::/\n")
        .file("/proc/1/comm", "sh\n");
    assert_eq!(
        x86(&low),
        (MachineBoundary::Unknown, vec!["cgroupns_root".to_owned()])
    );
    let systemd = Tree::new()
        .file("/proc/self/cgroup", "0::/\n")
        .file("/proc/1/comm", "systemd\n");
    assert_eq!(x86(&systemd).1, Vec::<String>::new());
}

#[test]
fn files_not_owned_by_root_are_not_evidence() {
    let tree = Tree::new().file("/.dockerenv", "");
    let fs = tree.fs().with_owner(1000);
    assert_eq!(probe(&fs, "x86_64", false).1, Vec::<String>::new());
}

#[test]
fn only_root_owned_markers_count() {
    // A user could plant a marker wherever it can write; next to it, a
    // root-owned marker still counts and the planted one does not.
    let tree = Tree::new()
        .file("/.dockerenv", "")
        .file("/run/.containerenv", "engine=\"podman\"\n")
        .dir("/var/run/secrets/kubernetes.io/serviceaccount");
    let fs = tree
        .fs()
        .with_owner_at("/.dockerenv", 1000)
        .with_owner_at("/var/run/secrets/kubernetes.io/serviceaccount", 1000);
    assert_eq!(probe(&fs, "x86_64", false).1, ["containerenv"]);
    // The same for a planted /run/.containerenv next to root-owned markers.
    let fs = tree.fs().with_owner_at("/run/.containerenv", 1000);
    assert_eq!(
        probe(&fs, "x86_64", false).1,
        ["dockerenv", "k8s_serviceaccount"]
    );

    // Planted markers alone prove nothing.
    let planted = Tree::new()
        .file("/.dockerenv", "")
        .dir("/var/run/secrets/kubernetes.io/serviceaccount");
    let fs = planted
        .fs()
        .with_owner_at("/.dockerenv", 1000)
        .with_owner_at("/var/run/secrets/kubernetes.io/serviceaccount", 1000);
    assert_eq!(
        probe(&fs, "x86_64", false),
        (MachineBoundary::Unknown, Vec::new(), Vec::new())
    );
    let planted = Tree::new().file("/run/.containerenv", "");
    let fs = planted.fs().with_owner_at("/run/.containerenv", 1000);
    assert_eq!(probe(&fs, "x86_64", false).0, MachineBoundary::Unknown);
}

#[test]
fn a_planted_marker_on_bare_metal_stays_bare_metal() {
    // The pseudo files are root's; only the planted marker is the user's.
    let tree = physical_x86(Tree::new()).file("/.dockerenv", "");
    let fs = tree.fs().with_owner_at("/.dockerenv", 1000);
    assert_eq!(
        probe(&fs, "x86_64", false),
        (
            MachineBoundary::None,
            vec!["dmi_physical".to_owned()],
            Vec::new()
        )
    );
}

#[test]
fn a_serviceaccount_file_is_not_the_directory() {
    let tree = Tree::new().file("/var/run/secrets/kubernetes.io/serviceaccount", "");
    assert_eq!(x86(&tree), (MachineBoundary::Unknown, Vec::new()));
}

#[test]
fn the_last_root_mount_decides_overlay_root() {
    // A later mount on / hides the earlier one.
    let hidden = Tree::new().file(
        "/proc/self/mountinfo",
        &format!("{OVERLAY_ROOT}{EXT4_ROOT}"),
    );
    assert_eq!(x86(&hidden).1, Vec::<String>::new());
    let visible = Tree::new().file(
        "/proc/self/mountinfo",
        &format!("{EXT4_ROOT}{OVERLAY_ROOT}"),
    );
    assert_eq!(x86(&visible).1, ["overlay_root"]);
}

#[test]
fn a_fuse_overlayfs_root_is_an_overlay_root() {
    // Rootless Podman without native overlay: FUSE types are reported as
    // fuse.<subtype>, never as the bare subtype.
    for (fstype, expected) in [
        ("fuse.fuse-overlayfs", vec!["overlay_root"]),
        ("fuse-overlayfs", vec![]),
        ("fuse.sshfs", vec![]),
    ] {
        let tree = Tree::new().file(
            "/proc/self/mountinfo",
            &format!("1000 900 0:80 / / rw,nodev,noatime - {fstype} fuse-overlayfs rw,user_id=0\n"),
        );
        assert_eq!(x86(&tree).1, expected, "{fstype}");
    }
}

#[test]
fn virtual_machines() {
    let kvm = kvm_dmi(Tree::new())
        .file("/proc/1/comm", "systemd\n")
        .file("/proc/self/mountinfo", EXT4_ROOT)
        .file(
            "/proc/cpuinfo",
            "processor\t: 0\nflags\t\t: fpu vme hypervisor\n",
        )
        .dir("/sys/bus/virtio/devices/virtio0");
    let (boundary, ids) = x86(&kvm);
    assert_eq!(boundary, MachineBoundary::Vm);
    assert_eq!(ids, ["dmi_vm_vendor", "virtio_bus", "cpuinfo_hypervisor"]);

    let hyperv = Tree::new()
        .file("/sys/class/dmi/id/sys_vendor", "Microsoft Corporation\n")
        .file("/sys/class/dmi/id/product_name", "Virtual Machine\n");
    assert_eq!(x86(&hyperv).0, MachineBoundary::Vm);
    let surface = Tree::new()
        .file("/sys/class/dmi/id/sys_vendor", "Microsoft Corporation\n")
        .file("/sys/class/dmi/id/product_name", "Surface Laptop\n")
        .file("/proc/cpuinfo", NO_HYPERVISOR_FLAG);
    assert_eq!(
        x86(&surface),
        (MachineBoundary::None, vec!["dmi_physical".to_owned()])
    );

    let arm = Tree::new()
        .file("/proc/device-tree/compatible", "linux,dummy-virt\0")
        .dir("/sys/bus/virtio/devices/virtio1");
    assert_eq!(verdict(&arm, "aarch64", false).0, MachineBoundary::Vm);

    let macos_guest = Tree::new().dir("/sys/bus/virtio/devices/virtio0");
    assert_eq!(
        verdict(&macos_guest, "aarch64", false).0,
        MachineBoundary::Unknown
    );
    assert_eq!(
        verdict(&macos_guest, "aarch64", true),
        (
            MachineBoundary::Vm,
            vec!["host_channel_vsock".to_owned(), "virtio_bus".to_owned()]
        )
    );
}

#[test]
fn a_declared_vsock_channel_needs_a_virtio_device() {
    // Without a virtio device the declaration proves nothing.
    let (boundary, ids, notes) = probe(&Tree::new().fs(), "aarch64", true);
    assert_eq!((boundary, ids), (MachineBoundary::Unknown, Vec::new()));
    assert!(notes.iter().any(|n| n.contains("vsock")), "{notes:?}");
    // On physical x86 it does not turn bare metal into a VM.
    let tree = physical_x86(Tree::new());
    assert_eq!(
        verdict(&tree, "x86_64", true),
        (MachineBoundary::None, vec!["dmi_physical".to_owned()])
    );
}

#[test]
fn device_tree_hypervisor_node() {
    let xen_guest = Tree::new()
        .file(
            "/proc/device-tree/hypervisor/compatible",
            "xen,xen-4.17\0xen,xen\0",
        )
        .file("/proc/device-tree/compatible", "acme,board\0")
        .dir("/sys/bus/virtio/devices/virtio0");
    let ctx = BoundaryContext {
        arch: "aarch64",
        host_channel_vsock: false,
    };
    let found = signals(&xen_guest.fs(), &ctx, &mut Vec::new());
    assert_eq!(decide(&found, "aarch64"), MachineBoundary::Vm);
    let dt = found.iter().find(|s| s.id == "dt_virt").unwrap();
    // The hypervisor node, not the unrelated board string.
    assert_eq!(dt.observed, "xen,xen-4.17 xen,xen");
    // Medium alone is not enough.
    let alone = Tree::new().dir("/proc/device-tree/hypervisor");
    assert_eq!(
        verdict(&alone, "aarch64", false),
        (MachineBoundary::Unknown, vec!["dt_virt".to_owned()])
    );
    let board = Tree::new().file("/proc/device-tree/compatible", "acme,board\0");
    assert_eq!(verdict(&board, "aarch64", false).1, Vec::<String>::new());
}

#[test]
fn the_hypervisor_flag_counts_only_on_x86() {
    let tree = Tree::new().file("/proc/cpuinfo", "flags\t\t: fp asimd hypervisor\n");
    let fs = tree.fs();
    assert_eq!(probe(&fs, "aarch64", false).1, Vec::<String>::new());
    assert!(!fs.touched().iter().any(|p| p.ends_with("cpuinfo")));
    assert_eq!(verdict(&tree, "x86", false).1, ["cpuinfo_hypervisor"]);
}

/// A physical x86 Xen host whose `/sys/hypervisor/type` says `xen`.
fn xen_host(tree: Tree) -> Tree {
    physical_x86(tree).file("/sys/hypervisor/type", "xen\n")
}

#[test]
fn xen_dom0_is_not_a_vm() {
    // XCP-ng or Qubes dom0: the control domain runs on the hardware.
    let by_capabilities = xen_host(Tree::new())
        .file("/proc/xen/capabilities", "control_d\n")
        .file("/proc/cpuinfo", "flags\t\t: fpu hypervisor\n");
    let (boundary, ids, notes) = probe(&by_capabilities.fs(), "x86_64", false);
    assert_eq!(boundary, MachineBoundary::Unknown);
    assert_eq!(ids, ["cpuinfo_hypervisor"]);
    assert!(notes.iter().any(|n| n.contains("dom0")), "{notes:?}");
    // The feature bit alone is enough, and a dom0 without the CPU flag is
    // the bare-metal host it is.
    let by_features =
        xen_host(Tree::new()).file("/sys/hypervisor/properties/features", "00000801\n");
    assert_eq!(
        x86(&by_features),
        (MachineBoundary::None, vec!["dmi_physical".to_owned()])
    );
    // Either source saying dom0 is enough.
    let mixed = xen_host(Tree::new())
        .file("/sys/hypervisor/properties/features", "00000705\n")
        .file("/proc/xen/capabilities", "control_d\n");
    assert_eq!(x86(&mixed).0, MachineBoundary::None);
    // On Arm the device-tree hypervisor node does not count for dom0 either.
    let arm = Tree::new()
        .file("/sys/hypervisor/type", "xen\n")
        .file("/proc/xen/capabilities", "control_d\n")
        .dir("/proc/device-tree/hypervisor");
    assert_eq!(verdict(&arm, "aarch64", false).1, Vec::<String>::new());
}

#[test]
fn xen_guests_are_vms() {
    let by_features = Tree::new()
        .file("/sys/hypervisor/type", "xen\n")
        .file("/sys/hypervisor/properties/features", "00000705\n");
    assert_eq!(
        x86(&by_features),
        (MachineBoundary::Vm, vec!["xen_hypervisor".to_owned()])
    );
    let by_capabilities = Tree::new()
        .file("/sys/hypervisor/type", "xen\n")
        .file("/proc/xen/capabilities", "\n");
    assert_eq!(x86(&by_capabilities).0, MachineBoundary::Vm);
    // Neither readable: dom0 cannot be ruled out, so it does not count.
    let unknown = Tree::new().file("/sys/hypervisor/type", "xen\n");
    let (boundary, ids, notes) = probe(&unknown.fs(), "x86_64", false);
    assert_eq!((boundary, ids), (MachineBoundary::Unknown, Vec::new()));
    assert!(notes.iter().any(|n| n.contains("dom0")), "{notes:?}");
}

#[test]
fn a_container_on_a_vm_is_a_container() {
    let tree = kvm_dmi(Tree::new())
        .file("/.dockerenv", "")
        .file("/proc/cpuinfo", "flags\t\t: fpu hypervisor\n");
    let (boundary, ids) = x86(&tree);
    assert_eq!(boundary, MachineBoundary::Container);
    // The hypervisor flag is ignored next to container evidence.
    assert_eq!(ids, ["dockerenv", "dmi_vm_vendor"]);
}

#[test]
fn bare_metal_is_only_decided_on_x86_64() {
    let tree = physical_x86(Tree::new());
    assert_eq!(
        probe(&tree.fs(), "x86_64", false),
        (
            MachineBoundary::None,
            vec!["dmi_physical".to_owned()],
            Vec::new()
        )
    );
    assert_eq!(
        verdict(&tree, "aarch64", false),
        (MachineBoundary::Unknown, Vec::new())
    );
    // 32-bit x86 neither produces the signal nor decides on it.
    assert_eq!(
        verdict(&tree, "x86", false),
        (MachineBoundary::Unknown, Vec::new())
    );
    assert_eq!(x86(&Tree::new()).0, MachineBoundary::Unknown);
}

#[test]
fn bare_metal_needs_every_input_read() {
    // Missing CPU flags are not "no hypervisor flag".
    let no_cpuinfo = Tree::new()
        .file("/sys/class/dmi/id/sys_vendor", "Dell Inc.\n")
        .file("/sys/class/dmi/id/product_name", "PowerEdge R650\n");
    assert_eq!(x86(&no_cpuinfo), (MachineBoundary::Unknown, Vec::new()));
    // Unreadable inputs: a directory where a file belongs, a file where the
    // virtio bus belongs. Each is noted and leaves the boundary unknown.
    for broken in [
        physical_x86_but(Tree::new(), "/proc/cpuinfo"),
        physical_x86(Tree::new()).file("/sys/bus/virtio/devices", "x"),
        physical_x86_but(Tree::new(), "/sys/class/dmi/id/bios_vendor"),
    ] {
        let (boundary, ids, notes) = probe(&broken.fs(), "x86_64", false);
        assert_eq!((boundary, ids), (MachineBoundary::Unknown, Vec::new()));
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("unreadable"), "{notes:?}");
    }
    // A container sees the host's DMI: an unprivileged LXC container with
    // only a mapped user namespace is not bare metal.
    let lxc = physical_x86(Tree::new()).file("/proc/self/uid_map", "0 100000 65536\n");
    assert_eq!(
        x86(&lxc),
        (MachineBoundary::Unknown, vec!["userns_mapped".to_owned()])
    );
}

#[test]
fn unreadable_evidence_is_noted_not_absent() {
    let tree = Tree::new()
        .dir("/proc/1/comm")
        .dir("/proc/self/uid_map")
        .dir("/proc/self/mountinfo")
        .dir("/proc/self/cgroup");
    let (boundary, ids, notes) = probe(&tree.fs(), "aarch64", false);
    assert_eq!((boundary, ids), (MachineBoundary::Unknown, Vec::new()));
    for path in [
        "/proc/1/comm",
        "/proc/self/uid_map",
        "/proc/self/mountinfo",
        "/proc/self/cgroup",
    ] {
        assert!(
            notes
                .iter()
                .any(|n| n.starts_with(&format!("{path}: unreadable"))),
            "{path}: {notes:?}"
        );
    }
}

#[test]
fn serials_and_machine_ids_are_never_opened() {
    // T07 §4.12, §6: the probe reads none of these, whatever the machine.
    let private = [
        "/sys/class/dmi/id/product_serial",
        "/sys/class/dmi/id/product_uuid",
        "/sys/class/dmi/id/board_serial",
        "/sys/class/dmi/id/chassis_serial",
        "/etc/machine-id",
        "/var/lib/dbus/machine-id",
        "/etc/hostname",
        "/proc/sys/kernel/hostname",
    ];
    let mut tree = kvm_dmi(physical_x86(Tree::new()))
        .file("/.dockerenv", "")
        .file("/sys/hypervisor/type", "xen\n")
        .dir("/proc/device-tree/hypervisor")
        .dir("/sys/bus/virtio/devices/virtio0");
    for path in private {
        tree = tree.file(path, "secret\n");
    }
    for (arch, vsock) in [("x86_64", false), ("x86_64", true), ("aarch64", true)] {
        let fs = tree.fs();
        let _ = probe(&fs, arch, vsock);
        let touched = fs.touched();
        for path in &touched {
            let name = path.file_name().unwrap().to_string_lossy();
            assert!(
                !name.ends_with("_serial")
                    && !name.ends_with("_uuid")
                    && !name.contains("machine-id")
                    && name != "hostname",
                "{arch}: {}",
                path.display()
            );
        }
        assert!(touched.iter().any(|p| p.ends_with("sys_vendor")));
    }
}
