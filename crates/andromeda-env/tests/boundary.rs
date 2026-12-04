//! Boundary signals and verdict (T07 §4.3.1, §4.4).

mod support;

use andromeda_core::MachineBoundary;
use andromeda_env::linux::boundary::{BoundaryContext, decide, signals};
use support::Tree;

const OVERLAY_ROOT: &str = "36 35 0:30 / / rw,relatime - overlay overlay rw\n";
const EXT4_ROOT: &str = "26 1 8:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n";
const IDENTITY_MAP: &str = "         0          0 4294967295\n";

fn verdict(tree: &Tree, arch: &str, vsock: bool) -> (MachineBoundary, Vec<String>) {
    let ctx = BoundaryContext {
        arch,
        host_channel_vsock: vsock,
    };
    let found = signals(&tree.fs(), &ctx);
    let ids = found.iter().map(|s| s.id.clone()).collect();
    (decide(&found, arch), ids)
}

fn x86(tree: &Tree) -> (MachineBoundary, Vec<String>) {
    verdict(tree, "x86_64", false)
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
    let ctx = BoundaryContext {
        arch: "x86_64",
        host_channel_vsock: false,
    };
    assert_eq!(signals(&fs, &ctx), Vec::new());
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
    let ctx = BoundaryContext {
        arch: "x86_64",
        host_channel_vsock: false,
    };
    let ids: Vec<String> = signals(&fs, &ctx).into_iter().map(|s| s.id).collect();
    assert_eq!(ids, ["containerenv"]);

    // Planted markers alone prove nothing.
    let planted = Tree::new()
        .file("/.dockerenv", "")
        .dir("/var/run/secrets/kubernetes.io/serviceaccount");
    let fs = planted
        .fs()
        .with_owner_at("/.dockerenv", 1000)
        .with_owner_at("/var/run/secrets/kubernetes.io/serviceaccount", 1000);
    let found = signals(&fs, &ctx);
    assert_eq!(found, Vec::new());
    assert_eq!(decide(&found, "x86_64"), MachineBoundary::Unknown);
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
        .file("/sys/class/dmi/id/product_name", "Surface Laptop\n");
    assert_eq!(
        x86(&surface),
        (MachineBoundary::None, vec!["dmi_physical".to_owned()])
    );

    let xen = Tree::new().file("/sys/hypervisor/type", "xen\n");
    assert_eq!(x86(&xen).0, MachineBoundary::Vm);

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
        verdict(&macos_guest, "aarch64", true).0,
        MachineBoundary::Vm
    );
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
fn bare_metal_is_only_decided_on_x86() {
    let tree = Tree::new()
        .file("/sys/class/dmi/id/sys_vendor", "Dell Inc.\n")
        .file("/sys/class/dmi/id/product_name", "PowerEdge R650\n")
        .file("/proc/cpuinfo", "flags\t\t: fpu vme\n");
    assert_eq!(x86(&tree).0, MachineBoundary::None);
    assert_eq!(verdict(&tree, "aarch64", false).0, MachineBoundary::Unknown);
    assert_eq!(x86(&Tree::new()).0, MachineBoundary::Unknown);
}
