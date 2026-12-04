//! Boundary signals and the boundary verdict (T07 §4.3.1, §4.4).
//!
//! Signals come only from root-owned paths and pseudo filesystems: a tool
//! process can write the workspace and `/tmp`, never these.

use std::path::Path;

use andromeda_core::MachineBoundary;

use super::mountinfo;
use crate::hostfs::{HostFs, MAX_READ_BYTES, read_trimmed};
use crate::report::{Reliability, Signal, Suggests};

/// Inputs that are not files.
#[derive(Debug, Clone, Copy)]
pub struct BoundaryContext<'a> {
    /// `std::env::consts::ARCH` of the running binary.
    pub arch: &'a str,
    /// The deployment configuration declares `host_channel.kind = "vsock"`.
    pub host_channel_vsock: bool,
}

/// DMI vendor tokens of hypervisors, matched against `sys_vendor`,
/// `product_name` and `bios_vendor`. `Apple Virtualization` is unverified.
pub const VM_VENDORS: &[&str] = &[
    "QEMU",
    "KVM",
    "VMware",
    "VirtualBox",
    "innotek",
    "Xen",
    "Amazon EC2",
    "Google Compute Engine",
    "SeaBIOS",
    "EFI Development Kit II / OVMF",
    "Apple Virtualization",
];

fn root_owned(fs: &dyn HostFs, path: &Path) -> bool {
    fs.owner_uid(path) == Some(0)
}

fn container_signals(fs: &dyn HostFs, pid1: Option<&str>, out: &mut Vec<Signal>) {
    use Reliability::{High, Low, Medium};
    let container = |id, observed: &str, reliability| {
        Signal::new(id, observed, Suggests::Container, reliability)
    };
    if pid1 == Some("andromeda-init") {
        out.push(container("pid1_andromeda_init", "andromeda-init", High));
    }
    for (id, path) in [
        ("dockerenv", "/.dockerenv"),
        ("containerenv", "/run/.containerenv"),
    ] {
        let path = Path::new(path);
        if fs.exists(path) && root_owned(fs, path) {
            out.push(container(id, &path.display().to_string(), High));
        }
    }
    let sa = Path::new("/var/run/secrets/kubernetes.io/serviceaccount");
    if fs.kind(sa) == Some(crate::hostfs::FileKind::Dir) && root_owned(fs, sa) {
        out.push(container(
            "k8s_serviceaccount",
            &sa.display().to_string(),
            High,
        ));
    }
    if let Some(map) = read_trimmed(fs, Path::new("/proc/self/uid_map")) {
        let normalized = map.split_whitespace().collect::<Vec<_>>().join(" ");
        if normalized != "0 0 4294967295" {
            out.push(container("userns_mapped", &normalized, Medium));
        }
    }
    if let Ok(text) = fs.read(Path::new("/proc/self/mountinfo"), mountinfo::MAX_BYTES) {
        let (entries, _) = mountinfo::parse(&text);
        if let Some(root) = entries
            .iter()
            .rev()
            .find(|e| e.mount_point == Path::new("/"))
            && matches!(root.fstype.as_str(), "overlay" | "fuse-overlayfs")
        {
            out.push(container("overlay_root", &root.fstype, Medium));
        }
    }
    if read_trimmed(fs, Path::new("/proc/self/cgroup")).as_deref() == Some("0::/")
        && !matches!(pid1, Some("systemd" | "init"))
    {
        out.push(container("cgroupns_root", "0::/", Low));
    }
}

fn dmi(fs: &dyn HostFs) -> Option<[String; 3]> {
    let read = |name: &str| {
        read_trimmed(fs, &Path::new("/sys/class/dmi/id").join(name)).unwrap_or_default()
    };
    let fields = [
        read("sys_vendor"),
        read("product_name"),
        read("bios_vendor"),
    ];
    fields.iter().any(|f| !f.is_empty()).then_some(fields)
}

fn vm_signals(
    fs: &dyn HostFs,
    ctx: &BoundaryContext<'_>,
    containerized: bool,
    out: &mut Vec<Signal>,
) {
    use Reliability::{High, Medium};
    let vm = |id, observed: &str, reliability| Signal::new(id, observed, Suggests::Vm, reliability);
    if ctx.host_channel_vsock {
        out.push(vm("host_channel_vsock", "host_channel.kind = vsock", High));
    }
    let dmi = dmi(fs);
    let dmi_vm = dmi.as_ref().is_some_and(|[vendor, product, bios]| {
        (vendor.contains("Microsoft Corporation") && product.contains("Virtual Machine"))
            || VM_VENDORS
                .iter()
                .any(|t| vendor.contains(t) || product.contains(t) || bios.contains(t))
    });
    if let (true, Some([vendor, product, bios])) = (dmi_vm, &dmi) {
        let observed = format!("sys_vendor={vendor}; product_name={product}; bios_vendor={bios}");
        out.push(vm("dmi_vm_vendor", &observed, High));
    }
    if let Some(kind) = read_trimmed(fs, Path::new("/sys/hypervisor/type")) {
        out.push(vm("xen_hypervisor", &kind, High));
    }
    let virtio = fs
        .list(Path::new("/sys/bus/virtio/devices"))
        .unwrap_or_default();
    if !virtio.is_empty() {
        out.push(vm("virtio_bus", &virtio.join(","), Medium));
    }
    let compatible = fs
        .read(Path::new("/proc/device-tree/compatible"), MAX_READ_BYTES)
        .unwrap_or_default();
    if compatible.contains("linux,dummy-virt")
        || fs.exists(Path::new("/proc/device-tree/hypervisor"))
    {
        let observed = compatible.replace('\0', " ").trim().to_owned();
        out.push(vm("dt_virt", &observed, Medium));
    }
    let hypervisor_flag = is_x86(ctx.arch)
        && fs
            .read(Path::new("/proc/cpuinfo"), MAX_READ_BYTES * 64)
            .is_ok_and(|info| {
                info.lines()
                    .filter(|l| l.starts_with("flags"))
                    .any(|l| l.split_whitespace().any(|f| f == "hypervisor"))
            });
    // A container on a VM also sees the flag, so it only counts without
    // container evidence.
    if hypervisor_flag && !containerized {
        out.push(vm("cpuinfo_hypervisor", "hypervisor", Medium));
    }
    if is_x86(ctx.arch)
        && !dmi_vm
        && !hypervisor_flag
        && virtio.is_empty()
        && let Some([vendor, product, _]) = &dmi
    {
        out.push(Signal::new(
            "dmi_physical",
            &format!("sys_vendor={vendor}; product_name={product}"),
            Suggests::BareMetal,
            Medium,
        ));
    }
}

fn is_x86(arch: &str) -> bool {
    matches!(arch, "x86_64" | "x86")
}

/// Collect every boundary signal present (T07 §4.3.1).
#[must_use]
pub fn signals(fs: &dyn HostFs, ctx: &BoundaryContext<'_>) -> Vec<Signal> {
    let pid1 = read_trimmed(fs, Path::new("/proc/1/comm"));
    let mut out = Vec::new();
    container_signals(fs, pid1.as_deref(), &mut out);
    let containerized = !out.is_empty();
    vm_signals(fs, ctx, containerized, &mut out);
    out
}

/// The boundary verdict (T07 §4.4). Container evidence wins: on a VM that
/// runs containers, the boundary is the container.
#[must_use]
pub fn decide(signals: &[Signal], arch: &str) -> MachineBoundary {
    let count = |suggests, reliability| {
        signals
            .iter()
            .filter(|s| s.suggests == suggests && s.reliability == reliability)
            .count()
    };
    if count(Suggests::Container, Reliability::High) >= 1
        || count(Suggests::Container, Reliability::Medium) >= 2
    {
        MachineBoundary::Container
    } else if count(Suggests::Vm, Reliability::High) >= 1
        || count(Suggests::Vm, Reliability::Medium) >= 2
    {
        MachineBoundary::Vm
    } else if arch == "x86_64" && signals.iter().any(|s| s.id == "dmi_physical") {
        MachineBoundary::None
    } else {
        MachineBoundary::Unknown
    }
}
