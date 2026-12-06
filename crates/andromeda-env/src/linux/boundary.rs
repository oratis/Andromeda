//! Boundary signals and the boundary verdict (T07 §4.3.1, §4.4).
//!
//! Signals come only from root-owned paths and pseudo filesystems: a tool
//! process can write the workspace and `/tmp`, never these. A file that does
//! not exist is no evidence. A file that exists but cannot be read is no
//! evidence either, is noted, and never lets the verdict fall to bare metal:
//! `dmi_physical` needs every input it rests on to have been read.

use std::io;
use std::path::Path;

use andromeda_core::MachineBoundary;

use super::{mountinfo, read_noted, read_optional, unreadable};
use crate::hostfs::{FileKind, HostFs, MAX_READ_BYTES};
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

/// `XENFEAT_dom0` of Xen's `public/features.h`, a bit of
/// `/sys/hypervisor/properties/features` (unverified; as systemd uses it).
const XENFEAT_DOM0: u32 = 11;

/// Read limit for `/proc/cpuinfo`, which grows with the number of CPUs.
const CPUINFO_MAX_BYTES: usize = MAX_READ_BYTES * 64;

fn root_owned(fs: &dyn HostFs, path: &Path) -> bool {
    fs.owner_uid(path) == Some(0)
}

/// A trimmed value; a missing or empty file is `None`, a failure is noted.
fn value(fs: &dyn HostFs, path: &str, notes: &mut Vec<String>) -> Option<String> {
    read_noted(fs, Path::new(path), MAX_READ_BYTES, notes)
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

fn container_signals(
    fs: &dyn HostFs,
    pid1: Option<&str>,
    notes: &mut Vec<String>,
    out: &mut Vec<Signal>,
) {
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
    if fs.kind(sa) == Some(FileKind::Dir) && root_owned(fs, sa) {
        out.push(container(
            "k8s_serviceaccount",
            &sa.display().to_string(),
            High,
        ));
    }
    if let Some(map) = value(fs, "/proc/self/uid_map", notes) {
        let normalized = map.split_whitespace().collect::<Vec<_>>().join(" ");
        if normalized != "0 0 4294967295" {
            out.push(container("userns_mapped", &normalized, Medium));
        }
    }
    match mountinfo::read(fs) {
        Ok((entries, _)) => {
            if let Some(root) = entries
                .iter()
                .rev()
                .find(|e| e.mount_point == Path::new("/"))
                // A FUSE filesystem shows as `fuse.<subtype>` in mountinfo:
                // rootless Podman's fuse-overlayfs is `fuse.fuse-overlayfs`.
                && matches!(root.fstype.as_str(), "overlay" | "fuse.fuse-overlayfs")
            {
                out.push(container("overlay_root", &root.fstype, Medium));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => notes.push(unreadable(Path::new(mountinfo::PATH), &err)),
    }
    if value(fs, "/proc/self/cgroup", notes).as_deref() == Some("0::/")
        && !matches!(pid1, Some("systemd" | "init"))
    {
        out.push(container("cgroupns_root", "0::/", Low));
    }
}

/// `sys_vendor`, `product_name`, `bios_vendor`.
struct Dmi {
    fields: [String; 3],
    /// Every field was read or does not exist; a read failure is noted.
    complete: bool,
}

fn dmi(fs: &dyn HostFs, notes: &mut Vec<String>) -> Option<Dmi> {
    let mut complete = true;
    let fields = ["sys_vendor", "product_name", "bios_vendor"].map(|name| {
        let path = Path::new("/sys/class/dmi/id").join(name);
        match read_optional(fs, &path, MAX_READ_BYTES) {
            Ok(text) => text.map(|t| t.trim().to_owned()).unwrap_or_default(),
            Err(err) => {
                notes.push(unreadable(&path, &err));
                complete = false;
                String::new()
            }
        }
    });
    fields
        .iter()
        .any(|f| !f.is_empty())
        .then_some(Dmi { fields, complete })
}

/// Whether this Xen domain is dom0, the control domain on the hardware, as
/// `systemd-detect-virt` tells: the `XENFEAT_dom0` feature bit, or
/// `control_d` in `/proc/xen/capabilities`. Either one saying dom0 is
/// enough. `None` when neither could be read: a missing capabilities file
/// is a domU only if the feature bits were read.
fn xen_dom0(fs: &dyn HostFs, notes: &mut Vec<String>) -> Option<bool> {
    let features = value(fs, "/sys/hypervisor/properties/features", notes).and_then(|text| {
        let bits = u64::from_str_radix(&text, 16).ok();
        if bits.is_none() {
            notes.push(format!(
                "/sys/hypervisor/properties/features: unrecognized value {text:?}"
            ));
        }
        bits.map(|b| b & (1 << XENFEAT_DOM0) != 0)
    });
    let path = Path::new("/proc/xen/capabilities");
    let capabilities = match read_optional(fs, path, MAX_READ_BYTES) {
        Ok(Some(text)) => Some(
            text.split(|c: char| c == ',' || c.is_whitespace())
                .any(|c| c == "control_d"),
        ),
        Ok(None) => features.map(|_| false),
        Err(err) => {
            notes.push(unreadable(path, &err));
            None
        }
    };
    match (features, capabilities) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), _) | (_, Some(false)) => Some(false),
        (None, None) => None,
    }
}

#[allow(clippy::too_many_lines)]
fn vm_signals(
    fs: &dyn HostFs,
    ctx: &BoundaryContext<'_>,
    containerized: bool,
    notes: &mut Vec<String>,
    out: &mut Vec<Signal>,
) {
    use Reliability::{High, Medium};
    let vm = |id, observed: &str, reliability| Signal::new(id, observed, Suggests::Vm, reliability);
    // `Some` when the bus was listed (a missing bus is an empty one).
    let virtio = match fs.list(Path::new("/sys/bus/virtio/devices")) {
        Ok(devices) => Some(devices),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Some(Vec::new()),
        Err(err) => {
            notes.push(unreadable(Path::new("/sys/bus/virtio/devices"), &err));
            None
        }
    };
    let virtio_present = virtio.as_ref().is_some_and(|d| !d.is_empty());
    // The deployment configuration only declares the channel; a virtio
    // device (vsock is one) must corroborate it.
    if ctx.host_channel_vsock {
        if virtio_present {
            out.push(vm("host_channel_vsock", "host_channel.kind = vsock", High));
        } else {
            notes.push(
                "host_channel.kind = vsock is declared, but no virtio device corroborates it; not counted"
                    .to_owned(),
            );
        }
    }
    let dmi = dmi(fs, notes);
    let dmi_vm = dmi.as_ref().is_some_and(|Dmi { fields, .. }| {
        let [vendor, product, bios] = fields;
        (vendor.contains("Microsoft Corporation") && product.contains("Virtual Machine"))
            || VM_VENDORS
                .iter()
                .any(|t| vendor.contains(t) || product.contains(t) || bios.contains(t))
    });
    if let (true, Some(Dmi { fields, .. })) = (dmi_vm, &dmi) {
        let [vendor, product, bios] = fields;
        let observed = format!("sys_vendor={vendor}; product_name={product}; bios_vendor={bios}");
        out.push(vm("dmi_vm_vendor", &observed, High));
    }
    let hypervisor = value(fs, "/sys/hypervisor/type", notes);
    let dom0 = match hypervisor.as_deref() {
        Some("xen") => xen_dom0(fs, notes),
        _ => Some(false),
    };
    match (&hypervisor, dom0) {
        (Some(kind), Some(false)) => out.push(vm("xen_hypervisor", kind, High)),
        (Some(_), Some(true)) => notes.push(
            "Xen dom0: the control domain runs on the hardware, so /sys/hypervisor is not evidence of a VM"
                .to_owned(),
        ),
        (Some(_), None) => notes.push(
            "/sys/hypervisor/type is xen, but dom0 cannot be told from a guest; not counted"
                .to_owned(),
        ),
        (None, _) => {}
    }
    if let Some(devices) = virtio.as_ref().filter(|d| !d.is_empty()) {
        out.push(vm("virtio_bus", &devices.join(","), Medium));
    }
    let compatible = value(fs, "/proc/device-tree/compatible", notes).unwrap_or_default();
    if compatible.split('\0').any(|c| c == "linux,dummy-virt") {
        out.push(vm("dt_virt", compatible.replace('\0', " ").trim(), Medium));
    } else if dom0 == Some(false) && fs.exists(Path::new("/proc/device-tree/hypervisor")) {
        // The node names the hypervisor; on Arm a Xen dom0 has it too.
        let node = value(fs, "/proc/device-tree/hypervisor/compatible", notes).map_or_else(
            || "/proc/device-tree/hypervisor".to_owned(),
            |c| c.replace('\0', " ").trim().to_owned(),
        );
        out.push(vm("dt_virt", &node, Medium));
    }
    // `Some` when this is x86 and `/proc/cpuinfo` was read.
    let hypervisor_flag = is_x86(ctx.arch)
        .then(|| read_noted(fs, Path::new("/proc/cpuinfo"), CPUINFO_MAX_BYTES, notes))
        .flatten()
        .map(|info| {
            info.lines()
                .filter(|l| l.starts_with("flags"))
                .any(|l| l.split_whitespace().any(|f| f == "hypervisor"))
        });
    // A container on a VM also sees the flag, so it only counts without
    // container evidence.
    if hypervisor_flag == Some(true) && !containerized {
        out.push(vm("cpuinfo_hypervisor", "hypervisor", Medium));
    }
    // Bare metal needs positive evidence on every input: DMI read in full,
    // the CPU flags read, the virtio bus listed, and no container signal (a
    // container sees the host's DMI).
    if ctx.arch == "x86_64"
        && !containerized
        && !dmi_vm
        && hypervisor_flag == Some(false)
        && virtio.as_ref().is_some_and(Vec::is_empty)
        && let Some(Dmi {
            fields: [vendor, product, _],
            complete: true,
        }) = &dmi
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

/// Collect every boundary signal present (T07 §4.3.1). Files that exist but
/// cannot be read are appended to `notes`.
#[must_use]
pub fn signals(fs: &dyn HostFs, ctx: &BoundaryContext<'_>, notes: &mut Vec<String>) -> Vec<Signal> {
    let pid1 = value(fs, "/proc/1/comm", notes);
    let mut out = Vec::new();
    container_signals(fs, pid1.as_deref(), notes, &mut out);
    let containerized = !out.is_empty();
    vm_signals(fs, ctx, containerized, notes, &mut out);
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
