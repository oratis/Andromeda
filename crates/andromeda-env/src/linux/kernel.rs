//! Kernel features and OS identification (T07 §4.3.3).

use std::path::Path;

use crate::hostfs::{FileKind, HostFs, SysQuery, read_trimmed};
use crate::report::{KernelFinding, OsInfo, UsernsFinding};

fn status_field(status: &str, name: &str) -> Option<String> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
        .map(|v| v.trim().to_owned())
}

fn number<T: std::str::FromStr>(fs: &dyn HostFs, path: &str) -> Option<T> {
    read_trimmed(fs, Path::new(path))?.parse().ok()
}

fn flag(fs: &dyn HostFs, path: &str) -> Option<bool> {
    match number::<u8>(fs, path)? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// `/dev/kvm` as character device 10:232. Presence only: nested
/// virtualization or group permissions may still make it unusable. Always
/// `Some` here: this collector probes; `None` is for platforms that do not.
#[must_use]
pub fn kvm_present(fs: &dyn HostFs) -> Option<bool> {
    Some(
        fs.kind(Path::new("/dev/kvm"))
            == Some(FileKind::CharDev {
                major: 10,
                minor: 232,
            }),
    )
}

/// Kernel features (T07 §4.3.3). The seccomp and `no_new_privs` values
/// describe this process only; whether more filters can be installed is
/// for the helper's selfcheck to say.
pub fn kernel(fs: &dyn HostFs, sys: &dyn SysQuery) -> KernelFinding {
    let status = read_trimmed(fs, Path::new("/proc/self/status")).unwrap_or_default();
    KernelFinding {
        landlock_abi: sys.landlock_abi(),
        seccomp_mode: status_field(&status, "Seccomp").and_then(|v| v.parse().ok()),
        seccomp_filters: status_field(&status, "Seccomp_filters").and_then(|v| v.parse().ok()),
        no_new_privs: status_field(&status, "NoNewPrivs").and_then(|v| match v.as_str() {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        }),
        yama_ptrace_scope: number(fs, "/proc/sys/kernel/yama/ptrace_scope"),
        userns: UsernsFinding {
            max_user_namespaces: number(fs, "/proc/sys/user/max_user_namespaces"),
            unprivileged_userns_clone: flag(fs, "/proc/sys/kernel/unprivileged_userns_clone"),
            apparmor_restrict: flag(fs, "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        },
        kvm_present: kvm_present(fs),
    }
}

/// `PRETTY_NAME` from os-release, unquoted.
#[must_use]
pub fn distro(fs: &dyn HostFs) -> Option<String> {
    let text = read_trimmed(fs, Path::new("/etc/os-release"))
        .or_else(|| read_trimmed(fs, Path::new("/usr/lib/os-release")))?;
    let value = text.lines().find_map(|l| l.strip_prefix("PRETTY_NAME="))?;
    let unquoted = value.trim().trim_matches(|c| c == '"' || c == '\'');
    (!unquoted.is_empty()).then(|| unquoted.to_owned())
}

/// Identification of the running system.
#[must_use]
pub fn os_info(fs: &dyn HostFs, arch: &str) -> OsInfo {
    OsInfo {
        kernel_release: read_trimmed(fs, Path::new("/proc/sys/kernel/osrelease")),
        arch: arch.to_owned(),
        distro: distro(fs),
        pid1_comm: read_trimmed(fs, Path::new("/proc/1/comm")),
    }
}
