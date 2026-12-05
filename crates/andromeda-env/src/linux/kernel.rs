//! Kernel features and OS identification (T07 §4.3.3).
//!
//! These findings are for display and notes only: what can actually be
//! enforced comes from the helper (§4.3.4), and the posture decision never
//! reads them.

use std::path::Path;
use std::str::FromStr;

use super::{decimal, read_noted, read_optional, unreadable};
use crate::hostfs::{FileKind, HostFs, MAX_READ_BYTES, SysQuery};
use crate::report::{KernelFinding, MAX_OBSERVED_CHARS, OsInfo, UsernsFinding};

const STATUS: &str = "/proc/self/status";

/// At most 32 characters of a raw value, for a note.
fn shown(raw: &str) -> String {
    raw.chars().take(32).collect()
}

/// A numeric field of `/proc/self/status` in `0..=max`. A missing line is
/// `None` (the kernel lacks the feature); a value that does not parse or is
/// out of range is `None` and noted.
fn status_field<T: FromStr + PartialOrd + Copy>(
    status: Option<&str>,
    name: &str,
    max: T,
    notes: &mut Vec<String>,
) -> Option<T> {
    let raw = status?
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))?
        .trim();
    let value = decimal::<T>(raw).filter(|v| *v <= max);
    if value.is_none() {
        notes.push(format!(
            "{STATUS}: unrecognized {name} value {:?}",
            shown(raw)
        ));
    }
    value
}

/// A numeric sysctl in `0..=max`. A missing file is `None` without a note:
/// these exist only with the feature, or only on some distributions (Yama,
/// Debian's and Ubuntu's user namespace switches). A file that cannot be
/// read, or a value that does not parse or is out of range, is `None` and
/// noted.
fn sysctl<T: FromStr + PartialOrd + Copy>(
    fs: &dyn HostFs,
    path: &str,
    max: T,
    notes: &mut Vec<String>,
) -> Option<T> {
    let path = Path::new(path);
    let raw = read_noted(fs, path, MAX_READ_BYTES, notes)?;
    let raw = raw.trim();
    let value = decimal::<T>(raw).filter(|v| *v <= max);
    if value.is_none() {
        notes.push(format!(
            "{}: unrecognized value {:?}",
            path.display(),
            shown(raw)
        ));
    }
    value
}

/// `/dev/kvm` as character device 10:232. Presence only: nested
/// virtualization or group permissions may still make it unusable. Always
/// `Some` here: this collector probes, and `false` means "not observed"
/// (absent, another file, or not inspectable); `None` is for platforms
/// that do not probe.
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
/// describe this process only: `seccomp_mode = 0` says this process has no
/// filter, not that seccomp is unavailable; whether more filters can be
/// installed is for the helper's selfcheck to say. Unreadable files and
/// unrecognized values are `None` and noted.
pub fn kernel(fs: &dyn HostFs, sys: &dyn SysQuery, notes: &mut Vec<String>) -> KernelFinding {
    let status = match fs.read(Path::new(STATUS), MAX_READ_BYTES) {
        Ok(text) => Some(text),
        Err(err) => {
            notes.push(format!(
                "{}; seccomp and no_new_privs are unknown",
                unreadable(Path::new(STATUS), &err)
            ));
            None
        }
    };
    let status = status.as_deref();
    let flag = |v: u8| v == 1;
    KernelFinding {
        landlock_abi: sys.landlock_abi(),
        seccomp_mode: status_field(status, "Seccomp", 2, notes),
        seccomp_filters: status_field(status, "Seccomp_filters", u32::MAX, notes),
        no_new_privs: status_field(status, "NoNewPrivs", 1_u8, notes).map(flag),
        yama_ptrace_scope: sysctl(fs, "/proc/sys/kernel/yama/ptrace_scope", 3, notes),
        userns: UsernsFinding {
            max_user_namespaces: sysctl(fs, "/proc/sys/user/max_user_namespaces", u64::MAX, notes),
            unprivileged_userns_clone: sysctl(
                fs,
                "/proc/sys/kernel/unprivileged_userns_clone",
                1_u8,
                notes,
            )
            .map(flag),
            apparmor_restrict: sysctl(
                fs,
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                1_u8,
                notes,
            )
            .map(flag),
        },
        kvm_present: kvm_present(fs),
    }
}

/// The value of a shell-style assignment as os-release(5) writes it: one
/// pair of matching quotes is removed; outside single quotes `\"`, `\\`,
/// `\$` and `` \` `` are decoded. `None` for an unterminated quote or text
/// after the closing one.
fn shell_value(raw: &str) -> Option<String> {
    let (quote, body) = match raw.chars().next() {
        Some(q @ ('"' | '\'')) => (Some(q), &raw[1..]),
        _ => (None, raw),
    };
    let mut out = String::new();
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => return chars.as_str().is_empty().then_some(out),
            (Some('\''), c) => out.push(c),
            (_, '\\') => match chars.next()? {
                escaped @ ('"' | '\\' | '$' | '`') => out.push(escaped),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            },
            (None, '"' | '\'') => return None,
            (_, c) => out.push(c),
        }
    }
    quote.is_none().then_some(out)
}

/// `PRETTY_NAME` from os-release(5): `/etc/os-release`, or
/// `/usr/lib/os-release` only when the first does not exist. The last
/// assignment wins, as in a shell. The value goes to the operator, so
/// control characters are dropped and it is cut to
/// [`MAX_OBSERVED_CHARS`] characters.
pub fn distro(fs: &dyn HostFs, notes: &mut Vec<String>) -> Option<String> {
    let mut found = None;
    for path in ["/etc/os-release", "/usr/lib/os-release"] {
        let path = Path::new(path);
        match read_optional(fs, path, MAX_READ_BYTES) {
            Ok(Some(text)) => {
                found = Some((path, text));
                break;
            }
            Ok(None) => {}
            Err(err) => {
                notes.push(unreadable(path, &err));
                return None;
            }
        }
    }
    let (path, text) = found?;
    let raw = text
        .lines()
        .rev()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))?;
    let Some(value) = shell_value(raw.trim_end()) else {
        notes.push(format!("{}: unrecognized PRETTY_NAME", path.display()));
        return None;
    };
    let clean: String = value
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_OBSERVED_CHARS)
        .collect();
    let clean = clean.trim();
    (!clean.is_empty()).then(|| clean.to_owned())
}

/// Identification of the running system.
#[must_use]
pub fn os_info(fs: &dyn HostFs, arch: &str, notes: &mut Vec<String>) -> OsInfo {
    let mut value = |path: &str| {
        read_noted(fs, Path::new(path), MAX_READ_BYTES, notes)
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty())
    };
    let kernel_release = value("/proc/sys/kernel/osrelease");
    let pid1_comm = value("/proc/1/comm");
    OsInfo {
        kernel_release,
        arch: arch.to_owned(),
        distro: distro(fs, notes),
        pid1_comm,
    }
}
