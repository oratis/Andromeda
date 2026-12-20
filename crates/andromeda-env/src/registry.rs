//! The `DegradedReason` code registry (T07 §4.6). Codes are stable wire
//! strings: renaming one is a breaking change. Add new codes here and to
//! the locked test.

use andromeda_core::DegradedReason;

/// How `doctor` presents a code. Not part of the T01 structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Security,
    Resource,
    Hint,
}

/// `(code, severity, message)` for every code, in code order.
pub const REGISTRY: &[(&str, Severity, &str)] = &[
    (
        "boundary_unknown",
        Severity::Security,
        "No outer boundary could be proven; commands will be refused",
    ),
    (
        "cgroup_not_delegated",
        Severity::Resource,
        "cgroups are not delegated; per-command memory and process limits fall back to rlimits",
    ),
    (
        "egress_not_enforced",
        Severity::Security,
        "Egress control is cooperative only; add CAP_NET_ADMIN for kernel enforcement",
    ),
    (
        "egress_uncontrolled",
        Severity::Security,
        "There is no egress control at all",
    ),
    (
        "harness_unsandboxed",
        Severity::Security,
        "LISA runs without a sandbox",
    ),
    (
        "landlock_abi_limited",
        Severity::Hint,
        "Landlock is older than ABI 6: no signal or abstract-socket scopes",
    ),
    (
        "landlock_unavailable",
        Severity::Security,
        "Landlock is not available: no filesystem defence in depth and no hidden personal data",
    ),
    (
        "lisa_web_loopback_trusted",
        Severity::Security,
        "Tool processes can reach LISA's web server on the loopback, which it trusts as its owner: a tool could approve its own requests; give the container CAP_NET_ADMIN, or run on a Linux kernel 6.7 or later (Landlock ABI 4)",
    ),
    (
        "no_machine_boundary",
        Severity::Security,
        "The machine has no outer boundary (bare metal); commands will be refused",
    ),
    (
        "no_privileged_helper",
        Severity::Security,
        "The privileged helper is not connected; commands cannot run",
    ),
    (
        "package_channel_detection_only",
        Severity::Security,
        "The root package channel is forced on in a personal posture: system files are protected by detection and restore, not prevention",
    ),
    (
        "package_channel_withdrawn",
        Severity::Security,
        "The root package channel is withdrawn: a run changed a protected system file that could not be put back, or what it did is unknown; check the system before an operator clears it",
    ),
    (
        "personal_data_unhidden",
        Severity::Security,
        "Personal data may be visible to tools: it is not known to be hidden",
    ),
    (
        "resources_below_minimum",
        Severity::Resource,
        "Fewer than 2 CPUs or less than 5.5 GiB of memory, or a limit is unknown",
    ),
    (
        "sandbox_selftest_failed",
        Severity::Security,
        "The sandbox selfcheck failed",
    ),
    (
        "seccomp_unavailable",
        Severity::Security,
        "seccomp is not available: no system-call filtering",
    ),
    (
        "single_uid_platform",
        Severity::Security,
        "The platform allows only one UID; principals cannot be separated",
    ),
    (
        "uid_separation_unavailable",
        Severity::Security,
        "Kernel, harness and tool accounts are not separate",
    ),
    (
        "workspace_looks_like_home",
        Severity::Security,
        "The workspace holds a home directory or a host root, so it counts as personal data; mount a project directory instead",
    ),
];

/// The registered entry for `code`.
#[must_use]
pub fn lookup(code: &str) -> Option<(Severity, &'static str)> {
    REGISTRY
        .iter()
        .find(|(c, _, _)| *c == code)
        .map(|(_, severity, message)| (*severity, *message))
}

/// A degraded reason for a registered `code`, with `detail` appended.
///
/// # Panics
/// On an unregistered code: that is a programming error the locked test
/// catches.
#[must_use]
pub fn reason(code: &str, detail: Option<&str>) -> DegradedReason {
    let (_, message) =
        lookup(code).unwrap_or_else(|| panic!("unregistered degraded reason {code}"));
    DegradedReason {
        code: code.to_owned(),
        message: match detail {
            Some(d) => format!("{message} ({d})"),
            None => message.to_owned(),
        },
    }
}
