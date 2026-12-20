//! The posture decision (T07 §4.5): a pure function of the report, the
//! overrides and the time. Same inputs, same posture; no I/O, no clock.

use std::collections::BTreeSet;
use std::path::PathBuf;

use andromeda_core::{
    DegradedReason, EgressControl, IsolationLevel, MachineBoundary, Posture, PostureKind,
    PrincipalSeparation, SandboxFeature,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::linux::mounts::{WORKSPACE_HOME_RULE, normalized_declared, personal_mounts, unhideable};
use crate::overrides::PostureConfig;
use crate::registry::reason;
use crate::report::{
    EnvReport, MountFinding, PackageChannelAnchors, PackageChannelMode, PackageChannelWithdrawn,
    Platform, Signal, Suggests,
};

/// 2 CPUs.
pub const MIN_CPU_MILLIS: u32 = 2000;
/// 5.5 GiB: room for the decimal "6 GB" and a VM kernel's reserved memory.
pub const MIN_MEMORY_BYTES: u64 = 11 * (1 << 29);

/// Why the posture came out as it did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Explain {
    /// `forced_personal`, `no_provable_boundary`, `personal_mounts_present`,
    /// `mounts_unknown`.
    pub kind_reasons: Vec<String>,
    /// The signals that support the boundary verdict.
    pub boundary_signals: Vec<Signal>,
    /// `assume_boundary`, `not_personal`, `force_personal`.
    pub overrides_applied: Vec<String>,
    /// How LISA's owner port is kept from executor-started tools (Q3).
    #[serde(default)]
    pub owner_isolation: OwnerIsolation,
}

/// How LISA's owner port (5757) is kept from tools the executor starts (Q3,
/// T11 §4.11; the user's decision, 2026-12-13): the packet filter's reject
/// of the tool account (`nft`, `NET_ADMIN`), Landlock's connect rule that
/// allows only the egress proxy's port with seccomp keeping IP sockets TCP
/// only (`landlock_port`, ABI ≥ 4, kernel 6.7+), or nothing (`none`). Not a network namespace, and nothing for a
/// process the executor did not start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerIsolation {
    Nft,
    LandlockPort,
    #[default]
    None,
}

fn owner_isolation(report: &EnvReport, features: &BTreeSet<SandboxFeature>) -> OwnerIsolation {
    match &report.sandbox {
        Some(s) if s.egress_filter => OwnerIsolation::Nft,
        // The connect rule needs Landlock ABI 4; the TCP-only socket rule
        // that keeps MPTCP and AF_SMC from going round it needs seccomp.
        Some(_)
            if has_landlock(features).is_some_and(|abi| abi >= 4)
                && features.contains(&SandboxFeature::Seccomp) =>
        {
            OwnerIsolation::LandlockPort
        }
        _ => OwnerIsolation::None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostureDecision {
    pub posture: Posture,
    pub explain: Explain,
}

fn suggests(boundary: MachineBoundary) -> Option<Suggests> {
    match boundary {
        MachineBoundary::Container => Some(Suggests::Container),
        MachineBoundary::Vm => Some(Suggests::Vm),
        MachineBoundary::None => Some(Suggests::BareMetal),
        _ => None,
    }
}

/// Three known, distinct, non-zero UIDs. An unknown UID is never separated.
fn separated(report: &EnvReport) -> bool {
    let id = &report.identity;
    let (Some(k), Some(h), Some(t)) = (id.kernel_uid, id.harness_uid, id.tool_uid) else {
        return false;
    };
    [k, h, t].iter().all(|u| *u != 0) && k != h && k != t && h != t
}

fn has_landlock(features: &BTreeSet<SandboxFeature>) -> Option<u8> {
    features.iter().find_map(|f| match f {
        SandboxFeature::Landlock { abi } => Some(*abi),
        _ => None,
    })
}

/// Decide the posture (T07 §4.5). Total: every input gives a posture.
#[must_use]
pub fn determine(report: &EnvReport, cfg: &PostureConfig, now: DateTime<Utc>) -> PostureDecision {
    let mut overrides = Vec::new();
    let mut boundary = report.boundary.detected;
    if boundary == MachineBoundary::Unknown
        && let Some(assumed @ (MachineBoundary::Container | MachineBoundary::Vm)) =
            cfg.harness.assume_boundary
    {
        boundary = assumed;
        overrides.push("assume_boundary".to_owned());
    }
    // `None`: the mount table could not be read, so any mount may hold
    // personal data and none is known to be hidden.
    let mounts_unknown = report.mounts.is_none();
    let found: &[MountFinding] = report.mounts.as_deref().unwrap_or_default();
    // A mount point that is not UTF-8 is reported with U+FFFD, a path that
    // cannot match the real one, so it can never be hidden (rule M0).
    let unhideable_mounts = found.iter().any(unhideable);
    // Declared paths count whatever the mounts, the waivers or whether the
    // table is known (T07 §4.3.5), in the spelling the executor accepts.
    let declared = normalized_declared(&cfg.deploy.personal_mounts);
    let personal: Vec<PathBuf> = personal_mounts(found, &declared, &cfg.harness.not_personal);
    if personal != personal_mounts(found, &declared, &[]) {
        overrides.push("not_personal".to_owned());
    }

    let mut kind_reasons = Vec::new();
    let forced = cfg.deploy.force_personal || cfg.harness.force_personal;
    if forced {
        kind_reasons.push("forced_personal".to_owned());
        if cfg.harness.force_personal {
            overrides.push("force_personal".to_owned());
        }
    }
    if !matches!(
        boundary,
        MachineBoundary::Container | MachineBoundary::Vm | MachineBoundary::Jail
    ) {
        kind_reasons.push("no_provable_boundary".to_owned());
    }
    if !personal.is_empty() {
        kind_reasons.push("personal_mounts_present".to_owned());
    }
    if mounts_unknown {
        kind_reasons.push("mounts_unknown".to_owned());
    }
    let kind = if kind_reasons.is_empty() {
        PostureKind::Disposable
    } else {
        PostureKind::Personal
    };

    let sandbox = report.sandbox.as_ref();
    // `uid_separation` comes from the helper's capabilities before its
    // selftest; T06 drops the UidSeparation feature when the selftest's UID
    // check failed or did not run, so both must hold.
    let uid_separated = sandbox
        .is_some_and(|s| s.uid_separation && s.features.contains(&SandboxFeature::UidSeparation))
        && separated(report);
    // A single-UID platform (Android) never separates principals.
    let principal_separation = if uid_separated && report.platform != Platform::Android {
        PrincipalSeparation::Full
    } else {
        PrincipalSeparation::Degraded
    };
    let egress_control = egress_control(report);
    let mut features = sandbox.map(|s| s.features.clone()).unwrap_or_default();
    // Hidden means every personal mount is hidden (T06 §4.11). That cannot
    // be shown with the mounts unknown, with a mount known only by a
    // replaced path, with a declared path T06 cannot open (missing, or a
    // symlink on the way), or for a personal posture that lists no mount
    // (forced, or no provable boundary): its personal data is somewhere
    // unlisted, so nothing is known to be hidden. T06 applies the same
    // rule.
    if mounts_unknown
        || unhideable_mounts
        || !report.declared_unhideable.is_empty()
        || (kind == PostureKind::Personal && personal.is_empty())
    {
        features.remove(&SandboxFeature::PersonalDataHidden);
    }

    let mut degraded = degraded(
        report,
        boundary,
        kind,
        &features,
        uid_separated,
        egress_control,
    );
    degraded.extend(workspace_looks_like_home(found, &personal));
    degraded.sort_by(|a, b| a.code.cmp(&b.code));

    let owner = owner_isolation(report, &features);
    let wanted = suggests(boundary);
    let boundary_signals = report
        .boundary
        .signals
        .iter()
        .filter(|s| Some(s.suggests) == wanted)
        .cloned()
        .collect();
    PostureDecision {
        posture: Posture {
            kind,
            boundary,
            principal_separation,
            egress_control,
            sandbox_backend: sandbox.map_or_else(|| "none".to_owned(), |s| s.backend.clone()),
            sandbox_features: features,
            personal_mounts: personal,
            cpu_limit_millis: report.resources.cpu_limit_millis,
            memory_limit_bytes: report.resources.memory_limit_bytes,
            degraded,
            determined_at: now,
        },
        explain: Explain {
            kind_reasons,
            boundary_signals,
            overrides_applied: overrides,
            owner_isolation: owner,
        },
    }
}

/// Whether the pinned LISA treats any loopback client as its owner (T11
/// §4.11; F15 for v0.34.0). A release with L1 or L4 does not: the pin's
/// `lisa.lock.toml` then says `desktop_view = true` (T11 §6.1), and a
/// test requires this to be revisited whenever the pinned version changes.
pub const LISA_TRUSTS_LOOPBACK: bool = true;

fn egress_control(report: &EnvReport) -> EgressControl {
    if report.sandbox.as_ref().is_some_and(|s| s.egress_filter) {
        EgressControl::Enforced
    } else if report.egress_proxy_running {
        EgressControl::Cooperative
    } else {
        EgressControl::None
    }
}

/// A workspace mount that holds a home or a host root (M5h) and that no
/// `not_personal` waived, named in the detail.
fn workspace_looks_like_home(
    found: &[MountFinding],
    personal: &[PathBuf],
) -> Option<DegradedReason> {
    let home_like: Vec<String> = found
        .iter()
        .filter(|f| f.rule == WORKSPACE_HOME_RULE && personal.contains(&f.mount_point))
        .map(|f| f.mount_point.display().to_string())
        .collect();
    (!home_like.is_empty())
        .then(|| reason("workspace_looks_like_home", Some(&home_like.join(", "))))
}

fn degraded(
    report: &EnvReport,
    boundary: MachineBoundary,
    kind: PostureKind,
    features: &BTreeSet<SandboxFeature>,
    uid_separated: bool,
    egress: EgressControl,
) -> Vec<DegradedReason> {
    let mut out = Vec::new();
    match &report.sandbox {
        None => out.push(reason("no_privileged_helper", None)),
        Some(s) => {
            if !uid_separated {
                out.push(reason("uid_separation_unavailable", None));
            }
            // `true` forces the root package channel on even in a personal
            // posture; without T06-18's mount namespace (the helper reports
            // `anchors = detection`), the anchors are only detected and
            // restored (T06 §4.4.3). Under the namespace, what stays
            // detection only (the account files, new names) is put back
            // before the run returns, and is no policy anchor.
            if kind == PostureKind::Personal
                && s.package_channel.is_some_and(|c| {
                    c.mode == PackageChannelMode::On
                        && c.available
                        && c.anchors == PackageChannelAnchors::Detection
                })
            {
                out.push(reason("package_channel_detection_only", None));
            }
            // In any posture: a withdrawn channel means system files may
            // have changed (T06 §4.4.3); doctor shows why.
            if let Some(withdrawn) = s.package_channel.and_then(|c| c.withdrawn) {
                out.push(reason(
                    "package_channel_withdrawn",
                    Some(match withdrawn {
                        PackageChannelWithdrawn::Integrity => "integrity",
                        PackageChannelWithdrawn::IntegrityUnknown => "integrity_unknown",
                    }),
                ));
            }
            if !s.selftest_failed.is_empty() {
                out.push(reason(
                    "sandbox_selftest_failed",
                    Some(&s.selftest_failed.join(", ")),
                ));
            }
            match has_landlock(features) {
                None => out.push(reason("landlock_unavailable", None)),
                Some(abi) if abi < 6 => {
                    out.push(reason("landlock_abi_limited", Some(&format!("ABI {abi}"))));
                }
                Some(_) => {}
            }
            if !features.contains(&SandboxFeature::Seccomp) {
                out.push(reason("seccomp_unavailable", None));
            }
            if !s.cgroup_delegated {
                out.push(reason("cgroup_not_delegated", None));
            }
        }
    }
    if kind == PostureKind::Personal && !features.contains(&SandboxFeature::PersonalDataHidden) {
        out.push(reason("personal_data_unhidden", None));
    }
    match egress {
        EgressControl::Cooperative => out.push(reason("egress_not_enforced", None)),
        EgressControl::None => out.push(reason("egress_uncontrolled", None)),
        EgressControl::Enforced => {}
    }
    // T11 §4.11, F02: without the packet filter's reject or Landlock's
    // connect rule (Q3), a tool process can reach LISA's web server on the
    // loopback, which the pinned LISA treats as its owner (it could approve
    // its own Warden questions).
    if LISA_TRUSTS_LOOPBACK && owner_isolation(report, features) == OwnerIsolation::None {
        out.push(reason("lisa_web_loopback_trusted", None));
    }
    match boundary {
        MachineBoundary::None => out.push(reason("no_machine_boundary", None)),
        MachineBoundary::Unknown => out.push(reason("boundary_unknown", None)),
        _ => {}
    }
    if report
        .harness_attestation
        .as_ref()
        .is_some_and(|a| a.level == IsolationLevel::None)
    {
        out.push(reason("harness_unsandboxed", None));
    }
    if report.platform == Platform::Android {
        out.push(reason("single_uid_platform", None));
    }
    out.extend(resources_below_minimum(report));
    out
}

/// `Some` when a limit is below the minimum or unknown; an unknown limit
/// (a cgroup whose limits could not be read, T07 §4.3.2) may be anything,
/// so it is flagged and named in the detail.
fn resources_below_minimum(report: &EnvReport) -> Option<DegradedReason> {
    let r = &report.resources;
    let below = r.cpu_limit_millis.is_some_and(|c| c < MIN_CPU_MILLIS)
        || r.memory_limit_bytes.is_some_and(|m| m < MIN_MEMORY_BYTES);
    let unknown = match (r.cpu_limit_millis, r.memory_limit_bytes) {
        (None, None) => Some("the CPU and memory limits are unknown"),
        (None, Some(_)) => Some("the CPU limit is unknown"),
        (Some(_), None) => Some("the memory limit is unknown"),
        (Some(_), Some(_)) => None,
    };
    (below || unknown.is_some()).then(|| reason("resources_below_minimum", unknown))
}
