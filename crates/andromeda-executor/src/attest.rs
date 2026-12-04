//! Isolation attestations (T06 §4.11). An attestation is computed only from
//! what the launcher reported in `applied`, never from the request or the
//! profile. The predicted attestation answers "what would a spawn with this
//! profile get" from the handshake report, for T02's `ctx.isolation`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use andromeda_core::{
    IsolationAttestation, IsolationLevel, MachineBoundary, Posture, SandboxFeature,
};

use crate::profile::Profile;
use crate::proto::{Applied, HelperCapabilities, LandlockStatus, NamespacesReport};

/// Backend name with Landlock in force.
pub const BACKEND_LANDLOCK: &str = "linux-landlock";
/// Backend name with only UID separation, `no_new_privs` and rlimits.
pub const BACKEND_UID: &str = "linux-uid";
/// Backend name when no helper is connected.
pub const BACKEND_NONE: &str = "none";

/// The attestation when nothing is enforced (no helper, or no process).
#[must_use]
pub fn none_attestation(boundary: MachineBoundary) -> IsolationAttestation {
    IsolationAttestation {
        level: IsolationLevel::None,
        features: BTreeSet::new(),
        boundary,
        backend: BACKEND_NONE.to_owned(),
    }
}

fn finish(features: BTreeSet<SandboxFeature>, boundary: MachineBoundary) -> IsolationAttestation {
    let baseline = [
        SandboxFeature::UidSeparation,
        SandboxFeature::NoNewPrivs,
        SandboxFeature::Rlimits,
    ];
    let level = if baseline.iter().all(|f| features.contains(f)) {
        IsolationLevel::Sandbox
    } else {
        IsolationLevel::None
    };
    let backend = if features
        .iter()
        .any(|f| matches!(f, SandboxFeature::Landlock { .. }))
    {
        BACKEND_LANDLOCK
    } else {
        BACKEND_UID
    };
    IsolationAttestation {
        level,
        features,
        boundary,
        backend: backend.to_owned(),
    }
}

/// Personal data is hidden when every personal mount the posture lists,
/// minus the paths a human explicitly granted, is among the hidden paths.
/// With no personal mounts the condition holds vacuously.
#[must_use]
pub fn personal_data_hidden(posture: &Posture, hidden: &[PathBuf], granted: &[PathBuf]) -> bool {
    posture
        .personal_mounts
        .iter()
        .filter(|mount| {
            !granted
                .iter()
                .any(|g| mount.starts_with(g) || g.starts_with(mount))
        })
        .all(|mount| hidden.iter().any(|h| mount.starts_with(h)))
}

/// The attestation of a process that started (T06 §4.11).
///
/// `hidden` is the request's `hidden_paths`; `granted` are the personal
/// paths a human approved for this call. The launcher refuses to `exec`
/// unless every UID slot changed and all capability sets are empty, and
/// fails closed on any `setrlimit` error, so a recorded `applied` implies
/// UID separation (when the UID is not the kernel's) and rlimits.
#[must_use]
pub fn from_applied(
    applied: &Applied,
    kernel_uid: u32,
    posture: &Posture,
    hidden: &[PathBuf],
    granted: &[PathBuf],
) -> IsolationAttestation {
    let mut features = BTreeSet::new();
    if applied.uid != 0 && applied.uid != kernel_uid {
        features.insert(SandboxFeature::UidSeparation);
    }
    if applied.no_new_privs {
        features.insert(SandboxFeature::NoNewPrivs);
    }
    features.insert(SandboxFeature::Rlimits);
    if applied.cgroup {
        features.insert(SandboxFeature::CgroupLimits);
    }
    let landlock = applied.landlock.status == LandlockStatus::FullyEnforced;
    if let (true, Some(abi)) = (landlock, applied.landlock.abi) {
        features.insert(SandboxFeature::Landlock { abi });
    }
    if applied.seccomp.is_some() {
        features.insert(SandboxFeature::Seccomp);
    }
    if landlock && applied.hidden_ok && personal_data_hidden(posture, hidden, granted) {
        features.insert(SandboxFeature::PersonalDataHidden);
    }
    finish(features, posture.boundary)
}

/// The features a spawn with `profile` gets, predicted from the handshake.
/// Every mechanism the handshake reports is sent with `require = true`, so
/// a spawn that starts has exactly these features and one that would lack
/// any of them fails instead.
#[must_use]
pub fn predicted_features(
    caps: &HelperCapabilities,
    profile: &Profile,
) -> BTreeSet<SandboxFeature> {
    let mut features = BTreeSet::new();
    if caps.uid_separation {
        features.insert(SandboxFeature::UidSeparation);
    }
    if caps.no_new_privs {
        features.insert(SandboxFeature::NoNewPrivs);
    }
    features.insert(SandboxFeature::Rlimits);
    if caps.cgroup.delegated {
        features.insert(SandboxFeature::CgroupLimits);
    }
    let landlock = caps.landlock.fs && caps.landlock.abi.is_some();
    if let (true, Some(abi)) = (landlock, caps.landlock.abi) {
        features.insert(SandboxFeature::Landlock { abi });
    }
    if caps.seccomp.available {
        features.insert(SandboxFeature::Seccomp);
    }
    // With Landlock, a hiding profile removes every personal mount that a
    // human did not grant (T06 §4.12.2 step 6).
    if landlock && profile.hide_personal_mounts {
        features.insert(SandboxFeature::PersonalDataHidden);
    }
    features
}

/// `ExecService::predicted_attestation`: T02's `ctx.isolation.executor`.
#[must_use]
pub fn predicted(
    caps: Option<&HelperCapabilities>,
    profile: &Profile,
    boundary: MachineBoundary,
) -> IsolationAttestation {
    match caps {
        Some(caps) => finish(predicted_features(caps, profile), boundary),
        None => none_attestation(boundary),
    }
}

/// What the handshake says, in the shape of T07's `SandboxFacts`.
/// `andromeda-env` does not depend on this crate, so `andromedad` moves
/// these fields one to one into `SandboxFacts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeFacts {
    pub backend: String,
    pub uid_separation: bool,
    /// Predicted for the default profile `workspace`.
    pub features: BTreeSet<SandboxFeature>,
    pub landlock_abi: Option<u8>,
    pub cgroup_delegated: bool,
    pub egress_filter: bool,
    pub caps: Vec<String>,
    pub selftest_failed: Vec<String>,
    pub namespaces: NamespacesReport,
}

/// Convert the handshake report for T07 (T06-13).
#[must_use]
pub fn handshake_facts(caps: &HelperCapabilities, default_profile: &Profile) -> HandshakeFacts {
    let features = predicted_features(caps, default_profile);
    let backend = if features
        .iter()
        .any(|f| matches!(f, SandboxFeature::Landlock { .. }))
    {
        BACKEND_LANDLOCK
    } else {
        BACKEND_UID
    };
    let mut selftest_failed: Vec<String> = caps
        .selftest
        .tool
        .failed
        .iter()
        .map(|c| format!("tool:{c}"))
        .chain(
            caps.selftest
                .harness
                .failed
                .iter()
                .map(|c| format!("harness:{c}")),
        )
        .collect();
    selftest_failed.sort();
    HandshakeFacts {
        backend: backend.to_owned(),
        uid_separation: caps.uid_separation,
        features,
        landlock_abi: caps.landlock.abi,
        cgroup_delegated: caps.cgroup.delegated,
        egress_filter: caps.egress_filter.installed && caps.egress_filter.verified_at.is_some(),
        caps: caps.caps.effective.clone(),
        selftest_failed,
        namespaces: caps.namespaces,
    }
}
