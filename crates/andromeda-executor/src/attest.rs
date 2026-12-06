//! Isolation attestations (T06 §4.11). An attestation is computed only from
//! what the launcher reported in `applied`, never from the request or the
//! profile. The predicted attestation answers "what would a spawn with this
//! profile get" from the handshake report, for T02's `ctx.isolation`.

use std::collections::BTreeSet;
use std::path::PathBuf;

use andromeda_core::{
    IsolationAttestation, IsolationLevel, MachineBoundary, Posture, PostureKind, SandboxFeature,
};

use crate::launcher::selfcheck;
use crate::profile::Profile;
use crate::proto::{
    Account, Applied, HelperCapabilities, LandlockStatus, NamespacesReport, SpawnRequest, Started,
};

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

/// Personal data is hidden when every personal mount the posture lists is
/// covered by a hidden path, except a mount that a human granted as a
/// whole: a grant equal to the mount or above it (T01 §4.9 exempts only the
/// granted path itself). A grant strictly inside a mount does not exempt
/// the mount, which then still needs a hidden ancestor (fail closed).
/// Relative or empty paths count for nothing: `Path::starts_with("")` is
/// always true. With no personal mounts the condition holds vacuously,
/// except in a personal posture: there an empty list means the mounts
/// could not be read or the posture was forced, and nothing is known to be
/// hidden (fail closed).
#[must_use]
pub fn personal_data_hidden(posture: &Posture, hidden: &[PathBuf], granted: &[PathBuf]) -> bool {
    if posture.kind == PostureKind::Personal && posture.personal_mounts.is_empty() {
        return false;
    }
    let absolute = |p: &&PathBuf| p.is_absolute();
    posture
        .personal_mounts
        .iter()
        .filter(|mount| {
            !granted
                .iter()
                .filter(absolute)
                .any(|g| mount.starts_with(g))
        })
        .all(|mount| hidden.iter().filter(absolute).any(|h| mount.starts_with(h)))
}

/// The attestation of a process that started (T06 §4.11), bound to the
/// request it was started for: `None` unless `started` and its `applied`
/// record carry this request's `spawn_id` and launch digest.
///
/// The hidden paths are the request's (`hidden_paths`, checked by H8);
/// `granted` are the personal paths a human approved for this call. The
/// launcher refuses to `exec` unless every UID slot changed and all
/// capability sets are empty, and fails closed on any `setrlimit` error, so
/// a recorded `applied` implies UID separation (when the UID is not the
/// kernel's) and rlimits. `applied.cgroup` is true only when the launcher
/// confirmed the membership and the limits (§4.5.2 P3).
///
/// A re-`attach`ed process has no `applied` record (`attached` does not
/// carry one); callers must fall back to [`none_attestation`] for it.
#[must_use]
pub fn from_applied(
    started: &Started,
    request: &SpawnRequest,
    kernel_uid: u32,
    posture: &Posture,
    granted: &[PathBuf],
) -> Option<IsolationAttestation> {
    let digest = request.launch_digest().ok()?;
    let applied = &started.applied;
    let bound = started.spawn_id == request.spawn_id
        && applied.spawn_id == request.spawn_id
        && started.launch_digest == digest
        && applied.launch_digest == digest;
    bound.then(|| attest(applied, kernel_uid, posture, &request.hidden_paths, granted))
}

fn attest(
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
    // One answer to "is Landlock in force": fully enforced with a known ABI.
    let landlock = (applied.landlock.status == LandlockStatus::FullyEnforced)
        .then_some(applied.landlock.abi)
        .flatten();
    if let Some(abi) = landlock {
        features.insert(SandboxFeature::Landlock { abi });
    }
    if applied.seccomp.is_some() {
        features.insert(SandboxFeature::Seccomp);
    }
    if landlock.is_some() && applied.hidden_ok && personal_data_hidden(posture, hidden, granted) {
        features.insert(SandboxFeature::PersonalDataHidden);
    }
    finish(features, posture.boundary)
}

/// Whether a started process got at least what was predicted for it
/// (T06 §4.11): every predicted feature and a level that satisfies the
/// predicted one. When it did not, the caller kills the process: T02
/// decided on the prediction.
#[must_use]
pub fn covers(actual: &IsolationAttestation, predicted: &IsolationAttestation) -> bool {
    actual.features.is_superset(&predicted.features) && actual.level.satisfies(predicted.level)
}

/// Selftest checks (T06 §4.5.4) and what their failure disproves.
const UID_CHECKS: [&str; 4] = [
    selfcheck::UID,
    selfcheck::KERNEL_DIR,
    selfcheck::LISA_HOME,
    selfcheck::SPAWNER_SOCK,
];
const LANDLOCK_CHECK: &str = selfcheck::LANDLOCK_WRITE;
const SECCOMP_CHECK: &str = selfcheck::SECCOMP;
const CGROUP_CHECK: &str = selfcheck::CGROUP;
/// Nothing was confirmed: the selftest did not run or could not report.
const UNCONFIRMED: [&str; 2] = [selfcheck::NOT_RUN, selfcheck::SPAWN];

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
    // A failed selftest of an identity this profile runs as disproves what
    // it checked; `not_run` and `spawn` confirm nothing.
    let failed: BTreeSet<&str> = profile
        .accounts
        .iter()
        .flat_map(|account| match account {
            Account::Tool => caps.selftest.tool.failed.as_slice(),
            Account::Harness => caps.selftest.harness.failed.as_slice(),
            // Profiles never list it (their loader refuses `kernel`).
            Account::Kernel => &[],
        })
        .map(String::as_str)
        .collect();
    let any = |checks: &[&str]| {
        checks
            .iter()
            .chain(UNCONFIRMED.iter())
            .any(|c| failed.contains(c))
    };
    if any(&UID_CHECKS) {
        features.remove(&SandboxFeature::UidSeparation);
    }
    if any(&[LANDLOCK_CHECK]) {
        features.retain(|f| {
            !matches!(
                f,
                SandboxFeature::Landlock { .. } | SandboxFeature::PersonalDataHidden
            )
        });
    }
    if any(&[SECCOMP_CHECK]) {
        features.remove(&SandboxFeature::Seccomp);
    }
    if any(&[CGROUP_CHECK]) {
        features.remove(&SandboxFeature::CgroupLimits);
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

/// The prediction T02 decides on, bounded by the posture (T07 §4.5): a
/// spawn is predicted `PersonalDataHidden` only when the posture carries
/// that feature and, if personal, lists the mounts to hide. T07 withholds
/// the feature when the mounts are unknown or one can only be named lossily
/// (rule M0), and [`personal_data_hidden`] fails a personal posture with no
/// mounts; predicting it there would let T02 allow an `Execute` that
/// [`covers`] then kills at start.
#[must_use]
pub fn predicted_for(
    caps: Option<&HelperCapabilities>,
    profile: &Profile,
    posture: &Posture,
) -> IsolationAttestation {
    let mut out = predicted(caps, profile, posture.boundary);
    let unprovable = !posture
        .sandbox_features
        .contains(&SandboxFeature::PersonalDataHidden)
        || (posture.kind == PostureKind::Personal && posture.personal_mounts.is_empty());
    if unprovable {
        out.features.remove(&SandboxFeature::PersonalDataHidden);
    }
    out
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
    /// The root apt channel (§4.4.3): its mode, whether it can run, and a
    /// standing withdrawal. T07 reports `package_channel_detection_only`
    /// from it (#187 review: nothing fed T07 before).
    pub root_package_manager: crate::proto::PackageManagerReport,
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
        .chain(
            caps.selftest
                .package_manager
                .iter()
                .flat_map(|r| &r.failed)
                .map(|c| format!("package_manager:{c}")),
        )
        .collect();
    selftest_failed.sort();
    HandshakeFacts {
        backend: backend.to_owned(),
        uid_separation: caps.uid_separation,
        features,
        landlock_abi: caps.landlock.abi,
        cgroup_delegated: caps.cgroup.delegated,
        egress_filter: caps.egress_filter.in_effect(),
        caps: caps.caps.effective.clone(),
        selftest_failed,
        namespaces: caps.namespaces,
        root_package_manager: caps.root_package_manager,
    }
}
