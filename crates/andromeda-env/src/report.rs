//! `EnvReport`: everything the posture decision looks at (T07 §4.2).
//!
//! The report goes only to `operator` and `host` (`GET /v2/posture`); the
//! audit log records its digest, because mount roots can contain host user
//! names (T07 §4.8, §4.12).

use std::collections::BTreeSet;
use std::path::PathBuf;

use andromeda_core::{IsolationAttestation, MachineBoundary, SandboxFeature};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// The current `EnvReport` schema.
pub const ENV_REPORT_SCHEMA: u32 = 1;
/// Longest `Signal.observed` value; longer raw values are truncated.
pub const MAX_OBSERVED_CHARS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Linux,
    Freebsd,
    Android,
}

/// Design judgement of how much a signal proves, not a measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reliability {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Suggests {
    Container,
    Vm,
    BareMetal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitSource {
    CgroupV2,
    CgroupV1,
    Cpuset,
    Meminfo,
    OnlineCpus,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CgroupVersion {
    V2,
    V1,
    Hybrid,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountClass {
    Personal,
    Ours,
    System,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsInfo {
    pub kernel_release: Option<String>,
    pub arch: String,
    pub distro: Option<String>,
    pub pid1_comm: Option<String>,
}

/// One piece of boundary evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signal {
    pub id: String,
    /// The raw value, at most [`MAX_OBSERVED_CHARS`] characters.
    pub observed: String,
    pub suggests: Suggests,
    pub reliability: Reliability,
}

impl Signal {
    /// Build a signal, truncating `observed`.
    #[must_use]
    pub fn new(id: &str, observed: &str, suggests: Suggests, reliability: Reliability) -> Self {
        Self {
            id: id.to_owned(),
            observed: observed.chars().take(MAX_OBSERVED_CHARS).collect(),
            suggests,
            reliability,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundaryFinding {
    pub detected: MachineBoundary,
    pub signals: Vec<Signal>,
}

/// One level of the cgroup chain, with the raw values read there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CgroupLevel {
    pub path: String,
    pub memory_max: Option<String>,
    pub cpu_max: Option<String>,
    pub cpuset_cpus: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CgroupFinding {
    pub version: CgroupVersion,
    pub path: Option<String>,
    pub chain: Vec<CgroupLevel>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceFinding {
    pub cpu_online: Option<u32>,
    pub cpu_limit_millis: Option<u32>,
    pub cpu_source: LimitSource,
    pub memory_total_bytes: Option<u64>,
    pub memory_limit_bytes: Option<u64>,
    pub memory_source: LimitSource,
    pub cgroup: CgroupFinding,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsernsFinding {
    /// `/proc/sys/user/max_user_namespaces`; 0 disables user namespaces.
    pub max_user_namespaces: Option<u64>,
    /// Debian's `kernel.unprivileged_userns_clone`.
    pub unprivileged_userns_clone: Option<bool>,
    /// Ubuntu's `kernel.apparmor_restrict_unprivileged_userns`.
    pub apparmor_restrict: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelFinding {
    pub landlock_abi: Option<u8>,
    pub seccomp_mode: Option<u8>,
    pub seccomp_filters: Option<u32>,
    pub no_new_privs: Option<bool>,
    pub yama_ptrace_scope: Option<u8>,
    pub userns: UsernsFinding,
    /// `/dev/kvm` exists as character device 10:232. Says nothing about
    /// usability. `None` when not probed (the platform stubs); the Linux
    /// collector always probes.
    pub kvm_present: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceFacts {
    pub user: bool,
    pub mount: bool,
    pub network: bool,
}

/// What the privileged helper reported at the handshake (T06 §4.3.3),
/// converted by `andromedad` from the executor's `HandshakeFacts`. This is
/// the only authority on what can actually be enforced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxFacts {
    pub backend: String,
    pub uid_separation: bool,
    /// Predicted for the default profile `workspace`, `PersonalDataHidden`
    /// included (T06 §4.11).
    pub features: BTreeSet<SandboxFeature>,
    pub landlock_abi: Option<u8>,
    pub cgroup_delegated: bool,
    pub egress_filter: bool,
    pub caps: Vec<String>,
    pub selftest_failed: Vec<String>,
    pub namespaces: NamespaceFacts,
    /// The root package channel (T06 §4.4.3): its configured mode and
    /// whether the helper offers it, copied from the helper's
    /// `root_package_manager` report. Absent when not reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_channel: Option<PackageChannelFacts>,
}

/// `[spawner] allow_root_package_manager` as the helper resolved it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageChannelMode {
    Off,
    Auto,
    On,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageChannelFacts {
    pub mode: PackageChannelMode,
    pub available: bool,
    /// Why the channel is withdrawn until an operator clears it (T06
    /// §4.4.3, the helper's `root_package_manager.withdrawn`). Absent when
    /// it is not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn: Option<PackageChannelWithdrawn>,
    /// How the channel protects its integrity anchors (T06-18, the
    /// helper's `root_package_manager.anchors`); `detection` when the
    /// report does not say.
    #[serde(default)]
    pub anchors: PackageChannelAnchors,
}

/// T06's `AnchorMode`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageChannelAnchors {
    /// Bound read-only in each phase's mount namespace: prevention.
    ReadOnly,
    /// Only snapshotted, checked and restored after a run.
    #[default]
    Detection,
}

/// T06's `ChannelWithdrawn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageChannelWithdrawn {
    /// A run changed a protected file that could not be put back.
    Integrity,
    /// What a run did is not known: its worker died and its processes may
    /// have outlived it, or the journal cannot be trusted. Nothing was put
    /// back.
    IntegrityUnknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountFinding {
    pub mount_point: PathBuf,
    pub fstype: String,
    /// The `root` field of mountinfo: the source path inside its filesystem.
    pub root: String,
    pub class: MountClass,
    /// Classification rule `M0`–`M7` and a short reason, one of
    /// `linux::mounts::RULES`.
    pub rule: String,
    /// `None` for M7: the mount is only reported, nothing is concluded.
    pub reliability: Option<Reliability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityFinding {
    /// `None` when unknown; an unknown UID never counts as separated.
    pub kernel_uid: Option<u32>,
    pub harness_uid: Option<u32>,
    pub tool_uid: Option<u32>,
}

/// Everything collected about the machine (T07 §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvReport {
    pub schema: u32,
    pub collected_at: DateTime<Utc>,
    pub platform: Platform,
    pub os: OsInfo,
    pub boundary: BoundaryFinding,
    pub resources: ResourceFinding,
    pub kernel: KernelFinding,
    /// `None` when the privileged helper is not connected.
    pub sandbox: Option<SandboxFacts>,
    pub harness_attestation: Option<IsolationAttestation>,
    pub egress_proxy_running: bool,
    /// `None` when the mount table could not be read: unknown, which the
    /// posture decision treats as possibly personal, never as no mounts.
    pub mounts: Option<Vec<MountFinding>>,
    /// Declared personal paths (normalized) that T06 cannot hide: missing,
    /// not checkable or with a symlink on the way. The posture does not
    /// claim `PersonalDataHidden` while there is one (T07 §4.3.5, §4.5).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_unhideable: Vec<PathBuf>,
    pub identity: IdentityFinding,
    /// Read failures and cross-check disagreements, for the operator.
    pub notes: Vec<String>,
}

impl EnvReport {
    /// Lowercase hex sha256 of the canonical JSON without `collected_at`,
    /// recorded in `posture.determined` instead of the report itself. Like
    /// `Posture::digest` leaving out `determined_at`, the same facts give
    /// the same digest whenever they were collected (T07 §4.8).
    ///
    /// # Errors
    /// Fails only for a report built by hand with a mount path that is not
    /// UTF-8: the collector shows invalid bytes as U+FFFD (rule M0).
    pub fn digest(&self) -> Result<String, serde_json::Error> {
        use sha2::{Digest, Sha256};
        let serde_json::Value::Object(mut fields) = serde_json::to_value(self)? else {
            return Err(serde::ser::Error::custom(
                "expected the report to serialize as an object",
            ));
        };
        fields.remove("collected_at");
        let value = serde_json::Value::Object(fields);
        let canonical = andromeda_core::encoding::canonical_json::to_string(&value);
        Ok(andromeda_core::encoding::hex::encode(&Sha256::digest(
            canonical.as_bytes(),
        )))
    }
}
