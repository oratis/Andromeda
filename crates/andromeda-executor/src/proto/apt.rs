//! The root apt channel's messages and their shape checks (T06 §4.4.3).
//!
//! `apt` replaces `spawn` as the second frame of a process connection. It
//! names an operation and package names, never a program or argv: the
//! launcher builds the fixed `apt-get` command line itself. The helper and
//! the launcher run the same [`AptRequest::validate_shape`].

use std::collections::BTreeSet;
use std::path::PathBuf;

use andromeda_core::action::MAX_ARGV_BYTES;
use andromeda_core::encoding::{canonical_json, hex};
use andromeda_core::{Action, PackageManager, PackageOp};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::validate::{ShapeError, check_limits, check_path, valid_label};
use super::{Applied, ErrorCode, ExitUsage, LAUNCH_DIGEST_DOMAIN, SpawnId, SpawnLimits};

/// Most package names one request may carry.
pub const MAX_APT_PACKAGES: usize = 256;

string_enum! {
    /// What `andromedad` asks the channel to do.
    pub enum AptOperation { Update => "update", Install => "install", Remove => "remove" }
}

string_enum! {
    /// One launch of the channel. `install` runs `download`, `preflight`
    /// (once per archive) and `install`; the other operations run one phase
    /// of their own name. `selfcheck` is the worker's own probe (§4.5.4).
    pub enum AptPhase {
        Update => "update",
        Download => "download",
        Preflight => "preflight",
        Install => "install",
        Remove => "remove",
        Selfcheck => "selfcheck",
    }
}

string_enum! {
    /// How an apt run ended.
    pub enum AptOutcome {
        /// Every phase exited 0 and nothing protected changed.
        Succeeded => "succeeded",
        /// A phase could not start, or exited non-zero or by a signal.
        Failed => "failed",
        /// Preflight refused a package before anything was installed.
        Refused => "refused",
        /// A protected file changed; it was restored where possible.
        Integrity => "integrity",
        /// Killed on request (`signal`, `kill_all`, disconnect, backstop).
        Killed => "killed",
        /// Whether protected files changed is not known: the worker was
        /// lost during the run, or the run's processes could not all be
        /// stopped before the check. The channel stays withdrawn; the next
        /// start checks the journal (§4.4.3, #187 review).
        IntegrityUnknown => "integrity_unknown",
    }
}

string_enum! {
    /// Why the channel is withdrawn until an operator clears it.
    pub enum ChannelWithdrawn {
        /// A protected path changed and could not be restored.
        Integrity => "integrity",
        /// A run ended without a complete check (§4.4.3).
        IntegrityUnknown => "integrity_unknown",
    }
}

string_enum! {
    /// `[spawner] allow_root_package_manager` as reported (`false`,
    /// `"auto"`, `true`).
    pub enum PackageManagerMode { Off => "off", Auto => "auto", On => "on" }
}

/// How the root package-manager channel protects its integrity anchors
/// (T06 §4.4.3, T06-18), decided once, at the worker's first selfcheck.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorMode {
    /// Every phase runs in a mount namespace where the anchors are bound
    /// read-only, `/run` is an empty tmpfs and `/proc` shows only the
    /// run's own PID namespace: prevention, then the check after the run.
    ReadOnly,
    /// No mount namespace (the worker has no `CAP_SYS_ADMIN`, or its
    /// probe failed): the anchors are only snapshotted, checked and
    /// restored after the run.
    #[default]
    Detection,
}

/// `applied.mount_ns`: what an apt phase under [`AnchorMode::ReadOnly`]
/// ran in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliedMountNs {
    /// Always [`AnchorMode::ReadOnly`].
    pub anchors: AnchorMode,
    /// What `/run` is: `tmpfs`.
    pub run: String,
    /// A PID namespace of its own, with its own `/proc`.
    pub pid_ns: bool,
}

impl AppliedMountNs {
    /// What every phase under [`AnchorMode::ReadOnly`] reports.
    #[must_use]
    pub fn read_only() -> Self {
        Self {
            anchors: AnchorMode::ReadOnly,
            run: "tmpfs".to_owned(),
            pid_ns: true,
        }
    }
}

/// `root_package_manager` in the capability report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageManagerReport {
    pub mode: PackageManagerMode,
    /// The worker runs, every mechanism is present and the channel's
    /// selfcheck passed. `andromedad` still applies the posture to `auto`.
    pub available: bool,
    /// Prevention or detection only for the integrity anchors (T06-18);
    /// `detection` until the first selfcheck decided it.
    #[serde(default)]
    pub anchors: AnchorMode,
    /// Withdrawn across restarts until an operator clears it (removes the
    /// worker's `withdrawn.json`); `available` is then false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn: Option<ChannelWithdrawn>,
}

impl PackageManagerReport {
    /// The report when the channel is configured off.
    #[must_use]
    pub const fn off() -> Self {
        Self {
            mode: PackageManagerMode::Off,
            available: false,
            anchors: AnchorMode::Detection,
            withdrawn: None,
        }
    }
}

/// `apt` (T06 §4.4.3).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AptRequest {
    pub spawn_id: SpawnId,
    pub operation: AptOperation,
    /// Empty for `update`.
    pub packages: Vec<String>,
    /// `http://<user>:<password>@127.0.0.1:<port>` for `update` and
    /// `install`, absent for `remove`. It reaches apt only through its
    /// environment, never its arguments.
    #[serde(default)]
    pub proxy: Option<String>,
    /// The posture's personal mounts, excluded from every grant.
    pub hidden_paths: Vec<PathBuf>,
    pub limits: SpawnLimits,
    pub label: String,
}

impl std::fmt::Debug for AptRequest {
    /// The proxy URL carries the run's credential: never printed (#187
    /// review).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AptRequest")
            .field("spawn_id", &self.spawn_id)
            .field("operation", &self.operation)
            .field("packages", &self.packages)
            .field("proxy", &self.proxy.as_ref().map(|_| "<redacted>"))
            .field("hidden_paths", &self.hidden_paths)
            .field("limits", &self.limits)
            .field("label", &self.label)
            .finish()
    }
}

/// Debian policy for package names (§5.6.1): at least two characters of
/// `[a-z0-9+.-]`, starting with a letter or digit.
#[must_use]
pub fn debian_package_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 2
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(b))
}

/// The proxy port of a well-formed proxy URL: `http://`, a user and a
/// password of URL-safe characters, the loopback address, a port. Anything
/// else (another host, a path, percent escapes) is refused, so the value
/// cannot steer apt anywhere but the local proxy.
#[must_use]
pub fn proxy_port(url: &str) -> Option<u16> {
    let rest = url.strip_prefix("http://")?;
    let (credentials, address) = rest.rsplit_once('@')?;
    let (user, password) = credentials.split_once(':')?;
    let safe = |s: &str, max: usize| {
        !s.is_empty()
            && s.len() <= max
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
    };
    if !safe(user, 128) || !safe(password, 256) {
        return None;
    }
    // H14 allows the proxy on 127.0.0.1 only (#187 review: `[::1]` passed).
    let port = address.strip_prefix("127.0.0.1:")?;
    if port.is_empty() || port.len() > 5 || port.starts_with('0') {
        return None;
    }
    port.parse::<u16>().ok().filter(|p| *p != 0)
}

fn shape(message: impl Into<String>) -> ShapeError {
    ShapeError {
        rule: "H14",
        code: ErrorCode::InvalidRequest,
        message: message.into(),
    }
}

impl AptRequest {
    /// `sha256_hex("andromeda.launch.v1\n" + canonical_json(request))`, as
    /// for `spawn` (§4.3.4). Every phase's `applied` echoes it.
    ///
    /// # Errors
    /// Fails only when a path is not valid UTF-8.
    pub fn launch_digest(&self) -> Result<String, serde_json::Error> {
        let value = serde_json::to_value(self)?;
        let mut hasher = Sha256::new();
        hasher.update(LAUNCH_DIGEST_DOMAIN.as_bytes());
        hasher.update(b"\n");
        hasher.update(canonical_json::to_string(&value).as_bytes());
        Ok(hex::encode(&hasher.finalize()))
    }

    /// The proxy port, when the request carries a proxy.
    #[must_use]
    pub fn proxy_port(&self) -> Option<u16> {
        self.proxy.as_deref().and_then(proxy_port)
    }

    /// Check everything that depends on the request alone: the operation,
    /// the names and the proxy (H14), the hidden paths (H8), the limits
    /// (H10) and the label (H1).
    ///
    /// # Errors
    /// The first violated rule.
    pub fn validate_shape(&self) -> Result<(), ShapeError> {
        let operation = match self.operation {
            AptOperation::Update if !self.packages.is_empty() => {
                return Err(shape("update takes no package names"));
            }
            AptOperation::Update => None,
            AptOperation::Install => Some(PackageOp::Install),
            AptOperation::Remove => Some(PackageOp::Remove),
        };
        if let Some(op) = operation {
            check_names(&self.packages, op)?;
        }
        match (self.operation, &self.proxy) {
            (AptOperation::Remove, Some(_)) => {
                return Err(shape("remove runs without network: no proxy"));
            }
            (AptOperation::Update | AptOperation::Install, None) => {
                return Err(shape("update and install need the proxy"));
            }
            (_, Some(url)) if proxy_port(url).is_none() => {
                return Err(shape(
                    "proxy must be http://<user>:<password>@127.0.0.1:<port>",
                ));
            }
            _ => {}
        }
        for hidden in &self.hidden_paths {
            check_path("hidden_paths", hidden)?;
        }
        check_limits(&self.limits)?;
        if !valid_label(&self.label) {
            return Err(ShapeError {
                rule: "H1",
                code: ErrorCode::InvalidRequest,
                message: "label must be 1..=128 printable ASCII bytes without spaces".into(),
            });
        }
        Ok(())
    }
}

/// The T01 rule (`Action::PackageChange`), the Debian rule, no duplicates,
/// and no trailing character apt reads as the opposite operation: `jq-`
/// in `install` removes `jq`, `jq+` in `remove` installs it.
fn check_names(names: &[String], op: PackageOp) -> Result<(), ShapeError> {
    if names.is_empty() || names.len() > MAX_APT_PACKAGES {
        return Err(shape(format!(
            "install and remove take 1..={MAX_APT_PACKAGES} package names"
        )));
    }
    let core = Action::PackageChange {
        manager: PackageManager::Apt,
        operation: op,
        packages: names.to_vec(),
    };
    if core.validate().is_err() {
        return Err(shape("a package name violates the T01 rule"));
    }
    let mut seen = BTreeSet::new();
    let mut bytes = 0_usize;
    for name in names {
        if !debian_package_name(name) {
            return Err(shape(format!("{name:?} is not a Debian package name")));
        }
        let flips = match op {
            PackageOp::Install => name.ends_with('-'),
            _ => name.ends_with('+'),
        };
        if flips {
            return Err(shape(format!(
                "{name:?} ends in a character apt reads as the opposite operation"
            )));
        }
        if !seen.insert(name.as_str()) {
            return Err(shape(format!("{name:?} is named twice")));
        }
        bytes = bytes.saturating_add(name.len() + 1);
    }
    if bytes > MAX_ARGV_BYTES / 2 {
        return Err(shape("package names exceed 64 KiB"));
    }
    Ok(())
}

/// `apt_phase`: one phase of a run executed with these restrictions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AptPhaseStarted {
    pub spawn_id: SpawnId,
    pub phase: AptPhase,
    pub pid: u32,
    pub applied: Box<Applied>,
}

/// A package preflight refused (T06 §4.4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightFinding {
    /// The archive's file name.
    pub archive: String,
    /// The path inside the package, absolute.
    pub path: String,
    /// `new_var_directory`, `integrity_anchor` or `andromeda_path`.
    pub rule: String,
}

/// A protected path that changed during a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrityFinding {
    pub path: String,
    /// What changed, for the audit record.
    pub change: String,
    /// Whether the snapshot was put back.
    pub restored: bool,
}

/// A file that gained setuid, setgid or file capabilities during a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivilegedFile {
    pub path: String,
    pub setuid: bool,
    pub setgid: bool,
    pub capabilities: bool,
}

/// `apt_done`: the last message of an apt run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AptDone {
    pub spawn_id: SpawnId,
    pub outcome: AptOutcome,
    /// The phase that ended the run; `None` before the first launch.
    pub phase: Option<AptPhase>,
    pub exit_code: Option<i32>,
    /// Signal name without `SIG`, as in `exit`.
    pub signal: Option<String>,
    pub usage: ExitUsage,
    pub oom_kill: bool,
    pub leftovers_killed: u32,
    pub backstop: bool,
    /// Preflight refusals (`outcome = refused`).
    pub refused: Vec<PreflightFinding>,
    /// Protected paths that changed (`outcome = integrity`).
    pub integrity: Vec<IntegrityFinding>,
    /// Audited changes that do not fail the run (`/etc/ld.so.conf*`).
    pub audited: Vec<IntegrityFinding>,
    /// New setuid, setgid and file-capability files.
    pub new_privileged: Vec<PrivilegedFile>,
    /// The inventory hit its limit: `new_privileged` may be incomplete
    /// (#187 review: the limit was silent).
    pub inventory_truncated: bool,
    /// The read-only anchors the run's output shows were in the way
    /// (T06-18, D4; only under `anchors = "read_only"`): best effort, from
    /// `EROFS` and `EBUSY` lines ([`crate::package::blocked`]). A hint for
    /// the person, not evidence: the output is the package's.
    #[serde(default)]
    pub read_only_anchor: Vec<String>,
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(operation: AptOperation, packages: &[&str]) -> AptRequest {
        AptRequest {
            spawn_id: SpawnId::new(),
            operation,
            packages: packages.iter().map(|p| (*p).to_owned()).collect(),
            proxy: (operation != AptOperation::Remove).then(|| {
                "http://apt-3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10:0123abcd@127.0.0.1:7780".into()
            }),
            hidden_paths: Vec::new(),
            limits: SpawnLimits {
                wall_seconds: 900,
                cpu_seconds: None,
                memory_bytes: Some(2 << 30),
                max_processes: Some(512),
            },
            label: "apt:3f0c9a1e".into(),
        }
    }

    #[test]
    fn proxy_urls_are_loopback_with_safe_credentials_only() {
        assert_eq!(proxy_port("http://apt-x:abc123@127.0.0.1:7780"), Some(7780));
        assert_eq!(proxy_port("http://u:p@[::1]:1"), None);
        for bad in [
            "https://u:p@127.0.0.1:7780",
            "http://u:p@127.0.0.2:7780",
            "http://u:p@localhost:7780",
            "http://u:p@127.0.0.1:7780/",
            "http://u:p@127.0.0.1",
            "http://u:p@127.0.0.1:0",
            "http://u:p@127.0.0.1:07780",
            "http://u:p@127.0.0.1:65536",
            "http://u@127.0.0.1:7780",
            "http://:p@127.0.0.1:7780",
            "http://u:p%40@127.0.0.1:7780",
            "http://u:p@evil.example@127.0.0.1:7780",
            "http://u:p q@127.0.0.1:7780",
            "http://u:p@127.0.0.1:7780\n",
        ] {
            assert_eq!(proxy_port(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn names_follow_core_debian_and_the_operation() {
        request(AptOperation::Install, &["jq", "g++", "libc6.1"])
            .validate_shape()
            .unwrap();
        request(AptOperation::Remove, &["jq", "foo-"])
            .validate_shape()
            .unwrap();
        request(AptOperation::Update, &[]).validate_shape().unwrap();
        let cases: [(AptOperation, &[&str]); 12] = [
            (AptOperation::Update, &["jq"]),
            (AptOperation::Install, &[]),
            (AptOperation::Install, &["jq-"]),
            (AptOperation::Remove, &["g++"]),
            (AptOperation::Install, &["Jq"]),
            (AptOperation::Install, &["j"]),
            (AptOperation::Install, &["-jq"]),
            (AptOperation::Install, &["jq/trixie"]),
            (AptOperation::Install, &["jq=1.7"]),
            (AptOperation::Install, &["jq:arm64"]),
            (AptOperation::Install, &["jq", "jq"]),
            (AptOperation::Install, &["^jq$"]),
        ];
        for (op, names) in cases {
            let err = request(op, names).validate_shape().unwrap_err();
            assert_eq!(
                (err.rule, err.code),
                ("H14", ErrorCode::InvalidRequest),
                "{names:?}"
            );
        }
        let many: Vec<String> = (0..=MAX_APT_PACKAGES).map(|i| format!("p{i}")).collect();
        let mut big = request(AptOperation::Install, &["jq"]);
        big.packages = many;
        assert!(big.validate_shape().is_err());
    }

    #[test]
    fn the_proxy_follows_the_operation() {
        let mut r = request(AptOperation::Remove, &["jq"]);
        r.proxy = Some("http://u:p@127.0.0.1:7780".into());
        assert_eq!(r.validate_shape().unwrap_err().rule, "H14");
        let mut r = request(AptOperation::Install, &["jq"]);
        r.proxy = None;
        assert_eq!(r.validate_shape().unwrap_err().rule, "H14");
        r.proxy = Some("http://u:p@10.0.0.1:7780".into());
        assert_eq!(r.validate_shape().unwrap_err().rule, "H14");
    }

    #[test]
    fn limits_hidden_paths_and_label_are_checked() {
        let mut r = request(AptOperation::Update, &[]);
        r.limits.wall_seconds = 0;
        assert_eq!(r.validate_shape().unwrap_err().rule, "H10");
        let mut r = request(AptOperation::Update, &[]);
        r.hidden_paths = vec!["/home/../etc".into()];
        assert_eq!(r.validate_shape().unwrap_err().rule, "H8");
        let mut r = request(AptOperation::Update, &[]);
        r.label = "a b".into();
        assert_eq!(r.validate_shape().unwrap_err().rule, "H1");
    }
}
