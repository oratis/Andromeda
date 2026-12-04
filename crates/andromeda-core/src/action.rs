//! Typed actions requested by a schema v2 harness. Validation performs no I/O.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, de};
use thiserror::Error;

use crate::{ChangeClassification, ChangeId, ProviderId, Ring, RiskLevel, normalized_absolute};

/// Byte budget shared by the executable name and arguments (including NUL terminators).
pub const MAX_ARGV_BYTES: usize = 128 * 1024;

// Share one set of fields between the public enum and Serde's checked decoder.
// The empty object on input keeps Reason strict, like every data-bearing action.
macro_rules! action_types {
    ($( $kind:ident { $( $(#[$field_meta:meta])* $field:ident: $ty:ty ),* } ),+ $(,)?) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
        #[serde(tag = "kind", rename_all = "snake_case")]
        pub enum Action {
            Reason,
            $( $kind { $( $field: $ty ),* } ),+
        }

        #[derive(Deserialize)]
        #[serde(remote = "Action", tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
        enum WireAction {
            Reason {},
            $( $kind { $( $(#[$field_meta])* $field: $ty ),* } ),+
        }

        impl<'de> Deserialize<'de> for Action {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let action = WireAction::deserialize(deserializer)?;
                action.validate().map_err(de::Error::custom)?;
                Ok(action)
            }
        }
    };
}

action_types! {
    Inspect { path: PathBuf },
    ReadFile { path: PathBuf },
    WriteFile { path: PathBuf },
    CreateDirectory { path: PathBuf },
    MoveFile { source: PathBuf, destination: PathBuf },
    DeleteFile { path: PathBuf },
    ParseUntrustedContent { path: PathBuf },
    Execute {
        program: String, args: Vec<String>, cwd: PathBuf,
        #[serde(deserialize_with = "WireEnvPolicy::deserialize")] env: EnvPolicy,
        network: NetworkNeed, write_roots: Vec<PathBuf>,
        #[serde(deserialize_with = "crate::encoding::object")] limits: ExecLimits
    },
    NetworkRequest { host: String, port: Option<u16> },
    ModelCall { provider: ProviderId, model: String, purpose: ModelPurpose },
    SystemChange { key: String },
    PackageChange { manager: PackageManager, operation: PackageOp, packages: Vec<String> },
    HarnessChange { change: ChangeId, content_digest: String, classification: ChangeClassification },
    ExternalCall { service: String, operation: String },
}

// The HTTP authorizer needs a syntactically valid proposal even when a value
// violates policy. The standalone Action decoder still checks every invariant.
pub(crate) fn proposed_actions<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Action>, D::Error> {
    #[derive(Deserialize)]
    struct Proposal(#[serde(deserialize_with = "WireAction::deserialize")] Action);
    Ok(Vec::<Proposal>::deserialize(d)?
        .into_iter()
        .map(|p| p.0)
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum EnvPolicy {
    Minimal,
    Explicit { vars: BTreeMap<String, String> },
}

#[derive(Deserialize)]
#[serde(
    remote = "EnvPolicy",
    tag = "mode",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum WireEnvPolicy {
    Minimal {},
    Explicit { vars: BTreeMap<String, String> },
}

impl<'de> Deserialize<'de> for EnvPolicy {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let policy = WireEnvPolicy::deserialize(d)?;
        policy.validate().map_err(de::Error::custom)?;
        Ok(policy)
    }
}

crate::encoding::string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum NetworkNeed {
        None => "none",
        GatewayOnly => "gateway_only",
        Allowlist => "allowlist",
        Full => "full",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecLimits {
    pub wall_seconds: u32,
    pub cpu_seconds: Option<u32>,
    pub memory_bytes: Option<u64>,
    pub max_processes: Option<u32>,
    pub output_bytes: u64,
}

crate::encoding::string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ModelPurpose {
        Chat => "chat",
        Plan => "plan",
        Execute => "execute",
        Triage => "triage",
        Summarize => "summarize",
        Embed => "embed",
        Other => "other",
    }
}

crate::encoding::string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PackageManager {
        Apt => "apt",
        Pkg => "pkg",
        Npm => "npm",
        Pip => "pip",
        Cargo => "cargo",
        Other => "other",
    }
}

crate::encoding::string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum PackageOp {
        Install => "install",
        Remove => "remove",
        Upgrade => "upgrade",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InvalidAction {
    #[error("expected an absolute path within the filesystem root")]
    Path,
    #[error("expected a program name or absolute executable path")]
    Program,
    #[error("argument contains NUL")]
    Argument,
    #[error("program and arguments exceed the 128 KiB limit")]
    ArgvTooLong,
    #[error("invalid or reserved environment variable name or value")]
    Environment,
    #[error("expected a hostname or IP address without port or path")]
    Host,
    #[error("expected one or more valid package names")]
    Packages,
    #[error("service names must not contain a colon")]
    Service,
    #[error("expected a lowercase SHA-256 content digest")]
    ContentDigest,
    #[error("inconsistent change classification")]
    Classification,
}

pub(crate) fn check_path(path: &Path) -> Result<(), InvalidAction> {
    if path.as_os_str().as_encoded_bytes().contains(&0) || normalized_absolute(path).is_none() {
        return Err(InvalidAction::Path);
    }
    Ok(())
}

pub(crate) fn check_argv(program: &str, args: &[String]) -> Result<(), InvalidAction> {
    if program.is_empty()
        || program.contains('\0')
        || (program.contains('/') && check_path(Path::new(program)).is_err())
    {
        return Err(InvalidAction::Program);
    }
    let mut total = 0_usize;
    for word in std::iter::once(program).chain(args.iter().map(String::as_str)) {
        if word.contains('\0') {
            return Err(InvalidAction::Argument);
        }
        total = total.saturating_add(word.len()).saturating_add(1);
        if total > MAX_ARGV_BYTES {
            return Err(InvalidAction::ArgvTooLong);
        }
    }
    Ok(())
}

pub(crate) fn check_host(host: &str) -> Result<(), InvalidAction> {
    let bare = host.strip_suffix('.').unwrap_or(host);
    if bare.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let labels_valid = bare.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    let last = bare.rsplit('.').next().unwrap_or_default();
    if bare.len() > 253
        || !labels_valid
        || last.bytes().all(|b| b.is_ascii_digit())
        || last.to_ascii_lowercase().starts_with("0x")
    {
        return Err(InvalidAction::Host);
    }
    Ok(())
}

pub(crate) fn valid_package(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() <= 128
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'@')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"+._/@-".contains(b))
}

/// Whether the supervisor owns this environment variable under the v2 contract.
#[must_use]
pub fn is_reserved_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("ANDROMEDA_")
        || upper.ends_with("_PROXY")
        || name.starts_with("LISA_")
        || name.starts_with("LD_")
        || matches!(name, "PATH" | "HOME")
}

impl NetworkNeed {
    /// Intersect two upper bounds on the permitted network access.
    #[must_use]
    pub const fn narrower(self, other: Self) -> Self {
        use NetworkNeed::{Allowlist, Full, GatewayOnly, None};
        match (self, other) {
            (None, _) | (_, None) => None,
            (GatewayOnly, _) | (_, GatewayOnly) => GatewayOnly,
            (Allowlist, _) | (_, Allowlist) => Allowlist,
            (Full, Full) => Full,
        }
    }
}

fn validate_env_vars(vars: &BTreeMap<String, String>) -> Result<(), InvalidAction> {
    for (name, value) in vars {
        if name.is_empty()
            || name.contains(['=', '\0'])
            || value.contains('\0')
            || is_reserved_env_name(name)
        {
            return Err(InvalidAction::Environment);
        }
    }
    Ok(())
}

impl EnvPolicy {
    /// # Errors
    /// Rejects entries that cannot be passed through exec or that belong to the supervisor.
    pub fn validate(&self) -> Result<(), InvalidAction> {
        match self {
            Self::Minimal => Ok(()),
            Self::Explicit { vars } => validate_env_vars(vars),
        }
    }
}

impl Action {
    /// Validate a directly constructed action. Wire decoding runs the same checks.
    ///
    /// # Errors
    /// Returns the first structural invariant the request violates.
    pub fn validate(&self) -> Result<(), InvalidAction> {
        match self {
            Self::Inspect { path }
            | Self::ReadFile { path }
            | Self::WriteFile { path }
            | Self::CreateDirectory { path }
            | Self::DeleteFile { path }
            | Self::ParseUntrustedContent { path } => check_path(path),
            Self::MoveFile {
                source,
                destination,
            } => {
                check_path(source)?;
                check_path(destination)
            }
            Self::Execute {
                program,
                args,
                cwd,
                env,
                write_roots,
                ..
            } => {
                check_argv(program, args)?;
                check_path(cwd)?;
                for root in write_roots {
                    check_path(root)?;
                }
                env.validate()
            }
            Self::NetworkRequest { host, .. } => check_host(host),
            Self::PackageChange { packages, .. }
                if packages.is_empty() || !packages.iter().all(|p| valid_package(p)) =>
            {
                Err(InvalidAction::Packages)
            }
            Self::ExternalCall { service, .. } if service.contains(':') => {
                Err(InvalidAction::Service)
            }
            Self::HarnessChange { content_digest, .. }
                if !crate::encoding::is_sha256(content_digest) =>
            {
                Err(InvalidAction::ContentDigest)
            }
            Self::HarnessChange { classification, .. } if classification.validate().is_err() => {
                Err(InvalidAction::Classification)
            }
            _ => Ok(()),
        }
    }

    /// Return the authorization checks required for this action, in request order.
    /// Move requires separate source and destination grants. Execute requires
    /// an execution grant as well as write access to each requested root.
    #[must_use]
    pub fn coverage_units(&self) -> Vec<Self> {
        match self {
            Self::MoveFile {
                source,
                destination,
            } => vec![
                Self::DeleteFile {
                    path: source.clone(),
                },
                Self::WriteFile {
                    path: destination.clone(),
                },
            ],
            Self::Execute { write_roots, .. } => std::iter::once(self.clone())
                .chain(
                    write_roots
                        .iter()
                        .cloned()
                        .map(|path| Self::WriteFile { path }),
                )
                .collect(),
            _ => vec![self.clone()],
        }
    }

    /// Ring 0 is immutable and has no grantable risk level.
    #[must_use]
    pub fn minimum_risk(&self) -> Option<RiskLevel> {
        use RiskLevel::{L0Reasoning, L1Sandboxed, L2StrongIsolation, L3ExternalSideEffect};
        Some(match self {
            Self::Reason => L0Reasoning,
            Self::Inspect { .. }
            | Self::ReadFile { .. }
            | Self::WriteFile { .. }
            | Self::CreateDirectory { .. }
            | Self::MoveFile { .. }
            | Self::DeleteFile { .. } => L1Sandboxed,
            Self::ParseUntrustedContent { .. } | Self::Execute { .. } => L2StrongIsolation,
            Self::HarnessChange {
                classification: c, ..
            } => match c.ring {
                Ring::Ring0 => return None,
                Ring::Ring2
                    if !c.executable
                        && c.adds_egress.is_empty()
                        && c.adds_secret_refs.is_empty()
                        && c.packages.is_empty() =>
                {
                    L1Sandboxed
                }
                Ring::Ring1 | Ring::Ring2 => L3ExternalSideEffect,
            },
            Self::NetworkRequest { .. }
            | Self::ModelCall { .. }
            | Self::SystemChange { .. }
            | Self::PackageChange { .. }
            | Self::ExternalCall { .. } => L3ExternalSideEffect,
        })
    }
}
