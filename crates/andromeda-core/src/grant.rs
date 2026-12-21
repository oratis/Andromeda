//! Network selectors for v2 grants.

use std::{
    collections::BTreeSet,
    net::IpAddr,
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};

use serde::{Deserialize, Deserializer, Serialize, de};
use thiserror::Error;

use crate::action::{check_argv, check_host, check_path, valid_package};
use crate::{
    Action, ApprovalId, Budget, CapabilityId, CapabilitySignature, FileAccess, GenerationId,
    HarnessKind, NetworkNeed, PackageManager, PackageOp, Principal, ProviderId, Ring, SecretName,
    SessionId, normalized_absolute,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "match", rename_all = "snake_case", deny_unknown_fields)]
enum WirePattern {
    Exact { host: String },
    Suffix { suffix: String },
}

/// The port a URL of `scheme` names when it names none: `http` 80, `https`
/// 443, nothing for another scheme. The one place the default is decided:
/// the gate fills it when it translates a URL, the egress proxy for an
/// absolute URI, and policy for a port-less request it checks against
/// LISA's list, so the three agree (release item 56, #492 review).
#[must_use]
pub fn default_port(scheme: &str) -> Option<u16> {
    if scheme.eq_ignore_ascii_case("http") {
        Some(80)
    } else if scheme.eq_ignore_ascii_case("https") {
        Some(443)
    } else {
        None
    }
}

/// An exact hostname or IP address, or a dot-prefixed DNS suffix.
///
/// Construction and deserialization apply the same validation. Neither
/// construction nor matching performs DNS resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "WirePattern")]
pub struct HostPattern(WirePattern);

#[derive(Debug, Copy, Clone, PartialEq, Eq, Error)]
#[error("invalid network grant hostname or suffix")]
pub struct InvalidHostPattern;

fn normalized_host(host: &str) -> Result<String, InvalidHostPattern> {
    check_host(host).map_err(|_| InvalidHostPattern)?;
    let bare = host.strip_suffix('.').unwrap_or(host);
    Ok(match bare.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => bare.to_ascii_lowercase(),
    })
}

impl HostPattern {
    /// # Errors
    /// Returns an error for an invalid hostname, IP address, port or path.
    pub fn exact(host: &str) -> Result<Self, InvalidHostPattern> {
        let host = normalized_host(host)?;
        Ok(Self(WirePattern::Exact { host }))
    }

    /// # Errors
    /// A suffix must start with a dot followed by at least two DNS labels.
    /// IP addresses cannot be suffixes.
    pub fn suffix(suffix: &str) -> Result<Self, InvalidHostPattern> {
        let host = normalized_host(suffix.strip_prefix('.').ok_or(InvalidHostPattern)?)?;
        if !host.contains('.') || host.parse::<IpAddr>().is_ok() {
            return Err(InvalidHostPattern);
        }
        Ok(Self(WirePattern::Suffix {
            suffix: format!(".{host}"),
        }))
    }

    /// Match the host and port of one network request without inferring a
    /// default port. A grant without a port covers all requested ports.
    #[must_use]
    pub fn covers(
        &self,
        grant_port: Option<u16>,
        request_host: &str,
        request_port: Option<u16>,
    ) -> bool {
        if grant_port.is_some() && grant_port != request_port {
            return false;
        }
        let Ok(request_host) = normalized_host(request_host) else {
            return false;
        };
        match &self.0 {
            WirePattern::Exact { host } => *host == request_host,
            WirePattern::Suffix { suffix } => request_host.ends_with(suffix),
        }
    }
}

impl TryFrom<WirePattern> for HostPattern {
    type Error = InvalidHostPattern;

    fn try_from(value: WirePattern) -> Result<Self, Self::Error> {
        match value {
            WirePattern::Exact { host } => Self::exact(&host),
            WirePattern::Suffix { suffix } => Self::suffix(&suffix),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_hosts_match_by_dns_name_or_ip_value() {
        let hosts = [
            ("API.Example.Org.", "api.example.org", "api.EXAMPLE.org."),
            ("127.0.0.1", "127.0.0.1", "127.0.0.1"),
            ("2001:0DB8:0000::0001", "2001:db8::1", "2001:db8:0:0::1"),
        ];
        for (input, normalized, alternative) in hosts {
            let pattern = HostPattern::exact(input).unwrap();
            let wire = json!({"match":"exact", "host":normalized});
            assert_eq!(serde_json::to_value(&pattern).unwrap(), wire);
            assert_eq!(
                serde_json::from_value::<HostPattern>(wire).unwrap(),
                pattern
            );
            assert!(pattern.covers(None, alternative, None));
            assert!(pattern.covers(None, alternative, Some(443)));
            assert!(pattern.covers(Some(443), alternative, Some(443)));
            assert!(!pattern.covers(Some(443), alternative, None));
            assert!(!pattern.covers(Some(443), alternative, Some(80)));
            assert!(!pattern.covers(None, "nested.api.example.org", None));
        }
    }

    #[test]
    fn suffix_covers_strict_subdomains_only() {
        let pattern: HostPattern =
            serde_json::from_value(json!({"match":"suffix","suffix":".EXAMPLE.org."})).unwrap();
        assert_eq!(
            serde_json::to_value(&pattern).unwrap(),
            json!({"match":"suffix","suffix":".example.org"})
        );
        assert!(pattern.covers(Some(80), "api.Example.org.", Some(80)));
        assert!(pattern.covers(None, "one.two.example.org", None));
        for outside in [
            "example.org",
            "notexample.org",
            "example.org.invalid",
            "127.0.0.1",
        ] {
            assert!(!pattern.covers(None, outside, None));
        }
    }

    #[test]
    fn invalid_hosts_and_unknown_wire_fields_fail_closed() {
        let pattern = HostPattern::suffix(".example.org").unwrap();
        for bad in [
            "api.example.org:443",
            "https://api.example.org",
            "not/valid.example.org",
            "über.example.org",
            "127.1",
            "2130706433",
            "0x7f000001",
            "bad..example.org",
            "-bad.example.org",
            "example.org..",
            "",
        ] {
            assert!(HostPattern::exact(bad).is_err());
            assert!(!pattern.covers(None, bad, None));
            assert!(
                serde_json::from_value::<HostPattern>(json!({"match":"exact","host":bad})).is_err()
            );
        }
        for bad in [
            "example.org",
            ".",
            ".org",
            ".org.",
            ".127.0.0.1",
            ".2001:db8::1",
            "..example.org",
        ] {
            assert!(HostPattern::suffix(bad).is_err());
            assert!(
                serde_json::from_value::<HostPattern>(json!({"match":"suffix","suffix":bad}))
                    .is_err()
            );
        }
        for bad in [
            json!({"match":"any"}),
            json!({"match":"exact","host":"a","port":80}),
            json!({"match":"exact","suffix":".example.org"}),
            json!({"match":"suffix","suffix":".example.org","host":"a"}),
        ] {
            assert!(serde_json::from_value::<HostPattern>(bad).is_err());
        }
    }
}

/// The scope of an execution grant. A listed bare program needs the executor's
/// trusted PATH resolution before it can be compared with the requested file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", try_from = "WirePrograms")]
pub enum ProgramSelector {
    Any,
    List(Vec<String>),
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum WirePrograms {
    Keyword(String),
    Programs { list: Vec<String> },
}

impl TryFrom<WirePrograms> for ProgramSelector {
    type Error = &'static str;

    fn try_from(value: WirePrograms) -> Result<Self, Self::Error> {
        match value {
            WirePrograms::Keyword(keyword) if keyword == "any" => Ok(Self::Any),
            WirePrograms::Programs { list } if list.iter().all(|p| check_argv(p, &[]).is_ok()) => {
                Ok(Self::List(list))
            }
            _ => Err("expected any or a list of executable names or absolute paths"),
        }
    }
}

fn resolved_program(program: &str, resolve: &impl Fn(&str) -> Option<PathBuf>) -> Option<PathBuf> {
    let path = if Path::new(program).is_absolute() {
        PathBuf::from(program)
    } else {
        resolve(program)?
    };
    check_path(&path).ok()?;
    Some(path)
}

impl ProgramSelector {
    fn permits(&self, program: &str, resolve: &impl Fn(&str) -> Option<PathBuf>) -> bool {
        match self {
            Self::Any => true,
            Self::List(entries) => resolved_program(program, resolve).is_some_and(|request| {
                entries.iter().any(|entry| {
                    check_argv(entry, &[]).is_ok()
                        && resolved_program(entry, resolve).as_ref() == Some(&request)
                })
            }),
        }
    }
}

crate::encoding::string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ConfirmationPolicy {
        Never => "never",
        OncePerSession => "once_per_session",
        Always => "always",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "from", rename_all = "snake_case", deny_unknown_fields)]
pub enum GrantSource {
    Generation {
        generation: GenerationId,
    },
    Approval {
        approval: ApprovalId,
    },
    #[serde(deserialize_with = "empty_source")]
    Operator,
}

fn empty_source<'de, D: Deserializer<'de>>(d: D) -> Result<(), D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Empty {}
    Empty::deserialize(d).map(|_| ())
}

/// A nonempty set in stable wire order (install, remove, upgrade).
/// Reject duplicates on input so a malformed grant cannot silently change shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<PackageOp>")]
pub struct PackageOperations(BTreeSet<PackageOp>);

impl TryFrom<Vec<PackageOp>> for PackageOperations {
    type Error = &'static str;

    fn try_from(operations: Vec<PackageOp>) -> Result<Self, Self::Error> {
        if operations.is_empty() {
            return Err("package operations must be nonempty");
        }
        let mut set = BTreeSet::new();
        for operation in operations {
            if !set.insert(operation) {
                return Err("duplicate package operation");
            }
        }
        Ok(Self(set))
    }
}

impl PackageOperations {
    #[must_use]
    pub fn contains(&self, operation: PackageOp) -> bool {
        self.0.contains(&operation)
    }
}

fn valid_package_names(names: &[String]) -> bool {
    matches!(names, [name] if name == "*")
        || (!names.is_empty() && names.iter().all(|name| valid_package(name)))
}

fn package_names<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let names = Vec::<String>::deserialize(d)?;
    if valid_package_names(&names) {
        Ok(names)
    } else {
        Err(de::Error::custom(
            "expected package names or a single wildcard",
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Resource {
    Files {
        #[serde(deserialize_with = "absolute_root")]
        root: PathBuf,
        #[serde(deserialize_with = "file_access")]
        access: FileAccess,
    },
    Exec {
        programs: ProgramSelector,
        #[serde(deserialize_with = "absolute_roots")]
        cwd_roots: Vec<PathBuf>,
        network: NetworkNeed,
    },
    Network {
        host: HostPattern,
        port: Option<u16>,
    },
    Model {
        provider: ProviderId,
        #[serde(deserialize_with = "model_patterns")]
        models: Vec<String>,
    },
    Secret {
        name: SecretName,
    },
    SystemSetting {
        key: String,
    },
    Package {
        manager: PackageManager,
        #[serde(deserialize_with = "package_names")]
        names: Vec<String>,
        operations: PackageOperations,
    },
    Harness {
        max_ring: Ring,
        kinds: Vec<HarnessKind>,
        allow_executable: bool,
    },
    ExternalService {
        service: String,
        operation: String,
    },
}

// Preserve FileAccess's v1 decoder. The v2 grant wire accepts only its
// string representation, as for the other scalar enums inside a grant.
fn file_access<'de, D: Deserializer<'de>>(d: D) -> Result<FileAccess, D::Error> {
    FileAccess::deserialize(de::value::StringDeserializer::new(String::deserialize(d)?))
}

fn absolute_root<'de, D: Deserializer<'de>>(d: D) -> Result<PathBuf, D::Error> {
    let path = PathBuf::deserialize(d)?;
    check_path(&path).map_err(de::Error::custom)?;
    Ok(path)
}

fn absolute_roots<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<PathBuf>, D::Error> {
    let roots = Vec::<PathBuf>::deserialize(d)?;
    for root in &roots {
        check_path(root).map_err(de::Error::custom)?;
    }
    Ok(roots)
}

/// Exact model name, or a prefix followed by one trailing wildcard.
#[must_use]
pub fn valid_model_pattern(model: &str) -> bool {
    !model.is_empty()
        && !model.contains('\0')
        && !model.strip_suffix('*').unwrap_or(model).contains('*')
}

fn model_patterns<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let models = Vec::<String>::deserialize(d)?;
    if models.iter().any(|model| !valid_model_pattern(model)) {
        return Err(de::Error::custom(
            "expected a model name with at most one trailing wildcard",
        ));
    }
    Ok(models)
}

fn v2_capability_id<'de, D: Deserializer<'de>>(d: D) -> Result<CapabilityId, D::Error> {
    let text = String::deserialize(d)?;
    crate::ids::parse_uuid(&text).map_err(de::Error::custom)?;
    text.parse().map_err(de::Error::custom)
}

/// Wire representation of a signed grant. Parsing does not authenticate the
/// signer. The trust kernel must verify its signature, session and validity
/// interval before considering resource coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    #[serde(deserialize_with = "v2_capability_id")]
    pub id: CapabilityId,
    pub resource: Resource,
    pub issued_to: Principal,
    pub session: Option<SessionId>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub confirmation: ConfirmationPolicy,
    /// Boxed: most grants have none, and a session's envelope holds up to
    /// 256 grants (T03-17; the wire form is unchanged).
    pub budget: Option<Box<Budget>>,
    pub source: GrantSource,
    pub signature: CapabilitySignature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    Covered,
    NotApplicable,
    Insufficient { reason: &'static str },
}

impl Coverage {
    fn from_scope(covered: bool) -> Self {
        if covered {
            Self::Covered
        } else {
            Self::Insufficient {
                reason: "outside_resource_scope",
            }
        }
    }
}

fn file_coverage(root: &Path, access: FileAccess, action: &Action) -> Coverage {
    let covered = match action {
        Action::Inspect { path }
        | Action::ReadFile { path }
        | Action::ParseUntrustedContent { path } => {
            access.permits(FileAccess::Read) && under(root, path)
        }
        Action::WriteFile { path }
        | Action::CreateDirectory { path }
        | Action::DeleteFile { path } => access.permits(FileAccess::Write) && under(root, path),
        Action::MoveFile {
            source,
            destination,
        } => access.permits(FileAccess::Write) && under(root, source) && under(root, destination),
        _ => return Coverage::NotApplicable,
    };
    Coverage::from_scope(covered)
}

fn under(root: &Path, candidate: &Path) -> bool {
    check_path(root).is_ok()
        && normalized_absolute(root).is_some_and(|root| {
            normalized_absolute(candidate).is_some_and(|path| path.starts_with(root))
        })
}

impl ConfirmationPolicy {
    /// Combine confirmation requirements from the action, grant and session.
    #[must_use]
    pub const fn stricter(self, other: Self) -> Self {
        use ConfirmationPolicy::{Always, Never, OncePerSession};
        match (self, other) {
            (Always, _) | (_, Always) => Always,
            (OncePerSession, _) | (_, OncePerSession) => OncePerSession,
            (Never, Never) => Never,
        }
    }
}

fn matches_model(pattern: &str, model: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        !prefix.contains('*') && model.starts_with(prefix)
    } else {
        !pattern.contains('*') && pattern == model
    }
}

impl Grant {
    /// Check one resource coverage unit, without consulting the host's PATH.
    /// A compound call must pass coverage for every unit. Budget, validity,
    /// confirmation and signature verification are separate policy inputs.
    #[must_use]
    pub fn covers(&self, action: &Action) -> Coverage {
        self.covers_with_program_resolver(action, |_| None)
    }

    /// Supply the executor's trusted bare-name resolution for this execution
    /// context. Absolute paths in an allowlist must match the whole path.
    #[must_use]
    pub fn covers_with_program_resolver(
        &self,
        action: &Action,
        resolve: impl Fn(&str) -> Option<PathBuf>,
    ) -> Coverage {
        if action.validate().is_err() {
            return Coverage::Insufficient {
                reason: "invalid_action",
            };
        }
        let covered = match (&self.resource, action) {
            (Resource::Files { root, access }, _) => return file_coverage(root, *access, action),
            (
                Resource::Exec {
                    programs,
                    cwd_roots,
                    network,
                },
                Action::Execute {
                    program,
                    cwd,
                    network: requested,
                    ..
                },
            ) => {
                programs.permits(program, &resolve)
                    && cwd_roots.iter().any(|r| under(r, cwd))
                    && requested.narrower(*network) == *requested
            }
            (
                Resource::Network { host, port },
                Action::NetworkRequest {
                    host: target,
                    port: target_port,
                },
            ) => host.covers(*port, target, *target_port),
            (
                Resource::Model { provider, models },
                Action::ModelCall {
                    provider: target,
                    model,
                    ..
                },
            ) => provider == target && models.iter().any(|p| matches_model(p, model)),
            (Resource::SystemSetting { key }, Action::SystemChange { key: target }) => {
                key == target
            }
            (
                Resource::Package {
                    manager,
                    names,
                    operations,
                },
                Action::PackageChange {
                    manager: requested,
                    packages,
                    operation,
                },
            ) => {
                manager == requested
                    && (*manager != PackageManager::Other || self.source == GrantSource::Operator)
                    && operations.contains(*operation)
                    && valid_package_names(names)
                    && (matches!(names.as_slice(), [name] if name == "*")
                        || packages.iter().all(|package| names.contains(package)))
            }
            (
                Resource::Harness {
                    max_ring,
                    kinds,
                    allow_executable,
                },
                Action::HarnessChange {
                    classification: c, ..
                },
            ) => {
                matches!(
                    (max_ring, c.ring),
                    (Ring::Ring1, Ring::Ring1 | Ring::Ring2) | (Ring::Ring2, Ring::Ring2)
                ) && !c.kinds.is_empty()
                    && c.kinds.iter().all(|kind| kinds.contains(kind))
                    && (!c.executable || *allow_executable)
            }
            (
                Resource::ExternalService { service, operation },
                Action::ExternalCall {
                    service: target,
                    operation: op,
                },
            ) => {
                service == target
                    && operation == op
                    && !matches!(op.as_str(), "purchase" | "credential")
            }
            _ => return Coverage::NotApplicable,
        };
        Coverage::from_scope(covered)
    }
}
