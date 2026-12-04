//! Strict rule records shared between the two policy layers.
use std::collections::BTreeMap;
use std::path::PathBuf;

use andromeda_core::{
    Budget, ConfirmationPolicy, NetworkNeed, PackageManager, PackageOperations, PermissionMode,
    PostureKind, Principal, Resource, Ring,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::{RuleError, RuleErrorKind, RuleSource};

// These records are TOML input as well as the canonical representation of
// a compiled rule. Normalization and layer-specific checks live in compile.
macro_rules! choices {
    ($name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String")]
        pub enum $name { $(#[serde(rename = $wire)] $variant),+ }

        impl TryFrom<String> for $name {
            type Error = String;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                match value.as_str() {
                    $($wire => Ok(Self::$variant)),+,
                    other => Err(format!("unknown {}: {other}", stringify!($name))),
                }
            }
        }
    };
}
choices!(Access {
    Any => "any",
    Write => "write",
});
choices!(ExecEffect {
    Deny => "deny",
    Ask => "ask",
});
choices!(OnUncovered {
    Ask => "ask",
    Deny => "deny",
});
choices!(Origin {
    Interactive => "interactive",
    Channel => "channel",
    Heartbeat => "heartbeat",
    Task => "task",
    Subagent => "subagent",
});
choices!(ActionKind {
    Reason => "reason",
    Inspect => "inspect",
    ReadFile => "read_file",
    WriteFile => "write_file",
    CreateDirectory => "create_directory",
    MoveFile => "move_file",
    DeleteFile => "delete_file",
    ParseUntrustedContent => "parse_untrusted_content",
    Execute => "execute",
    NetworkRequest => "network_request",
    ModelCall => "model_call",
    SystemChange => "system_change",
    PackageChange => "package_change",
    HarnessChange => "harness_change",
    ExternalCall => "external_call",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyPath {
    pub id: String,
    pub roots: Vec<PathBuf>,
    pub access: Access,
    pub principals: Option<Vec<Principal>>,
    pub reason: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyHost {
    pub id: String,
    pub hosts: Vec<String>,
    pub ports: Option<Vec<u16>>,
    pub reason: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecRule {
    pub id: String,
    pub effect: ExecEffect,
    pub programs: Vec<String>,
    pub args_prefix: Option<Vec<String>>,
    pub reason: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanOnly {
    pub operations: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirm {
    pub id: String,
    pub actions: Vec<ActionKind>,
    pub policy: ConfirmationPolicy,
    pub path_roots: Option<Vec<PathBuf>>,
    pub hosts: Option<Vec<String>>,
    pub package_ops: Option<PackageOperations>,
    pub origins: Option<Vec<Origin>>,
}
fn never() -> ConfirmationPolicy {
    ConfirmationPolicy::Never
}
fn always() -> ConfirmationPolicy {
    ConfirmationPolicy::Always
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Egress {
    pub id: String,
    pub hosts: Vec<String>,
    pub ports: Option<Vec<u16>>,
    #[serde(default = "never")]
    pub confirmation: ConfirmationPolicy,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub id: String,
    pub manager: PackageManager,
    pub names: Vec<String>,
    pub operations: PackageOperations,
    #[serde(default = "always")]
    pub confirmation: ConfirmationPolicy,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecLimits {
    pub wall_seconds: u32,
    pub memory_bytes: u64,
    pub max_processes: u32,
    pub output_bytes: u64,
}
impl ExecLimits {
    pub(super) fn clamp_to(&mut self, cap: &Self) {
        self.wall_seconds = self.wall_seconds.min(cap.wall_seconds);
        self.memory_bytes = self.memory_bytes.min(cap.memory_bytes);
        self.max_processes = self.max_processes.min(cap.max_processes);
        self.output_bytes = self.output_bytes.min(cap.output_bytes);
    }
}
fn table<'de, D: serde::Deserializer<'de>, T: DeserializeOwned>(d: D) -> Result<T, D::Error> {
    toml::Table::deserialize(d)?
        .try_into()
        .map_err(serde::de::Error::custom)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exec {
    pub default_profile: String,
    #[serde(deserialize_with = "table")]
    pub default: ExecLimits,
    #[serde(deserialize_with = "table")]
    pub max: ExecLimits,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModeByPosture {
    pub disposable: PermissionMode,
    pub personal: PermissionMode,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkByPosture {
    pub disposable: NetworkNeed,
    pub personal: NetworkNeed,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ceiling {
    pub envelope_ttl_seconds: u64,
    pub max_grants: u32,
    pub harness_max_ring: Ring,
    pub subagent_depth: u32,
    #[serde(deserialize_with = "table")]
    pub exec: ExecLimits,
    #[serde(deserialize_with = "table")]
    pub loosest_mode: ModeByPosture,
    #[serde(deserialize_with = "table")]
    pub exec_max_network: NetworkByPosture,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Template {
    pub origin: Origin,
    pub posture: PostureKind,
    pub mode: PermissionMode,
    pub on_uncovered: OnUncovered,
    pub ttl_seconds: u64,
    pub grants: Vec<String>,
    pub budget: Budget,
    pub egress_confirmation: Option<ConfirmationPolicy>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantSet {
    pub resources: Vec<Resource>,
    #[serde(default = "never")]
    pub confirmation: ConfirmationPolicy,
    pub budget: Option<Budget>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawGrantSet {
    pub resources: Vec<toml::Table>,
    #[serde(default = "never")]
    pub confirmation: ConfirmationPolicy,
    pub budget: Option<Budget>,
}
#[derive(Debug)]
pub(super) struct File {
    pub ceiling: Option<Ceiling>,
    pub human_only: Option<Vec<HumanOnly>>,
    pub deny_path: Option<Vec<DenyPath>>,
    pub deny_host: Option<Vec<DenyHost>>,
    pub exec_rule: Option<Vec<ExecRule>>,
    pub confirm: Option<Vec<Confirm>>,
    pub egress: Option<Vec<Egress>>,
    pub package: Option<Vec<Package>>,
    pub exec: Option<Exec>,
    pub grant_set: Option<BTreeMap<String, RawGrantSet>>,
    pub template: Option<Vec<Template>>,
}

fn take_table<T: DeserializeOwned>(
    source: RuleSource<'_>,
    document: &mut toml::Table,
    key: &str,
) -> Result<Option<T>, RuleError> {
    document
        .remove(key)
        .map(|v| {
            if !v.is_table() {
                return Err(source.error(key, None, "expected a table"));
            }
            v.try_into()
                .map_err(|e| source.error(key, None, e.to_string()))
        })
        .transpose()
}
fn take_rows<T: DeserializeOwned>(
    source: RuleSource<'_>,
    document: &mut toml::Table,
    key: &str,
) -> Result<Option<Vec<T>>, RuleError> {
    let Some(value) = document.remove(key) else {
        return Ok(None);
    };
    let toml::Value::Array(rows) = value else {
        return Err(source.error(key, None, "expected an array of tables"));
    };
    rows.into_iter()
        .enumerate()
        .map(|(index, row)| {
            let id = row
                .get("id")
                .and_then(toml::Value::as_str)
                .map_or_else(|| index.to_string(), str::to_owned);
            if !row.is_table() {
                return Err(source.error(key, Some(&id), "expected a table"));
            }
            row.try_into()
                .map_err(|e| source.error(key, Some(&id), e.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}
impl RuleSource<'_> {
    pub(super) fn parse(self, builtin: bool) -> Result<File, RuleError> {
        let mut data: toml::Table =
            toml::from_str(self.text).map_err(|e| self.error("document", None, e.to_string()))?;
        if !matches!(data.remove("schema"), Some(toml::Value::Integer(1))) {
            return Err(self.error("schema", None, "expected schema = 1"));
        }
        let forbidden: &[&str] = if builtin {
            &["egress", "package", "exec", "grant_set", "template"]
        } else {
            &["ceiling", "human_only"]
        };
        if let Some(&key) = forbidden.iter().find(|&&key| data.contains_key(key)) {
            let mut error = self.error(key, None, "table is forbidden in this layer");
            if !builtin {
                error.kind = RuleErrorKind::Ring0Immutable;
            }
            return Err(error);
        }
        let grants: Option<toml::Table> = take_table(self, &mut data, "grant_set")?;
        let grant_set = grants
            .map(|g| {
                g.into_iter()
                    .map(|(name, table)| {
                        if !table.is_table() {
                            return Err(self.error("grant_set", Some(&name), "expected a table"));
                        }
                        table
                            .try_into::<RawGrantSet>()
                            .map(|set| (name.clone(), set))
                            .map_err(|e| self.error("grant_set", Some(&name), e.to_string()))
                    })
                    .collect::<Result<BTreeMap<_, _>, _>>()
            })
            .transpose()?;
        let file = File {
            ceiling: take_table(self, &mut data, "ceiling")?,
            human_only: take_rows(self, &mut data, "human_only")?,
            deny_path: take_rows(self, &mut data, "deny_path")?,
            deny_host: take_rows(self, &mut data, "deny_host")?,
            exec_rule: take_rows(self, &mut data, "exec_rule")?,
            confirm: take_rows(self, &mut data, "confirm")?,
            egress: take_rows(self, &mut data, "egress")?,
            package: take_rows(self, &mut data, "package")?,
            exec: take_table(self, &mut data, "exec")?,
            grant_set,
            template: take_rows(self, &mut data, "template")?,
        };
        if let Some(key) = data.keys().next() {
            return Err(self.error(key, None, "unknown top-level policy field"));
        }
        Ok(file)
    }
}
