//! LISA Warden categories mapped to Andromeda actions and risks (T02 §4.13),
//! and the loader for the shared test file `tests/policy-mapping.toml`.
//!
//! The eleven category names come from research. They are **待核实**: not yet
//! checked one by one against LISA's code. T11's integration check confirms them.
//! The loader takes text; reading the file is the caller's job.

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

use andromeda_core::{Action, Effect, EgressControl, PermissionMode, PostureKind, RiskLevel};
use serde::Deserialize;

use crate::evaluate::kind;
use crate::paths::path_starts_with;
use crate::reason::ReasonCode;
use crate::rules::PathVars;
use crate::rules::schema::ActionKind;

/// Where the file actions of a category must fall.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Within {
    /// Inside `${lisa_home}`.
    LisaHome,
}

/// One row of the T02 §4.13 table. Its default verdict is not part of the
/// row: it is what `evaluate` decides under the factory rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WardenMapping {
    /// The Warden category name (**待核实**, see the module docs).
    pub warden: &'static str,
    /// The action kinds a call of this category may become.
    pub actions: &'static [ActionKind],
    /// The `ExternalCall.operation` the category names, if any.
    pub operation: Option<&'static str>,
    /// Where the category's file actions must fall, if anywhere in particular.
    pub within: Option<Within>,
    /// The risk levels its actions are rated, lowest first.
    pub risk: &'static [RiskLevel],
}

use ActionKind as K;
use RiskLevel as R;

static WARDEN_MAPPING: [WardenMapping; 11] = [
    row("read", &[K::Inspect, K::ReadFile], &[R::L1Sandboxed]),
    WardenMapping {
        within: Some(Within::LisaHome),
        ..row(
            "self",
            &[K::Reason, K::ReadFile, K::WriteFile],
            &[R::L0Reasoning, R::L1Sandboxed],
        )
    },
    row("draft", &[K::Reason], &[R::L0Reasoning]),
    row(
        "write",
        &[K::WriteFile, K::CreateDirectory, K::MoveFile],
        &[R::L1Sandboxed],
    ),
    row("delete", &[K::DeleteFile], &[R::L1Sandboxed]),
    row("exec", &[K::Execute], &[R::L2StrongIsolation]),
    row("network", &[K::NetworkRequest], &[R::L3ExternalSideEffect]),
    external("send"),
    external("publish"),
    external("purchase"),
    external("credential"),
];

const fn row(
    warden: &'static str,
    actions: &'static [ActionKind],
    risk: &'static [RiskLevel],
) -> WardenMapping {
    WardenMapping {
        warden,
        actions,
        operation: None,
        within: None,
        risk,
    }
}

const fn external(operation: &'static str) -> WardenMapping {
    WardenMapping {
        operation: Some(operation),
        ..row(operation, &[K::ExternalCall], &[R::L3ExternalSideEffect])
    }
}

/// The Warden category table, in T02 §4.13 order.
#[must_use]
pub fn warden_mapping() -> &'static [WardenMapping] {
    &WARDEN_MAPPING
}

impl WardenMapping {
    /// Whether `action` is one a call of this category may become: one of
    /// its kinds, its operation, and its file paths where they must fall.
    /// Paths compare as policy paths (normalized, aliases folded).
    #[must_use]
    pub fn admits(&self, action: &Action, paths: &PathVars) -> bool {
        let operation_fits = match (self.operation, action) {
            (None, _) => true,
            (Some(want), Action::ExternalCall { operation, .. }) => operation == want,
            (Some(_), _) => false,
        };
        let inside = |path: &Path| match self.within {
            None => true,
            Some(Within::LisaHome) => paths
                .policy_path(path)
                .ok()
                .zip(paths.policy_path(&paths.lisa_home).ok())
                .is_some_and(|(path, home)| path_starts_with(&path, &home)),
        };
        self.actions.contains(&kind(action)) && operation_fits && file_paths(action).all(inside)
    }
}

fn file_paths(action: &Action) -> impl Iterator<Item = &Path> {
    let (first, second) = match action {
        Action::Inspect { path }
        | Action::ReadFile { path }
        | Action::WriteFile { path }
        | Action::CreateDirectory { path }
        | Action::DeleteFile { path }
        | Action::ParseUntrustedContent { path } => (Some(path), None),
        Action::MoveFile {
            source,
            destination,
        } => (Some(source), Some(destination)),
        _ => (None, None),
    };
    first.into_iter().chain(second).map(PathBuf::as_path)
}

/// The two layers together (T02 §4.13): a call runs only when both allow
/// it; either denying denies it; otherwise either asking asks.
#[must_use]
pub const fn combine(warden: Effect, andromeda: Effect) -> Effect {
    match (warden, andromeda) {
        (Effect::Deny, _) | (_, Effect::Deny) => Effect::Deny,
        (Effect::Ask, _) | (_, Effect::Ask) => Effect::Ask,
        (Effect::Allow, Effect::Allow) => Effect::Allow,
    }
}

/// `tests/policy-mapping.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappingFile {
    pub schema: u32,
    /// The LISA version the mapping was checked against.
    pub lisa_version: String,
    pub category: Vec<CategoryRecord>,
    pub case: Vec<MappingCase>,
}

/// A `[[category]]` record, one per Warden category.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CategoryRecord {
    pub warden: String,
    pub actions: Vec<ActionKind>,
    #[serde(default)]
    pub operation: Option<String>,
    #[serde(default)]
    pub within: Option<Within>,
    pub risk: Vec<RiskLevel>,
}

impl From<&WardenMapping> for CategoryRecord {
    fn from(m: &WardenMapping) -> Self {
        Self {
            warden: m.warden.to_owned(),
            actions: m.actions.to_vec(),
            operation: m.operation.map(str::to_owned),
            within: m.within,
            risk: m.risk.to_vec(),
        }
    }
}

/// A `[[case]]`: one LISA tool call, what it becomes, and both layers' verdicts.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappingCase {
    pub id: String,
    pub warden: String,
    /// The LISA tool and its input; only the LISA-side test reads them.
    pub tool: String,
    pub input: serde_json::Value,
    pub context: CaseContext,
    pub actions: Vec<Action>,
    pub expect: Expectation,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseContext {
    pub origin: CaseOrigin,
    pub posture: PostureKind,
    pub mode: PermissionMode,
    pub tainted: bool,
    pub egress_control: EgressControl,
    /// The tool call's working directory (LISA's workspace root).
    pub cwd: PathBuf,
}

/// The session origins a LISA surface has (T11 §8: chat, task, routine, channel).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseOrigin {
    Interactive,
    Task,
    Channel,
    Heartbeat,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expectation {
    pub warden: Effect,
    pub andromeda: Effect,
    pub combined: Effect,
    /// Absent for an unrated decision (`risk: null`).
    #[serde(default)]
    pub risk: Option<RiskLevel>,
    /// The reason codes, compared as a set.
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingError(pub String);

impl fmt::Display for MappingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "policy-mapping: {}", self.0)
    }
}
impl std::error::Error for MappingError {}

/// The schema version this loader reads.
pub const MAPPING_SCHEMA: u32 = 1;

/// Parse the mapping file's text.
///
/// # Errors
/// Fails on TOML or field errors (unknown keys included), an action T01
/// rejects, another schema version, an empty LISA version, a repeated
/// category or case ID, or a reason code that §4.8 does not register or
/// that a case lists twice.
pub fn load(text: &str) -> Result<MappingFile, MappingError> {
    let file: MappingFile = toml::from_str(text).map_err(|e| MappingError(e.to_string()))?;
    let fail = |message: String| Err(MappingError(message));
    if file.schema != MAPPING_SCHEMA {
        return fail(format!("unsupported schema {}", file.schema));
    }
    if file.lisa_version.trim().is_empty() {
        return fail("lisa_version is empty".into());
    }
    let mut seen = BTreeSet::new();
    if let Some(c) = file.category.iter().find(|c| !seen.insert(&c.warden)) {
        return fail(format!("category {} appears twice", c.warden));
    }
    let mut seen = BTreeSet::new();
    for case in &file.case {
        if case.id.is_empty() || !seen.insert(&case.id) {
            return fail(format!("case id {:?} is empty or repeated", case.id));
        }
        let mut codes = BTreeSet::new();
        for code in &case.expect.reasons {
            if ReasonCode::from_code(code).is_none() || !codes.insert(code) {
                return fail(format!(
                    "case {}: reason {code} is unknown or repeated",
                    case.id
                ));
            }
        }
    }
    Ok(file)
}
