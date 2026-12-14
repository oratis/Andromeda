//! LISA Warden categories mapped to Andromeda actions and risks (T02 §4.13),
//! and the loader for the shared test file `tests/policy-mapping.toml`.
//!
//! The eleven categories are LISA's (`src/warden/types.ts`), checked by
//! Track C against `classify.ts` at the pinned commit. A category admits
//! the actions T11's gate translates its tools into (T11 §4.6), which is
//! not always the action Warden had in mind: `task` (exec) becomes
//! `Reason`, the spawning read tools become `Execute`. An MCP tool of
//! category C becomes `ExternalCall{service: "mcp.<server>", operation: C}`
//! (T11 §4.6), so a category that admits `ExternalCall` admits only its own
//! name as the operation. The loader takes text; reading the file is the
//! caller's job.

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

use andromeda_core::{Action, Effect, EgressControl, PermissionMode, PostureKind, RiskLevel};
use serde::Deserialize;

use crate::evaluate::kind;
use crate::reason::ReasonCode;
use crate::rules::schema::ActionKind;

/// One row of the T02 §4.13 table. Its default verdict is not part of the
/// row: it is what `evaluate` decides under the factory rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WardenMapping {
    /// The Warden category name.
    pub warden: &'static str,
    /// The action kinds a call of this category may become.
    pub actions: &'static [ActionKind],
    /// For a category that admits `ExternalCall`: the operation it must
    /// name, the category's own name.
    pub operation: Option<&'static str>,
    /// The risk levels of those action kinds (T01 `minimum_risk`), lowest first.
    pub risk: &'static [RiskLevel],
}

use ActionKind as K;
use RiskLevel as R;

static WARDEN_MAPPING: [WardenMapping; 11] = [
    external(
        "read",
        &[
            K::Reason,
            K::Inspect,
            K::ReadFile,
            K::Execute,
            K::NetworkRequest,
            K::ExternalCall,
        ],
        &[
            R::L0Reasoning,
            R::L1Sandboxed,
            R::L2StrongIsolation,
            R::L3ExternalSideEffect,
        ],
    ),
    row(
        "self",
        &[K::Reason, K::NetworkRequest],
        &[R::L0Reasoning, R::L3ExternalSideEffect],
    ),
    row("draft", &[K::Reason], &[R::L0Reasoning]),
    // `Reason` and `Execute` are T11's translation of Andromeda's own MCP
    // tools (`mcp__andromeda__*`), which Warden counts as `write`.
    external(
        "write",
        &[
            K::Reason,
            K::WriteFile,
            K::CreateDirectory,
            K::MoveFile,
            K::Execute,
            K::ExternalCall,
        ],
        &[
            R::L0Reasoning,
            R::L1Sandboxed,
            R::L2StrongIsolation,
            R::L3ExternalSideEffect,
        ],
    ),
    // `WriteFile` and `MoveFile`: a patch that deletes is `delete` as a
    // whole, though it may also add or move files.
    external(
        "delete",
        &[K::WriteFile, K::MoveFile, K::DeleteFile, K::ExternalCall],
        &[R::L1Sandboxed, R::L3ExternalSideEffect],
    ),
    row(
        "exec",
        &[K::Reason, K::Execute],
        &[R::L0Reasoning, R::L2StrongIsolation],
    ),
    row("network", &[K::NetworkRequest], &[R::L3ExternalSideEffect]),
    external("send", &[K::ExternalCall], &[R::L3ExternalSideEffect]),
    external("publish", &[K::ExternalCall], &[R::L3ExternalSideEffect]),
    external("purchase", &[K::ExternalCall], &[R::L3ExternalSideEffect]),
    external("credential", &[K::ExternalCall], &[R::L3ExternalSideEffect]),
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
        risk,
    }
}

/// A category whose `ExternalCall` names the category as its operation.
const fn external(
    warden: &'static str,
    actions: &'static [ActionKind],
    risk: &'static [RiskLevel],
) -> WardenMapping {
    WardenMapping {
        operation: Some(warden),
        ..row(warden, actions, risk)
    }
}

/// The Warden category table, in T02 §4.13 order. The gate (T11) and the
/// conformance tests take the category names from here.
#[must_use]
pub fn warden_mapping() -> &'static [WardenMapping] {
    &WARDEN_MAPPING
}

impl WardenMapping {
    /// Whether `action` is one a call of this category may become: one of
    /// its kinds and, for an `ExternalCall`, its operation.
    #[must_use]
    pub fn admits(&self, action: &Action) -> bool {
        let operation_fits = match action {
            Action::ExternalCall { operation, .. } => self.operation == Some(operation.as_str()),
            _ => true,
        };
        self.actions.contains(&kind(action)) && operation_fits
    }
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
    pub risk: Vec<RiskLevel>,
}

impl From<&WardenMapping> for CategoryRecord {
    fn from(m: &WardenMapping) -> Self {
        Self {
            warden: m.warden.to_owned(),
            actions: m.actions.to_vec(),
            operation: m.operation.map(str::to_owned),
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
    /// Set when the gate does not translate `tool` and `input` into
    /// `actions` yet: why, and whose work closes the gap. `actions` is the
    /// translation the design gives (T11 §4.6), and Andromeda's verdict is
    /// checked against it.
    #[serde(default)]
    pub pending: Option<String>,
    /// LISA-side context only (T11-14's runner, `integrations/lisa/
    /// conformance/run.mjs`): the task envelope LISA's Warden session runs
    /// under (its `TaskEnvelope`: categories, tools, targets). Andromeda's
    /// verdict does not read it.
    #[serde(default)]
    pub warden_envelope: Option<serde_json::Value>,
    /// LISA-side context only: the URL already appeared in the conversation
    /// (Warden's `isKnownUrl`). Andromeda's verdict does not read it.
    #[serde(default)]
    pub known_url: bool,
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
/// category or case ID, an empty `pending`, or a reason code that §4.8
/// does not register or that a case lists twice.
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
        if case
            .pending
            .as_deref()
            .is_some_and(|why| why.trim().is_empty())
        {
            return fail(format!("case {}: pending says nothing", case.id));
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
