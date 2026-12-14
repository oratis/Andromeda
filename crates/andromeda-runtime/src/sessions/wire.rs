//! The wire of the session endpoints (T03 §4.8, T03-10): request
//! bodies and queries as they arrive, the responses as they leave, and the
//! error mapping of §4.7.3. `andromedad` (T04) mounts handlers that parse
//! with these types, call [`SessionService`](super::SessionService) and
//! answer with these shapes. The goldens lock every one of them byte for
//! byte: `tests/golden/session_endpoints.ndjson` (each response from a real
//! run, driven by handwritten requests) and `tests/golden/session_errors.ndjson`
//! (each error's status and body), checked in `tests/session_service.rs`.
//!
//! Every request type rejects unknown fields (00 §4.1), at every level:
//! a nested object whose core type is lenient (v1 `Evidence`) has a strict
//! type of its own here. Times the caller cannot set (a taint source's
//! `at`) are not fields at all, so sending them is an unknown field.
//! [`parse`] answers a body that does not parse with 400 `bad_request`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use andromeda_core::{
    CallId, Evidence, GenerationId, OutcomeStatus, PermissionMode, SessionId, SessionOrigin,
    TaintKind,
};
use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::claims::{ClaimMatch, ClaimRequest};
use super::record::CloseReason;
use super::service::{
    CloseAck, CreateSession, FullView, OutcomeCall, OutcomeReport, SessionError, SessionView,
    StoreError, TaintInput,
};
use andromeda_core::Principal;

/// A request body as the handlers read it: anything that does not parse
/// (invalid JSON, a missing or unknown field at any level, an invalid ID)
/// is 400 `bad_request` (T03 §4.7.3).
///
/// # Errors
/// The 400 of a body that does not parse into `T`.
pub fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, WireError> {
    serde_json::from_slice(body)
        .map_err(|e| WireError::from(&SessionError::BadRequest(e.to_string())))
}

/// `GET /v2/sessions/{id}?calls=<n>`: 20 by default, at most 200.
pub const DEFAULT_CALLS: usize = 20;
pub const MAX_CALLS: usize = 200;

/// `POST /v2/sessions`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBody {
    pub origin: SessionOrigin,
    #[serde(default)]
    pub requested_mode: Option<PermissionMode>,
    #[serde(default)]
    pub client_ref: Option<String>,
}

impl From<CreateBody> for CreateSession {
    fn from(b: CreateBody) -> Self {
        Self {
            origin: b.origin,
            requested_mode: b.requested_mode,
            client_ref: b.client_ref,
        }
    }
}

/// The query of `GET /v2/sessions/{id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionQuery {
    #[serde(default)]
    pub calls: Option<usize>,
}

impl SessionQuery {
    /// How many recent calls to show: clamped, never an error.
    #[must_use]
    pub fn calls(&self) -> usize {
        self.calls.unwrap_or(DEFAULT_CALLS).min(MAX_CALLS)
    }
}

/// `POST /v2/sessions/{id}/outcomes`: exactly one of `call` and `match`
/// (the gate's `PostToolUse` hook sends `match`, T11 §4.5.4).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeBody {
    #[serde(default)]
    pub call: Option<CallId>,
    #[serde(default, rename = "match")]
    pub matched: Option<ToolMatchBody>,
    pub status: OutcomeStatus,
    #[serde(default)]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub exec: Option<String>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub output_bytes: Option<u64>,
    #[serde(default)]
    pub output_digest: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub evidence: Vec<EvidenceBody>,
}

/// An outcome's `match`, and the MCP server's claim: the hook's tool name
/// and its digest of the tool input.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolMatchBody {
    pub tool: String,
    pub input_digest: String,
}

/// One item of an outcome's `evidence`: the fields of v1 `Evidence`, but
/// strict. The core type takes unknown fields and is T01's to change.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceBody {
    pub kind: String,
    pub summary: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
}

impl From<EvidenceBody> for Evidence {
    fn from(b: EvidenceBody) -> Self {
        Self {
            kind: b.kind,
            summary: b.summary,
            attributes: b.attributes,
        }
    }
}

/// 400 unless exactly one of `call` and `match` is given.
impl TryFrom<OutcomeBody> for OutcomeReport {
    type Error = WireError;

    fn try_from(b: OutcomeBody) -> Result<Self, WireError> {
        let call = match (b.call, b.matched) {
            (Some(call), None) => OutcomeCall::Id(call),
            (None, Some(m)) => OutcomeCall::Match {
                tool: m.tool,
                input_digest: m.input_digest,
            },
            _ => {
                return Err(WireError::from(&SessionError::BadRequest(
                    "exactly one of call and match".into(),
                )));
            }
        };
        Ok(Self {
            call,
            status: b.status,
            started_at: b.started_at,
            finished_at: b.finished_at,
            exec: b.exec,
            exit_code: b.exit_code,
            output_bytes: b.output_bytes,
            output_digest: b.output_digest,
            evidence: b.evidence.into_iter().map(Evidence::from).collect(),
            error: b.error,
        })
    }
}

/// `POST /v2/sessions/claim` (T03 §4.8, T11 §4.5.4 and §12 item 18).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimBody {
    #[serde(rename = "match")]
    pub matched: ClaimMatchBody,
    #[serde(default)]
    pub session: Option<SessionId>,
    #[serde(default)]
    pub lisa_session_hint: Option<String>,
}

/// A claim's `match`: `{tool, input_digest}` (the MCP server) or
/// `{exec: {argv, cwd}}` (the shim), never both.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimMatchBody {
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub input_digest: Option<String>,
    #[serde(default)]
    pub exec: Option<ExecMatchBody>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecMatchBody {
    pub argv: Vec<String>,
    pub cwd: PathBuf,
}

/// 400 unless `match` is exactly one of its two forms.
impl TryFrom<ClaimBody> for ClaimRequest {
    type Error = WireError;

    fn try_from(b: ClaimBody) -> Result<Self, WireError> {
        let m = b.matched;
        let matched = match (m.tool, m.input_digest, m.exec) {
            (Some(tool), Some(input_digest), None) => ClaimMatch::Tool { tool, input_digest },
            (None, None, Some(e)) => ClaimMatch::Exec {
                argv: e.argv,
                cwd: e.cwd,
            },
            _ => {
                return Err(WireError::from(&SessionError::BadRequest(
                    "match: {tool, input_digest} or {exec: {argv, cwd}}".into(),
                )));
            }
        };
        Ok(Self {
            matched,
            session: b.session,
            lisa_session_hint: b.lisa_session_hint,
        })
    }
}

/// `GET /v2/sessions` (T03 §10 item 4): `{"sessions": […]}`, the open
/// sessions oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionList {
    pub sessions: Vec<SessionListEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionListEntry {
    pub id: SessionId,
    pub origin: SessionOrigin,
    pub created_at: DateTime<Utc>,
    pub mode: PermissionMode,
    pub tainted: bool,
    pub parent: Option<SessionId>,
    /// The generation of its envelope.
    pub generation: GenerationId,
    pub expires_at: DateTime<Utc>,
}

impl From<&FullView> for SessionListEntry {
    fn from(v: &FullView) -> Self {
        Self {
            id: v.id,
            origin: v.origin.clone(),
            created_at: v.created_at,
            mode: v.mode,
            tainted: !v.taint.sources.is_empty() || v.taint.dropped != 0,
            parent: v.parent,
            generation: v.envelope.generation,
            expires_at: v.expires_at,
        }
    }
}

/// One source of `POST /v2/sessions/{id}/taint`; `at` is the kernel's.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintSourceBody {
    pub kind: TaintKind,
    pub reference: String,
    #[serde(default)]
    pub call: Option<CallId>,
}

/// `POST /v2/sessions/{id}/taint`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintBody {
    pub sources: Vec<TaintSourceBody>,
}

impl From<TaintBody> for Vec<TaintInput> {
    fn from(b: TaintBody) -> Self {
        b.sources
            .into_iter()
            .map(|s| TaintInput {
                kind: s.kind,
                reference: s.reference,
                call: s.call,
            })
            .collect()
    }
}

/// `POST /v2/sessions/{id}/close`; an empty body is `{}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloseBody {
    #[serde(default)]
    pub message: Option<String>,
}

/// `POST /v2/sessions` (201 new, 200 found by `client_ref`) and
/// `GET /v2/sessions/{id}`: `{"session": …}`. A session closed as corrupt
/// is only its id (T03 §4.3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionResponse<'a> {
    pub session: SessionBody<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum SessionBody<'a> {
    Full(&'a FullView),
    Corrupt { id: SessionId, state: &'static str },
}

impl<'a> From<&'a SessionView> for SessionResponse<'a> {
    fn from(view: &'a SessionView) -> Self {
        Self {
            session: match view {
                SessionView::Full(v) => SessionBody::Full(v),
                SessionView::Corrupt { id } => SessionBody::Corrupt {
                    id: *id,
                    state: "corrupt",
                },
            },
        }
    }
}

/// `POST /v2/sessions/{id}/close`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CloseResponse {
    pub session: SessionId,
    pub state: &'static str,
    pub closed_at: DateTime<Utc>,
    pub closed_by: Principal,
    pub reason: CloseReason,
    pub cascade: Vec<SessionId>,
    /// `null` when the session was already closed (idempotent).
    pub audit_seq: Option<u64>,
}

impl From<CloseAck> for CloseResponse {
    fn from(a: CloseAck) -> Self {
        Self {
            session: a.session,
            state: "closed",
            closed_at: a.closed_at,
            closed_by: a.closed_by,
            reason: a.reason,
            cascade: a.cascade,
            audit_seq: a.audit_seq,
        }
    }
}

/// An error as the wire carries it (00 §4.4):
/// `{"error": <code>, "message": …, "details": {…}}`, `details` omitted
/// when empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub details: Option<Value>,
}

impl WireError {
    #[must_use]
    pub fn body(&self) -> Value {
        let mut body = json!({"error": self.code, "message": self.message});
        if let Some(d) = &self.details {
            body["details"] = d.clone();
        }
        body
    }

    fn new(status: u16, code: &'static str, message: String, details: Option<Value>) -> Self {
        Self {
            status,
            code,
            message,
            details,
        }
    }
}

/// T03 §4.7.3.
impl From<&SessionError> for WireError {
    fn from(e: &SessionError) -> Self {
        let m = e.to_string();
        let reason = |r: &str| Some(json!({"reason": r}));
        match e {
            SessionError::BadRequest(_) => Self::new(400, "bad_request", m, None),
            SessionError::Forbidden => Self::new(403, "forbidden", m, None),
            SessionError::NotFound(_) => Self::new(404, "not_found", m, reason("session")),
            SessionError::CallNotFound(_) => Self::new(404, "not_found", m, reason("call")),
            SessionError::NoMatch => Self::new(404, "not_found", m, reason("no_match")),
            // One reason, whether closed or never seen: telling the two
            // apart would say whether someone else's session exists.
            SessionError::ParentUnavailable(_) => {
                Self::new(404, "not_found", m, reason("parent_unavailable"))
            }
            SessionError::CallConflict(_) => {
                Self::new(409, "already_exists", m, reason("call_conflict"))
            }
            SessionError::OutcomeConflict(_) => {
                Self::new(409, "already_exists", m, reason("outcome_conflict"))
            }
            SessionError::ClientRefInUse(_) => {
                Self::new(409, "already_exists", m, reason("client_ref_in_use"))
            }
            SessionError::NoTemplate => Self::new(422, "posture_violation", m, None),
            SessionError::OverBudget(_) => Self::new(
                429,
                "budget_exhausted",
                m,
                Some(json!({"dimension": "session"})),
            ),
            SessionError::ParentBudget(_) => Self::new(
                429,
                "budget_exhausted",
                m,
                Some(json!({"dimension": "parent_budget"})),
            ),
            // Counts, not budgets: 00 §4.4 `limit_exceeded`.
            SessionError::TooManySessions(max) => Self::new(
                429,
                "limit_exceeded",
                m,
                Some(json!({"dimension": "sessions", "limit": max})),
            ),
            SessionError::TooDeep => Self::new(
                429,
                "limit_exceeded",
                m,
                Some(json!({"dimension": "subagent_depth"})),
            ),
            // A confirmation that cannot be recorded cannot be asked for:
            // storage, as far as the caller is concerned.
            SessionError::Approval(_) => Self::new(
                503,
                "storage_unavailable",
                "the approval broker did not take the request".into(),
                reason("approval_broker"),
            ),
            SessionError::Store(s) => Self::new(
                503,
                "storage_unavailable",
                "the state volume cannot take this record now".into(),
                reason(match s {
                    StoreError::Writer(_) => "writer",
                    StoreError::Session(_) => "session_log",
                    StoreError::Usage(_) => "ledger",
                    StoreError::Audit(_) => "audit",
                }),
            ),
            // The issuer's text is the kernel's, not the caller's business.
            SessionError::Issue(_) => Self::new(
                500,
                "internal_error",
                "the envelope could not be issued".into(),
                None,
            ),
        }
    }
}
