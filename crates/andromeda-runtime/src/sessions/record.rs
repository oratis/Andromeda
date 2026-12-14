//! The six records of a session log (T03 §4.3.2). Each line is
//! `{"v":1,"seq","ts","prev","rec":{"type":…}}`; every record struct rejects
//! unknown fields, and the log's owner check parses the whole line.

use std::path::PathBuf;

use andromeda_core::{
    Action, ApprovalId, CallId, CapabilityId, Decision, Envelope, Evidence, OutcomeStatus,
    PermissionMode, Principal, Resource, SessionId, SessionOrigin, TaintSource, Usage,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// How a `call` or `outcome` record was written (T03 §4.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordDurability {
    Sync,
    Batched,
}

/// One charge of a decision: the call counts, against the session (`grant:
/// null`) or a grant. Resource usage lives in the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChargeRec {
    pub grant: Option<CapabilityId>,
    pub usage: Usage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenedRec {
    pub session: SessionId,
    pub origin: SessionOrigin,
    pub requested_mode: Option<PermissionMode>,
    pub parent: Option<SessionId>,
    pub created_by: Principal,
    pub client_ref: Option<String>,
    pub rules_digest: String,
    pub inherited_taint: Vec<TaintSource>,
    /// The `dropped` count of the taint inherited from a predecessor
    /// (omitted when 0).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub inherited_dropped: u64,
    /// The Web session that closed last under the same `client_ref`, whose
    /// taint this session continues (T03 §4.8; omitted when none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor: Option<SessionId>,
    pub envelope: Envelope,
    pub audit_seq: u64,
    /// The key of the session's filter of calls that left its window (T03
    /// §4.7.2), 32 hex characters, random at creation. Only the kernel's
    /// log holds it, so a harness cannot choose call IDs that collide in
    /// the filter. Absent from logs written before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_key: Option<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if signature
fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// What the executor runs for an allowed call with an `Execute` action
/// (T06 §4.12.3): the allowed action itself, not the harness's later copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedExec {
    pub action: Action,
    /// T02 `egress_hosts` at decision time (an `allowlist` execution only).
    pub egress_hosts: Vec<String>,
    /// Paths of the `Approval` and `Operator` file grants the call used.
    pub granted_personal: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallRec {
    pub tool: String,
    pub request_digest: String,
    pub input_digest: String,
    pub durability: RecordDurability,
    pub charges: Vec<ChargeRec>,
    /// What the approval confirmed for the session (T02 §9 item 12): keys
    /// of origin, action kind and target.
    pub newly_confirmed: Vec<andromeda_policy::ConfirmKey>,
    /// The full T01 decision, with its `audit_seq`.
    pub decision: Decision,
    /// Set for an allowed call with an `Execute` action.
    pub execute: Option<AuthorizedExec>,
    /// The approval that allowed this call (T01 keeps it out of the
    /// decision): marked used after this record, or at the next start
    /// (T03-16).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_approval: Option<ApprovalId>,
    /// What that approval gave for the rest of the session (`scope =
    /// session`, F04 §3.3): its `offered_grants`, signed and added to the
    /// envelope after this record (§4.9.2 step ⑨).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_grants: Vec<Resource>,
}

/// The executor started an allowed call's `Execute` (`consume_execute`):
/// at most once per call. It has no audit record of its own; the executor
/// writes `exec.started`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutedRec {
    pub call: CallId,
    pub exec: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeRec {
    pub call: CallId,
    pub status: OutcomeStatus,
    /// Whether the call had been allowed; an outcome for anything else is
    /// stored as evidence that the harness ran it anyway.
    pub authorized: bool,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub exec: Option<String>,
    pub exit_code: Option<i32>,
    pub output_bytes: Option<u64>,
    pub output_digest: Option<String>,
    pub evidence: Vec<Evidence>,
    pub error: Option<String>,
    pub audit_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintedRec {
    pub sources: Vec<TaintSource>,
    pub via_child: Option<SessionId>,
    /// Late taint of a closed predecessor, passed on to the session that
    /// continues its `client_ref` (T03 §4.8; omitted when none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_predecessor: Option<SessionId>,
    pub dropped_total: u64,
    pub audit_seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResignReason {
    Generation,
    Posture,
    ApprovalGrants,
}

/// Grant usage that moves to the re-issued grant for the same resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageCarry {
    pub from: CapabilityId,
    pub to: CapabilityId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResignedRec {
    pub reason: ResignReason,
    pub envelope: Envelope,
    pub usage_carry: Vec<UsageCarry>,
    /// The rule ids whose confirmations stay (T02 `kept_confirm_rules`):
    /// a `[[confirm]]` rule changed by the new generation loses them.
    pub kept_rules: Vec<String>,
    pub audit_seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    Harness,
    Operator,
    Expired,
    ParentClosed,
    ResignFailed,
    /// A subagent session without a record for
    /// `[sessions] subagent_idle_close_seconds` (T03 §4.5).
    Idle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosedRec {
    pub reason: CloseReason,
    pub by: Principal,
    pub message: Option<String>,
    pub cascade: Vec<SessionId>,
    pub audit_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionRec {
    Opened(Box<OpenedRec>),
    Call(Box<CallRec>),
    Outcome(Box<OutcomeRec>),
    Tainted(TaintedRec),
    Resigned(Box<ResignedRec>),
    Closed(ClosedRec),
    Executed(ExecutedRec),
}

impl SessionRec {
    /// The audit record written with this one (T03 §4.9.1 drops session
    /// records whose audit record never reached the disk); 0 for `executed`,
    /// which has none.
    #[must_use]
    pub fn audit_seq(&self) -> u64 {
        match self {
            Self::Executed(_) => 0,
            Self::Opened(r) => r.audit_seq,
            Self::Call(r) => r.decision.audit_seq,
            Self::Outcome(r) => r.audit_seq,
            Self::Tainted(r) => r.audit_seq,
            Self::Resigned(r) => r.audit_seq,
            Self::Closed(r) => r.audit_seq,
        }
    }

    /// The same record carrying `seq` as its audit record's sequence.
    #[must_use]
    pub fn with_audit_seq(mut self, seq: u64) -> Self {
        match &mut self {
            Self::Opened(r) => r.audit_seq = seq,
            Self::Call(r) => r.decision.audit_seq = seq,
            Self::Outcome(r) => r.audit_seq = seq,
            Self::Tainted(r) => r.audit_seq = seq,
            Self::Resigned(r) => r.audit_seq = seq,
            Self::Closed(r) => r.audit_seq = seq,
            Self::Executed(_) => {}
        }
        self
    }
}

/// One line of `events.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionLine {
    pub v: u8,
    pub seq: u64,
    pub ts: DateTime<Utc>,
    pub prev: String,
    pub rec: SessionRec,
}

/// The owner check of a session log line.
#[must_use]
pub fn valid_line(line: &[u8]) -> bool {
    serde_json::from_slice::<SessionLine>(line).is_ok_and(|l| l.v == 1 && l.seq > 0)
}
