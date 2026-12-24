//! The session service (T03 §4.7.2, T03-7): create, get, taint and close,
//! with the subagent budget allocations of Q14 (b) and upward taint
//! propagation; authorize with idempotent replay and approvals, outcomes,
//! the model and execution reservations, and the executor's call lookups.
//!
//! Every open session has a lock of its own, held while its state changes
//! and across the write of its records; the map of open sessions is only
//! locked briefly and never across an await. A writer failure leaves memory
//! ahead of the disk, so a session loaded at an earlier writer epoch is
//! read again from its log before use (T03 §4.9.2).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use andromeda_core::{
    Action, ApprovalId, Budget, CallId, CallRequest, CapabilityId, Decision, Effect, Envelope,
    EnvelopeId, Evidence, ExecConstraints, GenerationId, GrantSource, NetworkNeed, OutcomeStatus,
    PermissionMode, Principal, ProviderId, Resource, RiskLevel, SessionId, SessionOrigin,
    TaintKind, TaintSource, TaintState, Usage, describe,
};
use andromeda_policy::{
    ApprovalFacts, ApprovalStatus, EvalContext, IsolationFacts, ReasonCode, Verdict, egress_hosts,
    evaluate, evaluate_model_call,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::sync::{Mutex, OwnedMutexGuard};

use super::claims::{ClaimMatch, ClaimRequest, ClaimTable, Claimed, Pick};
use super::ports::{
    ApprovalRequest, CallDetails, ContextSnapshot, IssueError, IssueRequest, ParentUsage,
    PortFuture, Ports, Requested,
};
use super::record::{
    AuthorizedExec, CallRec, ChargeRec, CloseReason, ClosedRec, ExecutedRec, OpenedRec, OutcomeRec,
    RecordDurability, ResignReason, ResignedRec, SessionLine, SessionRec, TaintedRec,
};
use super::state::{CallEntry, ClosedInfo, RECENT_CALLS, SessionState, merge_taint};
use super::store::{
    ClosedTimes, IndexEntry, RefLink, SessionDirs, SessionStoreError, SessionSummary, log_id, op,
    op_after_audit,
};
use crate::audit::{AuditError, AuditEvent, AuditLog};
use crate::usage::{
    AllocatedFrom, Allocation, Reservation, SettledBy, Source, UsageError, UsageStore, UsageTicket,
};
use crate::writer::{Durability, Txn, Writer, WriterError};

/// `[sessions]` and T04 `limits` settings the service uses.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// T04 `limits.max_sessions`.
    pub max_sessions: usize,
    /// `[sessions] call_approval_ttl_seconds`.
    pub call_approval_ttl_seconds: u64,
    /// `[sessions] subagent_idle_close_seconds`: a subagent session with no
    /// record for this long is closed and its share given back (T03 §4.5);
    /// zero turns it off.
    pub subagent_idle_close_seconds: u64,
    /// `[sessions] idle_evict_seconds`: a session with no record for this
    /// long leaves memory (checkpoint written, log released).
    pub idle_evict_seconds: u64,
    /// `[sessions] retain_closed_days` and `retain_closed_max_bytes`.
    pub retain_closed_days: u32,
    pub retain_closed_max_bytes: u64,
    /// `[usage] raw_retain_days` and `aggregate_retain_days`.
    pub raw_retain_days: u32,
    pub aggregate_retain_days: u32,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            max_sessions: 64,
            call_approval_ttl_seconds: 900,
            subagent_idle_close_seconds: 900,
            idle_evict_seconds: 600,
            retain_closed_days: 7,
            retain_closed_max_bytes: 512 * 1024 * 1024,
            raw_retain_days: 14,
            aggregate_retain_days: 400,
        }
    }
}

/// Storage failures: HTTP 503 `storage_unavailable` (T03 §4.7.3).
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Writer(#[from] WriterError),
    #[error(transparent)]
    Session(#[from] SessionStoreError),
    #[error(transparent)]
    Usage(#[from] UsageError),
    #[error(transparent)]
    Audit(#[from] AuditError),
}

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("session {0} not found")]
    NotFound(SessionId),
    #[error("forbidden")]
    Forbidden,
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("open session limit {0} reached")]
    TooManySessions(usize),
    #[error("subagent depth exceeds the policy ceiling")]
    TooDeep,
    #[error("parent session {0} is closed or not found")]
    ParentUnavailable(SessionId),
    /// The parent no longer has the share its child would take (Q14 (b)).
    #[error("parent session {0} cannot lend this budget now")]
    ParentBudget(SessionId),
    #[error("no envelope template for this origin and posture")]
    NoTemplate,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("envelope issuer: {0}")]
    Issue(String),
    #[error("call {0} not found in this session")]
    CallNotFound(CallId),
    #[error("call {0} was already allowed with different content")]
    CallConflict(CallId),
    #[error("outcome for call {0} already recorded with different content")]
    OutcomeConflict(CallId),
    #[error("approval broker: {0}")]
    Approval(String),
    /// The open session with this `client_ref` has another origin or mode:
    /// 409 `already_exists` (T03 §4.8).
    #[error("client_ref {0} belongs to an open session with another origin or mode")]
    ClientRefInUse(String),
    /// A reservation would take the session (or the grant it charges) past
    /// its budget: 429 `budget_exhausted`, `dimension = "session"`.
    #[error("session {0} has no budget left for this reservation")]
    OverBudget(SessionId),
    /// An outcome or a claim by `match` that matches no call: 404
    /// `not_found`, `details.reason = "no_match"` (T03 §4.8).
    #[error("no call matches")]
    NoMatch,
}

impl From<WriterError> for SessionError {
    fn from(e: WriterError) -> Self {
        Self::Store(e.into())
    }
}

impl From<SessionStoreError> for SessionError {
    fn from(e: SessionStoreError) -> Self {
        Self::Store(e.into())
    }
}

impl From<UsageError> for SessionError {
    fn from(e: UsageError) -> Self {
        Self::Store(e.into())
    }
}

impl From<AuditError> for SessionError {
    fn from(e: AuditError) -> Self {
        Self::Store(e.into())
    }
}

/// `POST /v2/sessions` (T03 §4.8).
#[derive(Debug, Clone)]
pub struct CreateSession {
    pub origin: SessionOrigin,
    pub requested_mode: Option<PermissionMode>,
    pub client_ref: Option<String>,
}

/// How long past an execution's own wall-time limit a missing outcome
/// still counts as work in flight for the idle close.
pub const EXEC_OUTCOME_GRACE_SECONDS: i64 = 60;

/// The `message` of the `approval_stale` reason when only an
/// `approval_grants` re-issue (another approval's grants for the session),
/// not the call, made the approval stale (T03 §4.9.2, F04 §5.1).
///
/// It is stable: `gate pre` (T11) matches it exactly, so that such a
/// re-stage does not count against its budget. Changing it is a contract
/// change.
pub const GRANTS_CHANGED: &str = "another approval in this session changed the session's grants";

/// [`SessionService::judge_change`]'s answer.
#[derive(Debug, Clone)]
pub struct ChangeJudgement {
    pub verdict: Verdict,
    /// The proposing session is tainted (T02 §4.10 rows 4 and 7).
    pub tainted: bool,
    /// What tainted it, for the person asked (F04 §5.1 `taint_sources`).
    pub taint_sources: Vec<TaintSource>,
}

/// What `maintain` did (T03 §4.9.4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MaintainReport {
    /// Closed because their envelope expired (step 1, with descendants).
    pub expired: Vec<SessionId>,
    /// Idle subagents (step 1a).
    pub idle_closed: Vec<SessionId>,
    /// Closes finished after an earlier failure (step 2).
    pub finished: Vec<SessionId>,
    /// Closed sessions deleted by retention (step 3).
    pub deleted_closed: Vec<SessionId>,
    pub audit_segments_pruned: usize,
    pub ledger_files_folded: usize,
    /// Sessions that left memory (step 5).
    pub evicted: Vec<SessionId>,
    /// Steps (or sessions within a step) that failed; every other step and
    /// session still ran.
    pub failed: Vec<MaintainFailure>,
}

/// One failure during `maintain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MaintainFailure {
    /// `expire`, `idle_close`, `finish`, `evict`, `retention`,
    /// `audit_prune` or `ledger_compact`.
    pub step: &'static str,
    pub session: Option<SessionId>,
    pub error: String,
}

impl MaintainReport {
    fn fail(
        &mut self,
        step: &'static str,
        session: Option<SessionId>,
        error: &dyn std::fmt::Display,
    ) {
        self.failed.push(MaintainFailure {
            step,
            session,
            error: error.to_string(),
        });
    }
}

/// What `POST /v2/sessions` answered: a new session (201) or the open
/// session that already has this `client_ref` (200).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Created {
    pub view: SessionView,
    pub new: bool,
}

/// One taint source as the harness reports it; the kernel adds the time.
#[derive(Debug, Clone)]
pub struct TaintInput {
    pub kind: TaintKind,
    pub reference: String,
    pub call: Option<CallId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaintView {
    pub sources: Vec<TaintSource>,
    pub dropped: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecentCallView {
    pub call: CallId,
    pub at: DateTime<Utc>,
    pub tool: String,
    pub effect: Effect,
    pub risk: Option<RiskLevel>,
    pub approval: Option<andromeda_core::ApprovalId>,
    pub audit_seq: u64,
    pub outcome: Option<OutcomeStatus>,
}

impl RecentCallView {
    /// What `GET` shows of a call's entry.
    #[must_use]
    pub fn of(entry: &CallEntry) -> Self {
        Self {
            call: entry.decision.call,
            at: entry.at,
            tool: entry.tool.clone(),
            effect: entry.decision.effect,
            risk: entry.decision.risk,
            approval: entry.decision.approval,
            audit_seq: entry.decision.audit_seq,
            outcome: entry.outcome.as_ref().map(|o| o.status),
        }
    }
}

/// A session as `GET /v2/sessions/{id}` shows it (T03 §4.8; the wire DTO
/// and its golden are T03-10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FullView {
    pub id: SessionId,
    pub state: &'static str,
    pub created_by: Principal,
    pub origin: SessionOrigin,
    pub parent: Option<SessionId>,
    pub children: Vec<SessionId>,
    pub client_ref: Option<String>,
    /// The closed Web session this one continues (T03 §4.8).
    pub predecessor: Option<SessionId>,
    /// For a closed Web session: the session that continues it, while
    /// its reference's link names this one.
    pub successor: Option<SessionId>,
    pub mode: PermissionMode,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub closed: Option<ClosedInfo>,
    /// The envelope's generation and posture digest are the current ones.
    pub envelope_current: bool,
    pub envelope: Envelope,
    pub taint: TaintView,
    /// Call counts plus ledger usage, with what open children hold.
    pub usage: Usage,
    pub budget: Budget,
    pub calls_total: u64,
    pub recent_calls: Vec<RecentCallView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionView {
    Full(Box<FullView>),
    /// Closed because its log or envelope failed a check (T03 §4.3.4):
    /// only the id is known.
    Corrupt {
        id: SessionId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaintAck {
    pub session: SessionId,
    pub tainted: bool,
    pub sources: usize,
    pub dropped: u64,
    pub propagated_to: Vec<SessionId>,
    pub audit_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CloseAck {
    pub session: SessionId,
    pub closed_at: DateTime<Utc>,
    pub closed_by: Principal,
    pub reason: CloseReason,
    pub cascade: Vec<SessionId>,
    /// Absent when the session was already closed.
    pub audit_seq: Option<u64>,
}

/// The call an outcome is for (T03 §4.8): named, or matched by the hook's
/// tool and input digest (the `PostToolUse` hook never sees the `call` its
/// `PreToolUse` sent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutcomeCall {
    Id(CallId),
    /// The oldest allowed call with this tool and input digest that has no
    /// outcome yet, among the calls in memory.
    Match {
        tool: String,
        input_digest: String,
    },
}

/// One open session in `GET /v2/sessions` (T03 §10 item 4), in this
/// field order on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListedSession {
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

/// `POST /v2/sessions/{id}/outcomes` (T03 §4.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomeReport {
    pub call: OutcomeCall,
    pub status: OutcomeStatus,
    pub started_at: Option<DateTime<Utc>>,
    pub finished_at: Option<DateTime<Utc>>,
    pub exec: Option<String>,
    pub exit_code: Option<i32>,
    pub output_bytes: Option<u64>,
    pub output_digest: Option<String>,
    pub evidence: Vec<Evidence>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OutcomeAck {
    pub call: CallId,
    pub recorded: bool,
    pub authorized: bool,
    pub audit_seq: u64,
}

/// `model_call` (T05): an allowed request comes with its ledger ticket.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // returned once per request, never stored
pub enum ModelCallGrant {
    Allowed {
        verdict: Box<Verdict>,
        ticket: UsageTicket,
    },
    Denied(Box<Verdict>),
}

/// An allowed `Execute` as the executor needs it (T06 §4.12.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedCall {
    pub action: Action,
    pub constraints: ExecConstraints,
    pub decided_at: DateTime<Utc>,
    /// The session is open and its envelope valid now.
    pub envelope_valid: bool,
    pub generation: GenerationId,
    pub posture_digest: String,
    pub consumed_by: Option<String>,
    pub granted_personal: Vec<PathBuf>,
    pub egress_hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecLookup {
    NotFound,
    NotAllowed,
    NoExecute,
    Found(Box<AuthorizedCall>),
}

/// `sha256_hex("andromeda.call.v2\n" + canonical_json(CallRequest))`, the
/// key of idempotent replay (T03 §4.3.2).
///
/// # Panics
/// Never: a call request always serializes to JSON.
#[must_use]
pub fn request_digest(req: &CallRequest) -> String {
    let value = serde_json::to_value(req).expect("a call request serializes to JSON");
    let mut hash = Sha256::new();
    hash.update(b"andromeda.call.v2\n");
    hash.update(andromeda_core::encoding::canonical_json::to_string(&value).as_bytes());
    andromeda_core::encoding::hex::encode(&hash.finalize())
}

fn origin_kind(origin: &SessionOrigin) -> Option<String> {
    serde_json::to_value(origin)
        .ok()?
        .get("origin")?
        .as_str()
        .map(str::to_owned)
}

fn check_call(by: Principal, req: &CallRequest) -> Result<(), SessionError> {
    if by != Principal::Harness {
        return Err(SessionError::Forbidden);
    }
    if req.summary.chars().count() > 200 {
        return Err(SessionError::BadRequest(
            "summary: at most 200 characters".into(),
        ));
    }
    if !is_input_digest(&req.input_digest) {
        return Err(SessionError::BadRequest(
            "input_digest: 64 lowercase hex".into(),
        ));
    }
    Ok(())
}

fn check_claim(req: &ClaimRequest) -> Result<(), SessionError> {
    match &req.matched {
        ClaimMatch::Tool { input_digest, .. } if !is_input_digest(input_digest) => Err(
            SessionError::BadRequest("match.input_digest: 64 lowercase hex".into()),
        ),
        ClaimMatch::Exec { argv, .. } if argv.is_empty() => Err(SessionError::BadRequest(
            "match.exec.argv: at least the program".into(),
        )),
        _ => Ok(()),
    }
}

/// A hook's input digest: 64 lowercase hex (T11 §4.5.2 step 6).
fn is_input_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn check_outcome(r: &OutcomeReport) -> Result<(), SessionError> {
    let bad = |what: &str| Err(SessionError::BadRequest(what.into()));
    if let OutcomeCall::Match { input_digest, .. } = &r.call
        && !is_input_digest(input_digest)
    {
        return bad("match.input_digest: 64 lowercase hex");
    }
    if let (Some(start), Some(end)) = (r.started_at, r.finished_at)
        && end < start
    {
        return bad("finished_at before started_at");
    }
    if r.evidence.len() > 16 {
        return bad("evidence: at most 16");
    }
    let len = |s: &str| s.chars().count();
    for e in &r.evidence {
        if len(&e.kind) > 64
            || len(&e.summary) > 200
            || e.attributes.len() > 16
            || e.attributes.keys().any(|k| len(k) > 64)
            || e.attributes.values().any(|v| len(v) > 256)
        {
            return bad(
                "evidence: kind 64, summary 200, 16 attributes with keys of 64 and values of 256 characters",
            );
        }
    }
    if r.exec.as_deref().is_some_and(|x| len(x) > 128)
        || r.output_digest.as_deref().is_some_and(|x| len(x) > 128)
    {
        return bad("exec and output_digest: at most 128 characters");
    }
    if r.error.as_ref().is_some_and(|e| e.chars().count() > 2000) {
        return bad("error: at most 2000 characters");
    }
    Ok(())
}

/// A loaded session and the writer epoch its state was read at.
#[derive(Debug)]
struct Live {
    state: SessionState,
    epoch: u64,
}

/// What a taint did to the session it was reported for.
struct Own {
    taint: TaintState,
    audit_seq: u64,
    /// Its `client_ref`, when it is a Web session closed in memory: the
    /// successor gets the taint through the link.
    closed_ref: Option<String>,
}

/// A subagent's parent as a re-issue of the subagent needs it.
struct ParentNow {
    envelope: Envelope,
    usage: Usage,
    grant_usage: BTreeMap<CapabilityId, Usage>,
    depth: u32,
}

/// Why an envelope was not re-issued (T03 §4.9.3 step 4): the issuer's
/// refusal, and the session it refused, which the caller closes
/// `resign_failed` with its descendants once it holds no session lock.
#[derive(Debug)]
struct Unissued {
    /// The session itself, or the ancestor whose own re-issue was refused
    /// (a subagent's parent goes first); `None` when an ancestor is not
    /// open or not valid now: its own close cascades, nothing is closed.
    close: Option<SessionId>,
    refused: IssueError,
}

/// What `call.authorized` says of a decision.
struct Judged<'a> {
    effect: Effect,
    risk: Option<RiskLevel>,
    reason_codes: Vec<&'a str>,
    /// The item an `Ask` waits for, or the approval an allowed call used.
    approval: Option<ApprovalId>,
    /// The envelope it was decided under, or the last one of a session
    /// that takes no more calls.
    envelope: EnvelopeId,
    generation: Option<GenerationId>,
    request_digest: &'a str,
    sync: bool,
}

/// How long a call ran by the harness's own two times; `None` unless it
/// gave both, in order.
fn duration_ms(started: Option<DateTime<Utc>>, finished: Option<DateTime<Utc>>) -> Option<u64> {
    let ran = finished?.signed_duration_since(started?);
    u64::try_from(ran.num_milliseconds()).ok()
}

/// The name of a decision's durability, in its record and in the audit.
fn record_durability(sync: bool) -> RecordDurability {
    if sync {
        RecordDurability::Sync
    } else {
        RecordDurability::Batched
    }
}

type Slot = Arc<Mutex<Option<Live>>>;

#[derive(Debug)]
struct Entry {
    index: IndexEntry,
    slot: Slot,
}

#[derive(Debug, Default)]
struct Open {
    sessions: BTreeMap<SessionId, Entry>,
    /// Creations in progress, counted against the session limit.
    creating: usize,
    /// Sessions whose close is cascading: no child may be created below
    /// them from the moment the close starts.
    closing: BTreeSet<SessionId>,
    /// Locks for late appends to logs in `closed/` (T03 §4.8), held from
    /// loading the closed state to releasing the log.
    closed_locks: HashMap<SessionId, Arc<Mutex<()>>>,
    refs: HashMap<String, RefSlot>,
    /// Locks for the link of a `client_ref` (T03 §4.8): every change to it
    /// is a read, a merge and a write under its lock.
    link_locks: HashMap<String, Arc<Mutex<()>>>,
    /// Sidecar mismatches per session since start: `session.index_rebuilt`
    /// carries the running count (T03 §4.4.6).
    index_rebuilds: HashMap<SessionId, u64>,
    /// The calls `POST /v2/sessions/claim` may take (T03 §4.8).
    claims: ClaimTable,
}

/// What a `client_ref` lookup found.
enum Existing {
    Open(SessionView),
    /// Closed and gone: the reference no longer names it.
    Gone,
    /// Expired, or closed but still in memory: closed (or finished) before
    /// the reference names anything else (T03 §4.8).
    Stale,
}

/// What `taint_up` wrote: the open session's own result, the last audit
/// sequence of its transaction (the reported session's, when written),
/// the open ancestors written (nearest first) and the first closed Web
/// root met.
struct Up {
    own: Option<Own>,
    last_seq: Option<u64>,
    ancestors: Vec<SessionId>,
    closed_root: Option<(String, SessionId)>,
}

/// A root session with a `client_ref`: a Web conversation, whose taint
/// outlives its expiry (T03 §4.8).
fn web_ref(state: &SessionState) -> Option<&str> {
    if state.parent.is_none() {
        state.client_ref.as_deref()
    } else {
        None
    }
}

/// Who has a `client_ref`: an open session, or a creation in progress that
/// later requests for it wait for.
#[derive(Debug)]
enum RefSlot {
    Open(SessionId),
    Creating(Arc<Mutex<()>>),
}

impl Open {
    /// Forget an open session, the `client_ref` it holds and the calls
    /// that could be claimed in it.
    fn remove(&mut self, id: SessionId) {
        self.claims.forget_session(id);
        if let Some(e) = self.sessions.remove(&id)
            && let Some(r) = e.index.client_ref
        {
            self.drop_ref(&r, id);
        }
    }

    /// Free `client_ref` if it still names `id`.
    fn drop_ref(&mut self, r: &str, id: SessionId) {
        if matches!(self.refs.get(r), Some(RefSlot::Open(o)) if *o == id) {
            self.refs.remove(r);
        }
    }
}

/// The right to create the session for a `client_ref`. Dropping it before
/// the session is in the map (a failure) frees the reference; the lock
/// wakes the requests waiting for it.
struct RefClaim<'a> {
    service: &'a SessionService,
    key: String,
    mutex: Arc<Mutex<()>>,
    _held: OwnedMutexGuard<()>,
}

impl Drop for RefClaim<'_> {
    fn drop(&mut self) {
        let mut open = self.service.open();
        if matches!(open.refs.get(&self.key), Some(RefSlot::Creating(m)) if Arc::ptr_eq(m, &self.mutex))
        {
            open.refs.remove(&self.key);
        }
    }
}

enum RefStep<'a> {
    Found(SessionId),
    Wait(Arc<Mutex<()>>),
    Mine(RefClaim<'a>),
}

/// `used` leaves less than 2 in a dimension `cap` limits with a positive
/// value: half of what is left rounds to nothing, so a child would get a
/// zero budget there (T02 §4.5). A dimension limited to 0 by the parent's
/// own template (such as `wall_seconds = 0`) does not count.
fn starved(cap: &Budget, used: &Usage) -> bool {
    let low =
        |cap: Option<u64>, used: u64| cap.is_some_and(|c| c > 0 && c.saturating_sub(used) < 2);
    low(cap.uses, used.uses)
        || low(cap.requests, used.requests)
        || low(cap.tokens_in, used.tokens_in)
        || low(cap.tokens_out, used.tokens_out)
        || low(cap.cost_usd_micros, used.cost_usd_micros)
        || low(cap.wall_seconds, used.wall_seconds)
        || low(cap.cpu_seconds, used.cpu_seconds)
        || low(cap.egress_bytes, used.egress_bytes)
}

/// Harness text before it is stored (T03 §4.13): control characters
/// removed. Matching stored secret values is T05's matcher, wired by T04.
fn clean(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

/// Removes a cascading close from [`Open::closing`], also when the request
/// is dropped.
struct Closing<'a> {
    service: &'a SessionService,
    id: SessionId,
}

impl Drop for Closing<'_> {
    fn drop(&mut self) {
        self.service.open().closing.remove(&self.id);
    }
}

struct Inner {
    dirs: SessionDirs,
    writer: Writer,
    audit: AuditLog,
    usage: UsageStore,
    ports: Ports,
    cfg: SessionConfig,
    open: StdMutex<Open>,
    /// [`COLD_READS`] permits: whole-log reads, one at a time.
    cold_reads: Arc<tokio::sync::Semaphore>,
    /// [`INDEX_READS`] permits: lookups through a call index.
    index_reads: Arc<tokio::sync::Semaphore>,
    /// For `maintain`'s retention pass, which looks every minute.
    closed_times: StdMutex<ClosedTimes>,
    /// Test hook (`fault-injection`): whole-log reads in flight now, and
    /// the most ever at once.
    #[cfg(feature = "fault-injection")]
    cold_gauge: (
        std::sync::atomic::AtomicUsize,
        std::sync::atomic::AtomicUsize,
    ),
    /// The same for index lookups.
    #[cfg(feature = "fault-injection")]
    index_gauge: (
        std::sync::atomic::AtomicUsize,
        std::sync::atomic::AtomicUsize,
    ),
    /// Test hook (`fault-injection`): the whole-log reads that wait,
    /// holding their permit, before they read.
    #[cfg(feature = "fault-injection")]
    cold_hold: (StdMutex<Hold>, std::sync::Condvar),
}

/// Test hook (`fault-injection`): which whole-log reads wait before they
/// read ([`SessionService::hold_whole_log_reads`]).
#[cfg(feature = "fault-injection")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Hold {
    #[default]
    Off,
    All,
    Of(SessionId),
}

#[cfg(feature = "fault-injection")]
impl Hold {
    fn stops(self, id: SessionId) -> bool {
        match self {
            Self::Off => false,
            Self::All => true,
            Self::Of(held) => held == id,
        }
    }
}

/// Whole-log reads in flight at once, across all sessions: the cold
/// path's `find_newest` (`GET ?calls=` past the window), `find_call` (a
/// closed session) and `find_call_building` (the call index's fallback),
/// and every fold of a closed log (`load_closed`: reading a closed
/// session, the harness's ownership check for `GET /v2/audit` and
/// `/v2/approvals`, and each closed ancestor a taint walks past, #441
/// review). Each one's working set is small since #406's review (it keeps
/// only what its answer needs; M0 measured +0.13–0.16 MiB above the bound
/// for each whole-log stage, run 49153708857), but the allocator keeps
/// the most ever held, and unbounded N reads at once would keep N; one at
/// a time bounds that to one read's worth however many requests need a
/// whole log together (T03 §4.12, #398 review). The permit is fair: a
/// read waits for those queued before it.
pub const COLD_READS: usize = 1;

/// Lookups through a call index in flight at once (T03 §4.4.6): one or two
/// blocks and the tail, a few milliseconds and a small working set. Their
/// own permit, so a whole-log read (0.3 s at 20 000 calls, e.g. a looping
/// `GET ?calls=200`) never holds up another session's lookup by ID; the
/// memory bound is one whole-log read and one index lookup (#406 review).
pub const INDEX_READS: usize = 1;

/// Which permit a cold read takes ([`COLD_READS`] or [`INDEX_READS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColdRead {
    WholeLog,
    Index,
}

/// Handle to the session service, cheap to clone.
#[derive(Clone)]
pub struct SessionService {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for SessionService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionService").finish_non_exhaustive()
    }
}

/// `used + take` stays within `cap` in every dimension `take` uses.
fn fits(cap: &Budget, used: &Usage, take: &Usage) -> bool {
    let ok = |cap: Option<u64>, used: u64, take: u64| {
        take == 0 || cap.is_none_or(|c| used.checked_add(take).is_some_and(|t| t <= c))
    };
    ok(cap.uses, used.uses, take.uses)
        && ok(cap.requests, used.requests, take.requests)
        && ok(cap.tokens_in, used.tokens_in, take.tokens_in)
        && ok(cap.tokens_out, used.tokens_out, take.tokens_out)
        && ok(
            cap.cost_usd_micros,
            used.cost_usd_micros,
            take.cost_usd_micros,
        )
        && ok(cap.wall_seconds, used.wall_seconds, take.wall_seconds)
        && ok(cap.cpu_seconds, used.cpu_seconds, take.cpu_seconds)
        && ok(cap.egress_bytes, used.egress_bytes, take.egress_bytes)
}

fn valid_client_ref(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Counts a cold read in flight while it lives (`fault-injection`).
#[cfg(feature = "fault-injection")]
struct ColdGauge<'a>(&'a std::sync::atomic::AtomicUsize);

#[cfg(feature = "fault-injection")]
impl<'a> ColdGauge<'a> {
    fn enter(
        (now, most): &'a (
            std::sync::atomic::AtomicUsize,
            std::sync::atomic::AtomicUsize,
        ),
    ) -> Self {
        use std::sync::atomic::Ordering::SeqCst;
        let at_once = now.fetch_add(1, SeqCst) + 1;
        most.fetch_max(at_once, SeqCst);
        Self(now)
    }
}

#[cfg(feature = "fault-injection")]
impl Drop for ColdGauge<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn line(seq: u64, ts: DateTime<Utc>, rec: SessionRec) -> SessionLine {
    SessionLine {
        v: 1,
        seq,
        ts,
        prev: String::new(),
        rec,
    }
}

/// `session.created` (T03 §4.4.1).
fn created_event(
    by: Principal,
    req: &CreateSession,
    parent: Option<&SessionState>,
    link: Option<&RefLink>,
    issued: &super::ports::Issued,
    snap: &super::ports::ContextSnapshot,
) -> AuditEvent {
    let mut event = AuditEvent::new("session.created", by, "session created");
    event.session = Some(issued.envelope.session);
    event.generation = Some(snap.generation);
    let origin_kind = serde_json::to_value(&req.origin)
        .ok()
        .and_then(|v| v.get("origin").cloned());
    event.data = serde_json::json!({
        "origin": origin_kind,
        "parent": parent.map(|p| p.id),
        "mode": issued.envelope.mode,
        "envelope": issued.envelope.id,
        "grants": issued.envelope.grants.len(),
        "expires_at": issued.envelope.expires_at,
        "rules_digest": snap.rules.digest(),
        "posture_digest": issued.envelope.posture_digest,
        "client_ref": req.client_ref,
        "predecessor": link.and_then(|l| l.predecessor),
        "inherited_taint": parent
            .map(|p| p.taint.sources().len())
            .or_else(|| link.map(|l| l.taint.sources().len()))
            .unwrap_or(0),
        "allocation": issued.allocation,
    });
    event
}

impl SessionService {
    /// The service over a started writer, after startup recovery
    /// (`SessionDirs::recover`, `UsageStore::recover`). It releases the
    /// allocations held for children that are no longer open (Q14 (b),
    /// T03 §4.5): a closed child at its actual usage, a corrupt one at the
    /// full allocation, one that never existed at what the ledger has.
    ///
    /// # Errors
    /// Storage failures.
    #[allow(clippy::too_many_arguments)] // the service's collaborators, each once
    pub async fn start(
        dirs: SessionDirs,
        writer: Writer,
        audit: AuditLog,
        usage: UsageStore,
        ports: Ports,
        cfg: SessionConfig,
        index: Vec<IndexEntry>,
        now: DateTime<Utc>,
    ) -> Result<Self, SessionError> {
        let mut refs: HashMap<String, (DateTime<Utc>, SessionId)> = HashMap::new();
        for e in &index {
            if let Some(r) = &e.client_ref {
                // Two open sessions with one reference only after a crash
                // between a creation's write and its registration: the most
                // recently active one answers.
                if refs.contains_key(r) {
                    tracing::warn!(client_ref = %r, "two open sessions share a client_ref");
                }
                if refs.get(r).is_none_or(|(at, _)| e.active_at > *at) {
                    refs.insert(r.clone(), (e.active_at, e.id));
                }
            }
        }
        // Sidecar blocks startup recovery found mismatched and rewrote: the
        // same audit as a lookup's (tampering or disk damage either way).
        let rebuilt_at_start: Vec<(SessionId, usize)> = index
            .iter()
            .filter(|e| e.rewritten.mismatched > 0)
            .map(|e| (e.id, e.rewritten.mismatched + e.rewritten.missing))
            .collect();
        let sessions = index
            .into_iter()
            .map(|e| {
                (
                    e.id,
                    Entry {
                        index: e,
                        slot: Arc::new(Mutex::new(None)),
                    },
                )
            })
            .collect();
        let service = Self {
            inner: Arc::new(Inner {
                dirs,
                writer,
                audit,
                usage,
                ports,
                cfg,
                open: StdMutex::new(Open {
                    sessions,
                    refs: refs
                        .into_iter()
                        .map(|(r, (_, id))| (r, RefSlot::Open(id)))
                        .collect(),
                    ..Open::default()
                }),
                cold_reads: Arc::new(tokio::sync::Semaphore::new(COLD_READS)),
                index_reads: Arc::new(tokio::sync::Semaphore::new(INDEX_READS)),
                closed_times: StdMutex::default(),
                #[cfg(feature = "fault-injection")]
                cold_gauge: Default::default(),
                #[cfg(feature = "fault-injection")]
                index_gauge: Default::default(),
                #[cfg(feature = "fault-injection")]
                cold_hold: Default::default(),
            }),
        };
        service.reconcile_allocations(now).await?;
        for (id, blocks) in rebuilt_at_start {
            service.audit_index_rebuilt(id, blocks, now).await;
        }
        Ok(service)
    }

    /// `session.index_rebuilt` (T03 §4.4.6): a sidecar block of `id` did
    /// not match the kernel's hashes and `blocks` were rewritten from the
    /// verified log; `count` is the session's running count since start.
    async fn audit_index_rebuilt(&self, id: SessionId, blocks: usize, now: DateTime<Utc>) {
        let count = {
            let mut open = self.open();
            let n = open.index_rebuilds.entry(id).or_insert(0);
            *n += 1;
            *n
        };
        let mut event = AuditEvent::new(
            "session.index_rebuilt",
            Principal::Kernel,
            format!("index sidecar mismatch #{count}: rebuilt from the verified log"),
        );
        event.session = Some(id);
        event.data = serde_json::json!({"session": id, "count": count,
                                        "reason": "sidecar_mismatch", "blocks": blocks});
        if let Err(e) = self.inner.audit.append(event, Durability::Sync, now).await {
            tracing::warn!(session = %id, error = %e, "session.index_rebuilt could not be audited");
        }
    }

    /// Harness text before it is stored or audited (T03 §4.13): control
    /// characters removed, and the whole text replaced by
    /// `[REDACTED:<names>]` when a stored secret appears in it. Never longer
    /// than 64 characters then, so every field's limit still holds.
    fn scrub(&self, text: &str) -> String {
        let cleaned = clean(text);
        let names = self.inner.ports.secrets.secrets_in(&cleaned);
        if names.is_empty() {
            return cleaned;
        }
        let marker = format!("[REDACTED:{}]", names.join(","));
        if marker.chars().count() <= 64 {
            marker
        } else {
            "[REDACTED]".into()
        }
    }

    /// Harness input that must be stored as it is (an action, the tool, a
    /// `client_ref`, an origin's name, an execution ID): a stored secret in
    /// it refuses the request (400) before anything is written, since
    /// redacting it would change what the record says was asked for or
    /// break a lookup key. Names the secrets, never their values.
    fn refuse_secrets(&self, what: &str, text: &str) -> Result<(), SessionError> {
        let names = self.inner.ports.secrets.secrets_in(text);
        if names.is_empty() {
            return Ok(());
        }
        Err(SessionError::BadRequest(format!(
            "{what} contains the stored secret {}: refused, nothing recorded; pass secrets by reference",
            names.join(", ")
        )))
    }

    fn open(&self) -> std::sync::MutexGuard<'_, Open> {
        self.inner
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Deepest children first (T03 §4.5): an allocation is settled once
    /// its child lends nothing that is still held, so a grandchild's refund
    /// reaches its parent before that parent's own usage is taken.
    async fn reconcile_allocations(&self, now: DateTime<Utc>) -> Result<(), SessionError> {
        let i = &self.inner;
        let mut pending: Vec<(String, Allocation)> = i
            .usage
            .allocations()
            .into_iter()
            .filter(|(_, a)| !self.open().sessions.contains_key(&a.child))
            .collect();
        // Which session each lent grant copy belongs to.
        let owner: HashMap<CapabilityId, SessionId> = pending
            .iter()
            .filter_map(|(_, a)| match a.from {
                AllocatedFrom::Grant { child, .. } => Some((child, a.child)),
                AllocatedFrom::Session(_) => None,
            })
            .collect();
        let lender = |a: &Allocation| match a.from {
            AllocatedFrom::Session(p) => Some(p),
            AllocatedFrom::Grant { parent, .. } => owner.get(&parent).copied(),
        };
        while !pending.is_empty() {
            let lenders: BTreeSet<SessionId> =
                pending.iter().filter_map(|(_, a)| lender(a)).collect();
            let (ready, rest): (Vec<_>, Vec<_>) = pending
                .into_iter()
                .partition(|(_, a)| !lenders.contains(&a.child));
            // A cycle cannot happen (a child is created after its parent);
            // should it, settle the rest rather than loop.
            let (ready, rest) = if ready.is_empty() {
                (rest, Vec::new())
            } else {
                (ready, rest)
            };
            for (id, a) in ready {
                self.reconcile_one(&id, &a, now).await?;
            }
            pending = rest;
        }
        Ok(())
    }

    async fn reconcile_one(
        &self,
        id: &str,
        a: &Allocation,
        now: DateTime<Utc>,
    ) -> Result<(), SessionError> {
        let i = &self.inner;
        {
            let actual = if i.dirs.is_corrupt(a.child) {
                a.usage.clone()
            } else {
                match self.read_closed(a.child).await? {
                    Some(state) => self.spent_from(&state, a),
                    // Set aside just now: corrupt, so the whole share.
                    None if i.dirs.is_corrupt(a.child) => a.usage.clone(),
                    None => self.ledger_part(a),
                }
            };
            i.usage
                .release(id, &actual, SettledBy::Reconciled, now)
                .await?;
        }
        Ok(())
    }

    /// Run a request to completion on its own task: a caller that goes away
    /// (a closed HTTP connection) cannot stop it between a write and the
    /// memory update that follows it.
    async fn detached<T, F>(&self, f: impl FnOnce(Self) -> F) -> Result<T, SessionError>
    where
        F: Future<Output = Result<T, SessionError>> + Send + 'static,
        T: Send + 'static,
    {
        match tokio::spawn(f(self.clone())).await {
            Ok(result) => result,
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Err(_) => Err(SessionError::Store(StoreError::Writer(
                WriterError::Stopped,
            ))),
        }
    }

    /// What a child used of one allocation: its own counts and ledger usage
    /// for the session part, its copy of the grant's for a grant part.
    fn spent_from(&self, child: &SessionState, a: &Allocation) -> Usage {
        let calls = match a.from {
            AllocatedFrom::Session(_) => child.usage.clone(),
            AllocatedFrom::Grant { child: copy, .. } => {
                child.grant_usage.get(&copy).cloned().unwrap_or_default()
            }
        };
        calls.saturating_add(&self.ledger_part(a))
    }

    fn ledger_part(&self, a: &Allocation) -> Usage {
        match a.from {
            AllocatedFrom::Session(_) => self.inner.usage.session(a.child),
            AllocatedFrom::Grant { child, .. } => self.inner.usage.grant(child),
        }
    }

    /// A session's usage: its call counts and the ledger's.
    fn usage_of(&self, state: &SessionState) -> Usage {
        state
            .usage
            .saturating_add(&self.inner.usage.session(state.id))
    }

    fn grant_usage_of(&self, state: &SessionState) -> BTreeMap<CapabilityId, Usage> {
        state
            .envelope
            .grants
            .iter()
            .filter(|g| g.budget.is_some())
            .map(|g| {
                let calls = state.grant_usage.get(&g.id).cloned().unwrap_or_default();
                (g.id, calls.saturating_add(&self.inner.usage.grant(g.id)))
            })
            .collect()
    }

    fn slot(&self, id: SessionId) -> Option<(Slot, IndexEntry)> {
        self.open()
            .sessions
            .get(&id)
            .map(|e| (Arc::clone(&e.slot), e.index.clone()))
    }

    /// Load an open session into its slot (under its lock): on first use,
    /// or again after a writer failure. A log or envelope that fails its
    /// check closes the session as corrupt (T03 §4.3.4).
    async fn ready(&self, id: SessionId, live: &mut Option<Live>) -> Result<(), SessionError> {
        let i = &self.inner;
        let epoch = i.writer.epoch();
        match live {
            Some(l) if l.epoch == epoch => return Ok(()),
            // The writer held the log through its failure: read, never repair.
            // The state read back carries no call index (records the writer
            // acknowledged may be gone): the next lookup builds one.
            Some(l) => {
                let (state, _) = i.dirs.read_open(id)?;
                self.touch(&state);
                *l = Live { state, epoch };
                return Ok(());
            }
            None => {}
        }
        let loaded = match i.dirs.load(id) {
            Err(SessionStoreError::Corrupt { reason, .. }) => {
                return Err(self.set_aside(id, &reason).await);
            }
            // Closed (and moved) while this request waited for the lock:
            // no longer open, so it leaves the map if it is still there. A
            // Web session whose directory is gone without a closed copy
            // took its taint with it: its reference gets an `unknown`
            // source before it is free (review blocker 2, #208).
            Err(SessionStoreError::NotFound(_)) => {
                let web = self
                    .slot(id)
                    .and_then(|(_, e)| e.client_ref.filter(|_| e.parent.is_none()));
                if let Some(r) = web
                    && !i.dirs.closed_dir(id).exists()
                {
                    self.link_unreadable(&r, id, true).await?;
                }
                self.open().remove(id);
                return Err(SessionError::NotFound(id));
            }
            other => other?,
        };
        if loaded.state.envelope.grants.len() > 256
            || !i.ports.issuer.verify_envelope(&loaded.state.envelope)
        {
            drop(loaded.log);
            return Err(self
                .set_aside(id, "the envelope signature does not verify")
                .await);
        }
        i.writer.add_log(log_id(id), loaded.log).await?;
        let mut state = loaded.state;
        // The call index startup recovery built in its genesis pass, if it
        // ends at this state's last record (T03 §4.4.6).
        let boot = self
            .open()
            .sessions
            .get_mut(&id)
            .and_then(|e| e.index.calls.take());
        if let Some(index) = boot.filter(|ix| ix.last_seq() == state.seq) {
            state.calls.set(Some(Arc::unwrap_or_clone(index)));
        }
        *live = Some(Live { state, epoch });
        Ok(())
    }

    /// `session.closed{reason:"corrupt"}`: a session's log or envelope
    /// failed a check (T03 §4.3.4).
    fn corrupt_event(id: SessionId, reason: &str) -> AuditEvent {
        let mut event = AuditEvent::new(
            "session.closed",
            Principal::Kernel,
            "session log failed a check",
        );
        event.session = Some(id);
        event.data = serde_json::json!({
            "reason": "corrupt",
            "by": Principal::Kernel,
            "cascade": [],
            "detail": reason,
        });
        event
    }

    /// Keep a bad log as evidence, close the session and report it gone.
    async fn set_aside(&self, id: SessionId, reason: &str) -> SessionError {
        let i = &self.inner;
        let event = Self::corrupt_event(id, reason);
        if let Err(e) = i.audit.append(event, Durability::Sync, Utc::now()).await {
            return e.into();
        }
        // A Web session whose taint can no longer be read: the next session
        // under its reference starts tainted (`unknown`), never clean
        // (T03 §4.8). Written before the reference is freed.
        let web = self
            .slot(id)
            .and_then(|(_, e)| e.parent.is_none().then_some(e.client_ref).flatten());
        if let Some(r) = web
            && let Err(e) = self.link_unreadable(&r, id, true).await
        {
            return e;
        }
        if let Err(e) = i.dirs.mark_corrupt(id) {
            return e.into();
        }
        self.open().remove(id);
        SessionError::NotFound(id)
    }

    /// Write one audit event and the session record that follows it, then
    /// fold the record in. Returns the audit sequence.
    async fn append(
        &self,
        state: &mut SessionState,
        event: AuditEvent,
        rec: SessionRec,
        durability: Durability,
        now: DateTime<Utc>,
    ) -> Result<u64, SessionError> {
        let i = &self.inner;
        let ack = i
            .writer
            .write(Txn {
                appends: vec![
                    AuditLog::op(event, now)?,
                    op_after_audit(state.id, rec.clone(), now),
                ],
                durability,
            })
            .await?;
        if let Err(e) = i.audit.after_ack(&ack, now).await {
            tracing::warn!(error = %e, "audit rotation failed after a session record");
        }
        let audit_seq = ack.assigned[0].seq;
        let applied = state.apply(&line(
            ack.assigned[1].seq,
            now,
            rec.with_audit_seq(audit_seq),
        ));
        if let Err(reason) = applied {
            return Err(SessionStoreError::Corrupt {
                id: state.id,
                reason,
            }
            .into());
        }
        self.touch(state);
        self.note_appended(state, &ack.assigned[1]).await;
        Ok(audit_seq)
    }

    /// Follow a record the writer acknowledged in the session's call index,
    /// and seal the index's tail once it holds a whole block (T03 §4.4.6):
    /// the block's anchor is the acknowledged hash (never read back); its ID
    /// list is read back, checked between the held hash before the block
    /// and that one, and written atomically. A failure drops the index (the
    /// next lookup builds one from a verified full scan); the record stands.
    async fn note_appended(&self, state: &mut SessionState, written: &crate::writer::Assigned) {
        let Some(index) = state.calls.get_mut() else {
            return;
        };
        if !index.appended(written.seq, &written.hash) {
            tracing::warn!(session = %state.id, "the call index lost track of the log; a lookup rebuilds it");
            state.calls.clear();
            return;
        }
        if !index.full() {
            return;
        }
        let sealed = match self.inner.writer.heads().await {
            Ok(heads) => match heads.get(&log_id(state.id)) {
                Some(head) if index.at_head(head) => index
                    .seal(
                        &self.inner.dirs.open_dir(state.id),
                        head.offset,
                        super::callindex::EnvMark::of(&state.envelope),
                    )
                    .map_err(|e| format!("{e:?}")),
                _ => Err("the writer's head is not the acknowledged record".into()),
            },
            Err(e) => Err(e.to_string()),
        };
        if let Err(error) = sealed {
            tracing::warn!(session = %state.id, %error, "a call index block could not be sealed; a lookup rebuilds the index");
            state.calls.clear();
        }
    }

    /// Several sessions' records, each after its own audit record, in one
    /// transaction in the order given; each state is folded forward once
    /// the writer acknowledges. Their audit sequences, in order.
    async fn append_many(
        &self,
        parts: Vec<(&mut SessionState, AuditEvent, SessionRec)>,
        durability: Durability,
        now: DateTime<Utc>,
    ) -> Result<Vec<u64>, SessionError> {
        let i = &self.inner;
        let mut appends = Vec::with_capacity(parts.len() * 2);
        let mut states = Vec::with_capacity(parts.len());
        for (state, event, rec) in parts {
            appends.push(AuditLog::op(event, now)?);
            appends.push(op_after_audit(state.id, rec.clone(), now));
            states.push((state, rec));
        }
        let ack = i
            .writer
            .write(Txn {
                appends,
                durability,
            })
            .await?;
        if let Err(e) = i.audit.after_ack(&ack, now).await {
            tracing::warn!(error = %e, "audit rotation failed after session records");
        }
        let mut seqs = Vec::with_capacity(states.len());
        for (k, (state, rec)) in states.into_iter().enumerate() {
            let audit_seq = ack.assigned[2 * k].seq;
            let applied = state.apply(&line(
                ack.assigned[2 * k + 1].seq,
                now,
                rec.with_audit_seq(audit_seq),
            ));
            if let Err(reason) = applied {
                return Err(SessionStoreError::Corrupt {
                    id: state.id,
                    reason,
                }
                .into());
            }
            self.touch(state);
            self.note_appended(state, &ack.assigned[2 * k + 1]).await;
            seqs.push(audit_seq);
        }
        Ok(seqs)
    }

    /// Copy a session's last activity and its envelope's end to the index
    /// the idle close and `maintain`'s expiry read: a re-issue (T03 §4.9.3)
    /// may end the envelope earlier, never later. Also what the list shows
    /// ([`SessionSummary`]).
    fn touch(&self, state: &SessionState) {
        if let Some(e) = self.open().sessions.get_mut(&state.id) {
            e.index.active_at = state.active_at;
            e.index.expires_at = state.envelope.expires_at;
            e.index.summary = SessionSummary::of(state);
        }
    }

    fn depth(&self, mut id: SessionId) -> u32 {
        let open = self.open();
        let mut depth = 0;
        while let Some(parent) = open.sessions.get(&id).and_then(|e| e.index.parent) {
            depth += 1;
            id = parent;
        }
        depth
    }

    /// `id` or one of its ancestors is closing.
    fn closing_above(&self, mut id: SessionId) -> bool {
        let open = self.open();
        loop {
            if open.closing.contains(&id) {
                return true;
            }
            match open.sessions.get(&id).and_then(|e| e.index.parent) {
                Some(parent) => id = parent,
                None => return false,
            }
        }
    }

    /// Open sessions below `id`, deepest first.
    fn descendants(&self, id: SessionId) -> Vec<SessionId> {
        let open = self.open();
        let mut out = Vec::new();
        let mut frontier = vec![id];
        while let Some(at) = frontier.pop() {
            for (child, e) in &open.sessions {
                if e.index.parent == Some(at) {
                    out.push(*child);
                    frontier.push(*child);
                }
            }
        }
        out.reverse();
        out
    }

    fn children(&self, id: SessionId) -> Vec<SessionId> {
        self.open()
            .sessions
            .iter()
            .filter(|(_, e)| e.index.parent == Some(id))
            .map(|(c, _)| *c)
            .collect()
    }

    /// `POST /v2/sessions`. A subagent's finite budgets are taken from its
    /// parent session and grants before the child exists (Q14 (b)).
    ///
    /// # Errors
    /// `BadRequest`, `Forbidden`, `ParentUnavailable`, `TooManySessions`,
    /// `TooDeep`, `NoTemplate`, `ParentBudget`, storage failures.
    pub async fn create(
        &self,
        by: Principal,
        req: CreateSession,
        now: DateTime<Utc>,
    ) -> Result<Created, SessionError> {
        self.detached(move |s| async move { s.create_by_ref(by, req, now).await })
            .await
    }

    /// Idempotent by `client_ref` while its session is open: requests that
    /// race for one reference wait for the first, and all get its session
    /// (one session, one allocation). A closed session's reference is free
    /// again, so the next request creates a new session.
    async fn create_by_ref(
        &self,
        by: Principal,
        req: CreateSession,
        now: DateTime<Utc>,
    ) -> Result<Created, SessionError> {
        if !matches!(by, Principal::Harness | Principal::Kernel) {
            return Err(SessionError::Forbidden);
        }
        if let Some(r) = &req.client_ref {
            self.refuse_secrets("client_ref", r)?;
        }
        self.refuse_secrets(
            "the session origin",
            &serde_json::to_string(&req.origin).unwrap_or_default(),
        )?;
        let Some(key) = req.client_ref.clone() else {
            let view = self.create_inner(by, req, now).await?;
            return Ok(Created { view, new: true });
        };
        if !valid_client_ref(&key) {
            return Err(SessionError::BadRequest("client_ref".into()));
        }
        loop {
            let step = {
                let mut open = self.open();
                match open.refs.get(&key) {
                    Some(RefSlot::Open(id)) => RefStep::Found(*id),
                    Some(RefSlot::Creating(m)) => RefStep::Wait(Arc::clone(m)),
                    None => {
                        let mutex = Arc::new(Mutex::new(()));
                        // A new lock is free.
                        let Ok(held) = Arc::clone(&mutex).try_lock_owned() else {
                            continue;
                        };
                        open.refs
                            .insert(key.clone(), RefSlot::Creating(Arc::clone(&mutex)));
                        RefStep::Mine(RefClaim {
                            service: self,
                            key: key.clone(),
                            mutex,
                            _held: held,
                        })
                    }
                }
            };
            match step {
                RefStep::Found(id) => match self.existing(by, id, &req, now).await? {
                    Existing::Open(view) => return Ok(Created { view, new: false }),
                    Existing::Gone => self.open().drop_ref(&key, id),
                    // Never answered with an expired session: closed first
                    // (with its link, for a Web session), then the next
                    // turn creates the successor or finds it.
                    Existing::Stale => {
                        match self.close_inner(Principal::Kernel, id, None, now).await {
                            Ok(_) | Err(SessionError::NotFound(_)) => {}
                            Err(e) => return Err(e),
                        }
                        self.open().drop_ref(&key, id);
                    }
                },
                RefStep::Wait(m) => drop(m.lock().await),
                RefStep::Mine(claim) => {
                    // `register` puts the reference in the map with the
                    // session; the claim then only wakes the waiters.
                    let view = self.create_inner(by, req, now).await;
                    drop(claim);
                    return view.map(|view| Created { view, new: true });
                }
            }
        }
    }

    /// The open session a `client_ref` names, if it is still open and its
    /// envelope has not expired. A hit counts as activity in memory, so the
    /// idle close gives the caller a full window to use it.
    async fn existing(
        &self,
        by: Principal,
        id: SessionId,
        req: &CreateSession,
        now: DateTime<Utc>,
    ) -> Result<Existing, SessionError> {
        let Some((slot, index)) = self.slot(id) else {
            return Ok(Existing::Gone);
        };
        Self::may_see(by, index.created_by)?;
        let mut guard = slot.lock().await;
        match self.ready(id, &mut guard).await {
            Err(SessionError::NotFound(_)) => return Ok(Existing::Gone),
            other => other?,
        }
        let Some(live) = guard.as_mut() else {
            return Ok(Existing::Gone);
        };
        let state = &mut live.state;
        if state.closed.is_some() || state.envelope.expires_at <= now {
            return Ok(Existing::Stale);
        }
        if state.origin != req.origin || state.requested_mode != req.requested_mode {
            return Err(SessionError::ClientRefInUse(
                req.client_ref.clone().unwrap_or_default(),
            ));
        }
        state.active_at = state.active_at.max(now);
        self.touch(state);
        Ok(Existing::Open(self.view(state, 20, None)))
    }

    async fn create_inner(
        &self,
        by: Principal,
        req: CreateSession,
        now: DateTime<Utc>,
    ) -> Result<SessionView, SessionError> {
        {
            let mut open = self.open();
            let max = self.inner.cfg.max_sessions;
            if open.sessions.len() + open.creating >= max {
                return Err(SessionError::TooManySessions(max));
            }
            open.creating += 1;
        }
        let created = self.create_counted(by, req, now).await;
        self.open().creating -= 1;
        created
    }

    async fn create_counted(
        &self,
        by: Principal,
        req: CreateSession,
        now: DateTime<Utc>,
    ) -> Result<SessionView, SessionError> {
        let parent = match req.origin {
            SessionOrigin::Subagent { parent } => Some(parent),
            _ => None,
        };
        let Some(parent) = parent else {
            if let Some(r) = req.client_ref.as_deref() {
                return self.create_continuing(by, &req, r, now).await;
            }
            return self.create_with(by, &req, None, None, now).await;
        };
        let (slot, index) = self
            .slot(parent)
            .ok_or(SessionError::ParentUnavailable(parent))?;
        if index.created_by != Principal::Harness || by != Principal::Harness {
            return Err(SessionError::ParentUnavailable(parent));
        }
        // The parent stays locked until its share is taken, so its usage
        // cannot change between the envelope and the allocation.
        let mut guard = slot.lock().await;
        self.ready(parent, &mut guard).await.map_err(|e| match e {
            SessionError::NotFound(_) => SessionError::ParentUnavailable(parent),
            e => e,
        })?;
        let state = &guard
            .as_ref()
            .ok_or(SessionError::ParentUnavailable(parent))?
            .state;
        // Checked under the parent's lock: a close that started cascading
        // above it lets no new child in.
        if state.closed.is_some() || self.closing_above(parent) {
            return Err(SessionError::ParentUnavailable(parent));
        }
        let depth = self.depth(parent);
        self.create_with(by, &req, Some((state, depth)), None, now)
            .await
    }

    /// A Web session (a `client_ref`, no parent) under its reference's link
    /// lock: with a link, the new session continues the conversation under
    /// the reference and starts with all of its taint (T03 §4.8); a link
    /// that cannot be read refuses the creation (503), never starts it
    /// clean. Every reference has a link from its first session's creation
    /// on (the holder marker, written before that session's first record;
    /// a creation that fails before it puts back what was there), so
    /// without one no session was ever created under the reference, or an
    /// operator deleted the link: a new conversation, clean.
    ///
    /// The reference is free here (no open session holds it), so a holder
    /// the link still names that never closed cleanly was lost with its
    /// log, however that happened: its reference gets an `unknown` source
    /// first, and the new session continues from it (#208).
    async fn create_continuing(
        &self,
        by: Principal,
        req: &CreateSession,
        client_ref: &str,
        now: DateTime<Utc>,
    ) -> Result<SessionView, SessionError> {
        let lock = self.link_lock(client_ref);
        let result = async {
            let _held = lock.lock().await;
            let dirs = &self.inner.dirs;
            let mut link = dirs.read_link(client_ref)?;
            if let Some(lost) = link.as_ref().and_then(RefLink::lost_holder) {
                tracing::warn!(session = %lost, "a Web session was lost without closing; its reference starts tainted");
                dirs.link_unknown(client_ref, lost, true, now)?;
                link = dirs.read_link(client_ref)?;
            }
            self.create_with(by, req, None, Some((client_ref, link.as_ref())), now)
                .await
        }
        .await;
        self.release_link_lock(client_ref, lock);
        result
    }

    /// `web`: a Web session's reference, under its link lock, and the link
    /// it continues, if any.
    async fn create_with(
        &self,
        by: Principal,
        req: &CreateSession,
        parent: Option<(&SessionState, u32)>,
        web: Option<(&str, Option<&RefLink>)>,
        now: DateTime<Utc>,
    ) -> Result<SessionView, SessionError> {
        let i = &self.inner;
        let link = web.and_then(|(_, l)| l);
        let snap = i.ports.ctx.snapshot();
        let id = SessionId::new();
        let parent_usage = parent.map(|(p, _)| (self.usage_of(p), self.grant_usage_of(p)));
        // A parent with (almost) nothing left would lend a zero budget: the
        // caller gets 429 `parent_budget` instead (Track C requirement (e)).
        if let Some(((p, _), (used, _))) = parent.zip(parent_usage.as_ref())
            && starved(&p.envelope.budget, used)
        {
            return Err(SessionError::ParentBudget(p.id));
        }
        let issued = i
            .ports
            .issuer
            .issue(&IssueRequest {
                ctx: &snap,
                session: id,
                origin: &req.origin,
                requested_mode: req.requested_mode,
                parent: parent
                    .zip(parent_usage.as_ref())
                    .map(|((p, depth), (u, g))| ParentUsage {
                        envelope: &p.envelope,
                        usage: u,
                        grant_usage: g,
                        depth,
                    }),
                created_at: now,
                not_after: None,
                carry_grants: &[],
                replaces: None,
                now,
            })
            .map_err(|e| match e {
                IssueError::NoTemplate => SessionError::NoTemplate,
                IssueError::TooDeep => SessionError::TooDeep,
                IssueError::InvalidParent => {
                    SessionError::ParentUnavailable(parent.map_or(id, |(p, _)| p.id))
                }
                IssueError::Other(e) => SessionError::Issue(e),
            })?;
        let mut held = Vec::new();
        if let Some((p, _)) = parent {
            held = self.lend(p, id, &issued, now).await?;
        }
        // The event first: the record then takes the envelope itself, not a
        // copy (T03-17: every copy is churn the allocator keeps).
        let event = created_event(by, req, parent.map(|(p, _)| p), link, &issued, &snap);
        let opened = SessionRec::Opened(Box::new(OpenedRec {
            session: id,
            origin: req.origin.clone(),
            requested_mode: req.requested_mode,
            parent: parent.map(|(p, _)| p.id),
            created_by: by,
            client_ref: req.client_ref.clone(),
            rules_digest: snap.rules.digest().to_owned(),
            inherited_taint: parent
                .map(|(p, _)| p.taint.sources().to_vec())
                .or_else(|| link.map(|l| l.taint.sources().to_vec()))
                .unwrap_or_default(),
            inherited_dropped: link.map_or(0, |l| l.taint.dropped()),
            predecessor: link.and_then(|l| l.predecessor),
            envelope: issued.envelope,
            audit_seq: 0,
            call_key: Some(andromeda_core::encoding::hex::encode(
                uuid::Uuid::new_v4().as_bytes(),
            )),
        }));
        // A Web session is named as its reference's holder before its first
        // record: lost later with its log and its checkpoint, it still
        // never frees the reference clean (#208).
        if let Some((r, old)) = web {
            let mut marker = old.cloned().unwrap_or_else(|| RefLink::first(r, id));
            marker.successor = Some(id);
            i.dirs.write_link(&marker)?;
        }
        match self.write_opened(id, event, opened.clone(), now).await {
            Ok((audit_seq, seq, hash)) => {
                let mut state =
                    SessionState::first_owned(line(seq, now, opened.with_audit_seq(audit_seq)))
                        .map_err(|reason| SessionStoreError::Corrupt { id, reason })?;
                // Its call index starts at the acknowledged `opened` record.
                state.calls.set(super::callindex::CallIndex::opened(
                    self.inner.dirs.call_block(),
                    seq,
                    &hash,
                ));
                Ok(self.register(state))
            }
            Err(e) => {
                // It never existed: the link goes back as it was. If that
                // fails, the marker makes the next session under the
                // reference start with an `unknown` source (too strict,
                // never too lax).
                if let Some((r, old)) = web
                    && let Err(e) = i.dirs.restore_link(r, old)
                {
                    tracing::warn!(error = %e, session = %id, "the link of a failed creation could not be restored");
                }
                // The child never existed: give its share back now, or the
                // start reconciliation does.
                for a in held {
                    let _ = i
                        .usage
                        .release(&a, &Usage::default(), SettledBy::Released, now)
                        .await;
                }
                Err(e)
            }
        }
    }

    /// Put a new session in the map, with its `client_ref`.
    fn register(&self, state: SessionState) -> SessionView {
        let id = state.id;
        let index = IndexEntry {
            id,
            created_by: state.created_by,
            parent: state.parent,
            expires_at: state.envelope.expires_at,
            client_ref: state.client_ref.clone(),
            active_at: state.active_at,
            calls: None,
            rewritten: super::callindex::Rewritten::default(),
            summary: SessionSummary::of(&state),
        };
        let view = self.view(&state, 20, None);
        let live = Live {
            state,
            epoch: self.inner.writer.epoch(),
        };
        let mut open = self.open();
        if let Some(r) = &index.client_ref {
            open.refs.insert(r.clone(), RefSlot::Open(id));
        }
        open.sessions.insert(
            id,
            Entry {
                index,
                slot: Arc::new(Mutex::new(Some(live))),
            },
        );
        view
    }

    /// Hold the child's share of the parent's finite budgets, in one step,
    /// if the parent still has it.
    async fn lend(
        &self,
        parent: &SessionState,
        child: SessionId,
        issued: &super::ports::Issued,
        now: DateTime<Utc>,
    ) -> Result<Vec<String>, SessionError> {
        let mut parts = Vec::new();
        if issued.allocation != Usage::default() {
            parts.push(Allocation {
                child,
                from: AllocatedFrom::Session(parent.id),
                usage: issued.allocation.clone(),
            });
        }
        for l in &issued.lendings {
            if l.usage != Usage::default() {
                parts.push(Allocation {
                    child,
                    from: AllocatedFrom::Grant {
                        parent: l.parent,
                        child: l.child,
                    },
                    usage: l.usage.clone(),
                });
            }
        }
        if parts.is_empty() {
            return Ok(vec![]);
        }
        let budget = parent.envelope.budget.clone();
        let grant_budgets: BTreeMap<CapabilityId, Budget> = parent
            .envelope
            .grants
            .iter()
            .filter_map(|g| g.budget.as_deref().map(|b| (g.id, b.clone())))
            .collect();
        let calls = parent.usage.clone();
        let grant_calls = parent.grant_usage.clone();
        let checked = parts.clone();
        let ids = self
            .inner
            .usage
            .allocate_if(parts, now, move |view| {
                checked.iter().all(|a| match a.from {
                    AllocatedFrom::Session(p) => {
                        fits(&budget, &calls.saturating_add(&view.session(p)), &a.usage)
                    }
                    AllocatedFrom::Grant { parent: g, .. } => {
                        let used = grant_calls
                            .get(&g)
                            .cloned()
                            .unwrap_or_default()
                            .saturating_add(&view.grant(g));
                        grant_budgets
                            .get(&g)
                            .is_some_and(|cap| fits(cap, &used, &a.usage))
                    }
                })
            })
            .await?;
        ids.ok_or(SessionError::ParentBudget(parent.id))
    }

    async fn write_opened(
        &self,
        id: SessionId,
        event: AuditEvent,
        opened: SessionRec,
        now: DateTime<Utc>,
    ) -> Result<(u64, u64, String), SessionError> {
        let i = &self.inner;
        let log = i.dirs.create(id)?;
        i.writer.add_log(log_id(id), log).await?;
        let written = i
            .writer
            .write(Txn {
                appends: vec![AuditLog::op(event, now)?, op_after_audit(id, opened, now)],
                durability: Durability::Sync,
            })
            .await;
        match written {
            Ok(ack) => {
                if let Err(e) = i.audit.after_ack(&ack, now).await {
                    tracing::warn!(error = %e, "audit rotation failed after session.created");
                }
                Ok((
                    ack.assigned[0].seq,
                    ack.assigned[1].seq,
                    ack.assigned[1].hash.clone(),
                ))
            }
            Err(e) => {
                let _ = i.writer.remove_log(log_id(id)).await;
                Err(e.into())
            }
        }
    }

    fn may_see(by: Principal, created_by: Principal) -> Result<(), SessionError> {
        match by {
            Principal::Operator | Principal::Host | Principal::Kernel => Ok(()),
            Principal::Harness if created_by == Principal::Harness => Ok(()),
            _ => Err(SessionError::Forbidden),
        }
    }

    /// `calls` of the newest calls, at most 200: from memory, or from
    /// `read` (the log's, `SessionDirs::find_newest`) when the caller had to
    /// read them ([`Self::past_window`]).
    fn view(
        &self,
        state: &SessionState,
        calls: usize,
        read: Option<Vec<RecentCallView>>,
    ) -> SessionView {
        let snap = self.inner.ports.ctx.snapshot();
        let env = &state.envelope;
        SessionView::Full(Box::new(FullView {
            id: state.id,
            state: if state.closed.is_some() {
                "closed"
            } else {
                "open"
            },
            created_by: state.created_by,
            origin: state.origin.clone(),
            parent: state.parent,
            children: self.children(state.id),
            client_ref: state.client_ref.clone(),
            predecessor: state.predecessor,
            successor: None,
            mode: env.mode,
            created_at: state.created_at,
            expires_at: env.expires_at,
            closed: state.closed.clone(),
            envelope_current: env.generation == snap.generation
                && env.posture_digest == snap.posture_digest,
            envelope: env.clone(),
            taint: TaintView {
                sources: state.taint.sources().to_vec(),
                dropped: state.taint.dropped(),
            },
            usage: self.usage_of(state),
            budget: env.budget.clone(),
            calls_total: state.calls_total,
            recent_calls: read.unwrap_or_else(|| {
                state
                    .recent
                    .newest(calls.min(200))
                    .map(RecentCallView::of)
                    .collect()
            }),
        }))
    }

    /// Whether `id` is open (loaded or not).
    #[must_use]
    pub fn is_open(&self, id: SessionId) -> bool {
        self.open().sessions.contains_key(&id)
    }

    /// `GET /v2/sessions` (T03 §10 item 4): every open session, oldest
    /// first, from the index in memory: nothing is loaded, so an evicted
    /// session stays evicted. Operator and host only, as the endpoint
    /// table says; unpaginated, as at most `max_sessions` are open.
    ///
    /// # Errors
    /// `Forbidden`.
    pub fn list(&self, by: Principal) -> Result<Vec<ListedSession>, SessionError> {
        if !matches!(by, Principal::Operator | Principal::Host) {
            return Err(SessionError::Forbidden);
        }
        let mut open: Vec<ListedSession> = self
            .open()
            .sessions
            .values()
            .map(|e| &e.index)
            .filter(|i| !i.summary.closed)
            .map(|i| ListedSession {
                id: i.id,
                origin: i.summary.origin.clone(),
                created_at: i.summary.created_at,
                mode: i.summary.mode,
                tainted: i.summary.tainted,
                parent: i.parent,
                generation: i.summary.generation,
                expires_at: i.expires_at,
            })
            .collect();
        open.sort_by_key(|s| (s.created_at, s.id));
        Ok(open)
    }

    /// `POST /v2/sessions/claim` (T03 §4.8, T11 §4.5.4): the oldest call
    /// allowed within [`CLAIM_WINDOW_SECONDS`](super::claims::CLAIM_WINDOW_SECONDS)
    /// that `req` matches, in a session its filters take, not claimed
    /// before and neither run nor reported since: taken (single use), with
    /// the session's `client_ref` and the allowed `Execute`. An exec match
    /// whose argv was allowed only in another working directory answers
    /// that session with no call, and takes nothing.
    ///
    /// # Errors
    /// `Forbidden` (not the harness), `BadRequest`, `NoMatch`, storage
    /// failures.
    pub async fn claim(
        &self,
        by: Principal,
        req: ClaimRequest,
        now: DateTime<Utc>,
    ) -> Result<Claimed, SessionError> {
        if by != Principal::Harness {
            return Err(SessionError::Forbidden);
        }
        check_claim(&req)?;
        let hint = req.lisa_session_hint.as_ref().map(|h| format!("lisa:{h}"));
        let exec = matches!(req.matched, ClaimMatch::Exec { .. });
        loop {
            let (session, call) = {
                let mut open = self.open();
                let Open {
                    sessions, claims, ..
                } = &mut *open;
                let client_ref =
                    |s: SessionId| sessions.get(&s).and_then(|e| e.index.client_ref.clone());
                let fits = |s: SessionId| {
                    req.session.is_none_or(|only| only == s)
                        && hint
                            .as_ref()
                            .is_none_or(|h| client_ref(s).as_ref() == Some(h))
                };
                match claims.take(&req.matched, fits, now) {
                    Pick::Nothing => return Err(SessionError::NoMatch),
                    Pick::OtherCwd(session) => {
                        return Ok(Claimed {
                            session,
                            call: None,
                            client_ref: client_ref(session),
                            action: None,
                        });
                    }
                    Pick::Call(session, call) => (session, call),
                }
            };
            // Out of the table now: a call no longer claimable is dropped,
            // and the next match tried.
            if let Some(claimed) = self.claimable(session, call, exec).await? {
                return Ok(claimed);
            }
        }
    }

    /// The answer for claiming `call` of `session`, when it may still be
    /// claimed: the session open, the call allowed (when `exec`, the shim's
    /// with an `Execute`), not started by the executor and not reported.
    async fn claimable(
        &self,
        session: SessionId,
        call: CallId,
        exec: bool,
    ) -> Result<Option<Claimed>, SessionError> {
        let Some((slot, _)) = self.slot(session) else {
            return Ok(None);
        };
        let mut guard = slot.lock().await;
        match self.ready(session, &mut guard).await {
            Ok(()) => {}
            Err(SessionError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        }
        if guard.as_ref().is_none_or(|l| l.state.closed.is_some()) {
            return Ok(None);
        }
        let entry = match self.open_call(session, &mut guard, call).await {
            Ok(entry) => entry,
            Err(SessionError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let Some(entry) = entry.filter(|c| {
            c.decision.effect == Effect::Allow
                && c.consumed_by.is_none()
                && c.executed_at.is_none()
                && c.outcome.is_none()
                && (!exec || (c.execute.is_some() && c.tool == super::claims::SHIM_TOOL))
        }) else {
            return Ok(None);
        };
        Ok(Some(Claimed {
            session,
            call: Some(call),
            client_ref: guard.as_ref().and_then(|l| l.state.client_ref.clone()),
            action: entry.execute.map(|e| e.action),
        }))
    }

    /// T02's verdict on a harness change for the session that proposes it
    /// (T08-7, T08 §4.7): the session's envelope, mode, grants and taint,
    /// with the change's facts from T08 (never the request's own). Nothing
    /// is asked and nothing is recorded in the session: the change
    /// pipeline asks a person through a `change` item and keeps its own
    /// record. A session the harness did not create, or that is closed
    /// (still in memory or not) or unknown, is `NotFound` (one answer, no
    /// hint which). An open session whose envelope has expired gets a Deny
    /// verdict (`envelope_expired`), as everything does during an
    /// emergency stop (`stopped`).
    ///
    /// # Errors
    /// `NotFound`; storage failures.
    pub async fn judge_change(
        &self,
        id: SessionId,
        change: &andromeda_policy::ChangeFacts<'_>,
        now: DateTime<Utc>,
    ) -> Result<ChangeJudgement, SessionError> {
        let Some((slot, index)) = self.slot(id) else {
            return Err(SessionError::NotFound(id));
        };
        if index.created_by != Principal::Harness {
            return Err(SessionError::NotFound(id));
        }
        let mut guard = slot.lock().await;
        self.ready(id, &mut guard).await?;
        let live = guard.as_ref().ok_or(SessionError::NotFound(id))?;
        let state = &live.state;
        if state.closed.is_some() {
            return Err(SessionError::NotFound(id));
        }
        let req = CallRequest {
            call: CallId::new(),
            tool: "harness_change".into(),
            actions: vec![Action::HarnessChange {
                change: change.id,
                content_digest: change.content_digest.to_owned(),
                classification: change.classification.clone(),
            }],
            summary: format!("harness change {}", change.id),
            input_digest: change.content_digest.to_owned(),
        };
        let snap = self.inner.ports.ctx.snapshot();
        let session_usage = self.usage_of(state);
        let grant_usage = self.grant_usage_of(state);
        let mut ectx = Self::eval_ctx(&snap, state, &session_usage, &grant_usage, None, now);
        ectx.change = Some(change);
        let verdict = evaluate(&snap.rules, &state.envelope, &req, &ectx);
        Ok(ChangeJudgement {
            verdict,
            tainted: state.taint.is_tainted(),
            taint_sources: state.taint.sources().to_vec(),
        })
    }

    /// Whether the harness may read `id`'s audit (T03 §4.4.4): a session
    /// it created, open, or closed and readable. Anything else is `false`
    /// (someone else's, none, corrupt, unreadable), one answer for all, so
    /// the caller never learns that a session exists. An open session is
    /// answered from memory; any other is looked for in `closed/`, whose
    /// log is verified from genesis and folded: a whole-log read, so on the
    /// blocking pool under [`COLD_READS`], never on the caller's thread
    /// and never beside another whole-log read (#441 review).
    pub async fn harness_owns(&self, id: SessionId) -> bool {
        if let Some((_, index)) = self.slot(id) {
            return index.created_by == Principal::Harness;
        }
        self.read_log(id, ColdRead::WholeLog, move |d| {
            Ok(!d.is_corrupt(id)
                && d.load_closed(id)
                    .is_ok_and(|state| state.created_by == Principal::Harness))
        })
        .await
        // The permits are never closed: only a runtime shutting down.
        .unwrap_or(false)
    }

    /// `GET /v2/sessions/{id}?calls=<n>`: the harness sees the sessions it
    /// created; operator and host see all.
    ///
    /// # Errors
    /// `NotFound`, `Forbidden`, storage failures.
    pub async fn get(
        &self,
        by: Principal,
        id: SessionId,
        calls: usize,
    ) -> Result<SessionView, SessionError> {
        if let Some((slot, index)) = self.slot(id) {
            Self::may_see(by, index.created_by)?;
            let mut guard = slot.lock().await;
            match self.ready(id, &mut guard).await {
                Ok(()) => {
                    if let Some(live) = guard.as_ref() {
                        let Some(n) = Self::past_window(&live.state, calls) else {
                            return Ok(self.view(&live.state, calls, None));
                        };
                        // Under the session's lock: nothing is appended.
                        let seq = live.state.seq;
                        match self
                            .read_log(id, ColdRead::WholeLog, move |d| d.find_newest(id, n, seq))
                            .await
                        {
                            Ok(read) => return Ok(self.view(&live.state, calls, Some(read))),
                            Err(SessionStoreError::Corrupt { reason, .. }) => {
                                self.inner.writer.remove_log(log_id(id)).await?;
                                *guard = None;
                                return Err(self.set_aside(id, &reason).await);
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                }
                // Closed while this request waited: read it from `closed/`.
                Err(SessionError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        if self.inner.dirs.is_corrupt(id) {
            return Ok(SessionView::Corrupt { id });
        }
        match self.read_closed(id).await? {
            Some(state) => {
                Self::may_see(by, state.created_by)?;
                let read = match Self::past_window(&state, calls) {
                    None => None,
                    Some(n) => match self.closed_newest(id, n, state.seq).await? {
                        Some(read) => Some(read),
                        None => return Ok(SessionView::Corrupt { id }),
                    },
                };
                let mut view = self.view(&state, calls, read);
                if let (SessionView::Full(v), Some(r)) = (&mut view, web_ref(&state)) {
                    // Informational: a link that cannot be read shows none.
                    v.successor = self
                        .inner
                        .dirs
                        .read_link(r)
                        .ok()
                        .flatten()
                        .filter(|l| l.predecessor == Some(id))
                        .and_then(|l| l.successor);
                }
                Ok(view)
            }
            // Set aside just now (its log failed the check).
            None if self.inner.dirs.is_corrupt(id) => Ok(SessionView::Corrupt { id }),
            None => Err(SessionError::NotFound(id)),
        }
    }

    /// `GET ?calls=n` needs the log when `n` (at most 200) is more than the
    /// window keeps and calls have left it: the number to read.
    fn past_window(state: &SessionState, calls: usize) -> Option<usize> {
        let n = calls.min(200);
        (n > RECENT_CALLS && state.recent.older_count() > 0).then_some(n)
    }

    /// [`SessionDirs::find_newest`] for a closed session, under its
    /// closed-log lock; `None` when its log fails the check (set aside, as
    /// a read does).
    async fn closed_newest(
        &self,
        id: SessionId,
        n: usize,
        expected_seq: u64,
    ) -> Result<Option<Vec<RecentCallView>>, SessionError> {
        let lock = self.closed_lock(id);
        let read = {
            let _held = lock.lock().await;
            match self
                .read_log(id, ColdRead::WholeLog, move |d| {
                    d.find_newest(id, n, expected_seq)
                })
                .await
            {
                Ok(read) => Ok(Some(read)),
                Err(SessionStoreError::Corrupt { reason, .. }) => {
                    self.set_aside_closed(id, &reason).await.map(|()| None)
                }
                Err(e) => Err(e.into()),
            }
        };
        self.release_closed_lock(id, lock);
        read
    }

    /// `POST /v2/sessions/{id}/close`: closes the session and every open
    /// descendant (deepest first, `parent_closed`), and gives each subagent's
    /// unused share back to its parent. Idempotent.
    ///
    /// From the moment it starts, no child can be created below the
    /// session; each descendant closes only once it has no open child, so
    /// a child created just before is closed (and settled) first.
    ///
    /// # Errors
    /// `NotFound`, `Forbidden`, `BadRequest`, storage failures.
    pub async fn close(
        &self,
        by: Principal,
        id: SessionId,
        message: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<CloseAck, SessionError> {
        self.detached(move |s| async move { s.close_inner(by, id, message, now).await })
            .await
    }

    async fn close_inner(
        &self,
        by: Principal,
        id: SessionId,
        message: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<CloseAck, SessionError> {
        let message = message.map(|m| self.scrub(&m));
        if message.as_ref().is_some_and(|m| m.chars().count() > 200) {
            return Err(SessionError::BadRequest("message".into()));
        }
        let reason = match by {
            Principal::Harness => CloseReason::Harness,
            Principal::Operator => CloseReason::Operator,
            Principal::Kernel => CloseReason::Expired,
            _ => return Err(SessionError::Forbidden),
        };
        let Some((_, index)) = self.slot(id) else {
            return self.closed_ack(by, id).await;
        };
        Self::may_see(by, index.created_by)?;
        if by == Principal::Harness && index.created_by != Principal::Harness {
            return Err(SessionError::Forbidden);
        }
        self.close_cascading(id, by, reason, message, now).await
    }

    /// Close `id` and, first, every open descendant (`parent_closed`).
    async fn close_cascading(
        &self,
        id: SessionId,
        by: Principal,
        reason: CloseReason,
        message: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<CloseAck, SessionError> {
        self.open().closing.insert(id);
        let _closing = Closing { service: self, id };
        let mut cascade = Vec::new();
        loop {
            self.close_below(id, &mut cascade, now).await?;
            match self
                .close_one(id, by, reason, message.clone(), cascade.clone(), None, now)
                .await
            {
                Ok(Some(ack)) => return Ok(ack),
                // A child registered after the last pass: close it first.
                Ok(None) => {}
                Err(SessionError::NotFound(_)) => return self.closed_ack(by, id).await,
                Err(e) => return Err(e),
            }
        }
    }

    /// Close every open descendant of `id`, deepest first, until none is
    /// left; each closes only without open children of its own.
    async fn close_below(
        &self,
        id: SessionId,
        cascade: &mut Vec<SessionId>,
        now: DateTime<Utc>,
    ) -> Result<(), SessionError> {
        loop {
            let below = self.descendants(id);
            if below.is_empty() {
                return Ok(());
            }
            for child in below {
                match self
                    .close_one(
                        child,
                        Principal::Kernel,
                        CloseReason::ParentClosed,
                        None,
                        vec![],
                        None,
                        now,
                    )
                    .await
                {
                    Ok(Some(_)) => {
                        if !cascade.contains(&child) {
                            cascade.push(child);
                        }
                    }
                    Ok(None) | Err(SessionError::NotFound(_)) => {}
                    Err(e) => return Err(e),
                }
            }
        }
    }

    /// Work in flight: an execution started (`executed`) without an
    /// outcome yet, until its own wall-time limit plus
    /// [`EXEC_OUTCOME_GRACE_SECONDS`] has passed (a killed shim or a crashed
    /// harness never reports, and must not hold the share until the
    /// envelope expires); or a reservation not settled (a model request,
    /// an execution's bound). The calls in memory are the window and the
    /// older ones pinned for this (`CallEntry::pinned`, T03 §4.7.2).
    fn busy(&self, state: &SessionState, now: DateTime<Utc>) -> bool {
        state
            .recent
            .all()
            .any(|c| c.consumed_by.is_some() && c.outcome.is_none() && now < c.in_flight_until())
            || self.inner.usage.has_open_reservation(state.id)
    }

    /// Close the subagent sessions that have had no record for
    /// `subagent_idle_close_seconds`, deepest first, and give back what they
    /// did not use (Q14 (b), T03 §4.5). A session with an open child, work
    /// in flight, or a record after the cutoff (checked under its lock) is
    /// kept. T03-8 `maintain` calls it; until then nothing does.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn close_idle(&self, now: DateTime<Utc>) -> Result<Vec<CloseAck>, SessionError> {
        self.detached(move |s| async move { s.close_idle_inner(now).await })
            .await
    }

    async fn close_idle_inner(&self, now: DateTime<Utc>) -> Result<Vec<CloseAck>, SessionError> {
        let secs = self.inner.cfg.subagent_idle_close_seconds;
        let Some(cutoff) = i64::try_from(secs)
            .ok()
            .filter(|s| *s > 0)
            .and_then(chrono::TimeDelta::try_seconds)
            .and_then(|d| now.checked_sub_signed(d))
        else {
            return Ok(vec![]);
        };
        let mut idle: Vec<(u32, SessionId)> = {
            let open = self.open();
            open.sessions
                .values()
                .filter(|e| e.index.parent.is_some() && e.index.active_at <= cutoff)
                .map(|e| e.index.id)
                .collect::<Vec<_>>()
        }
        .into_iter()
        .map(|id| (self.depth(id), id))
        .collect();
        idle.sort_by_key(|a| std::cmp::Reverse(a.0));
        let mut closed = Vec::new();
        for (_, id) in idle {
            match self
                .close_one(
                    id,
                    Principal::Kernel,
                    CloseReason::Idle,
                    None,
                    vec![],
                    Some(cutoff),
                    now,
                )
                .await
            {
                Ok(Some(ack)) => closed.push(ack),
                Ok(None) | Err(SessionError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(closed)
    }

    /// The answer for a session that is already closed.
    async fn closed_ack(&self, by: Principal, id: SessionId) -> Result<CloseAck, SessionError> {
        let state = self
            .read_closed(id)
            .await?
            .ok_or(SessionError::NotFound(id))?;
        Self::may_see(by, state.created_by)?;
        let c = state.closed.ok_or(SessionError::NotFound(id))?;
        Ok(CloseAck {
            session: id,
            closed_at: c.at,
            closed_by: c.by,
            reason: c.reason,
            cascade: c.cascade,
            audit_seq: None,
        })
    }

    /// Close one session that has no open child, checked under its lock
    /// (children are created under their parent's lock); `None` when it
    /// still has one. With `idle_since`, also `None` unless it is still
    /// open, has had no record after that time and has no work in flight
    /// (an execution started and not reported, or an open reservation).
    #[allow(clippy::too_many_arguments)] // the close record's fields
    async fn close_one(
        &self,
        id: SessionId,
        by: Principal,
        reason: CloseReason,
        message: Option<String>,
        cascade: Vec<SessionId>,
        idle_since: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<Option<CloseAck>, SessionError> {
        let i = &self.inner;
        let Some((slot, _)) = self.slot(id) else {
            return Err(SessionError::NotFound(id));
        };
        let mut guard = slot.lock().await;
        self.ready(id, &mut guard).await?;
        if !self.children(id).is_empty() {
            return Ok(None);
        }
        let live = guard.as_mut().ok_or(SessionError::NotFound(id))?;
        let state = &mut live.state;
        // A subagent already closed in memory (its close failed after the
        // record) is finished here too, so its share is released.
        if let Some(cutoff) = idle_since
            && state.closed.is_none()
            && (state.active_at > cutoff || self.busy(state, now))
        {
            return Ok(None);
        }
        // A Web session, closed for whatever reason: its link (with all of
        // its taint) is written before `closed`, so its reference is never
        // free without it; finishing a close merges taint added since
        // (T03 §4.8). A `client_ref` names one conversation.
        self.link_closing(state, now).await?;
        let mut audit_seq = None;
        if state.closed.is_none() {
            let mut event = AuditEvent::new("session.closed", by, "session closed");
            event.session = Some(id);
            event.data = serde_json::json!({
                "reason": reason,
                "by": by,
                "cascade": cascade,
                "client_ref": web_ref(state),
            });
            let rec = SessionRec::Closed(ClosedRec {
                reason,
                by,
                message,
                cascade,
                audit_seq: 0,
            });
            audit_seq = Some(
                self.append(state, event, rec, Durability::Sync, now)
                    .await?,
            );
        }
        // Its unused share goes back to its parent.
        for (aid, a) in i.usage.allocations() {
            if a.child == id {
                let actual = self.spent_from(state, &a);
                i.usage
                    .release(&aid, &actual, SettledBy::Released, now)
                    .await?;
            }
        }
        let head = i.writer.remove_log(log_id(id)).await?;
        let filed = i.dirs.write_checkpoint(state, &head).and_then(|()| {
            crash_point!(S1);
            i.dirs.move_to_closed(id)
        });
        let closed = state.closed.clone();
        // The writer has let go of the log, so what is in memory is no use
        // to a later request either way. When the session could not be
        // filed, the next one reads the disk again (`ready`): the log goes
        // back to the writer and the close is finished, or the directory is
        // found in `closed/` (moved, its parent not synced).
        *guard = None;
        filed?;
        let closed = closed.ok_or(SessionError::NotFound(id))?;
        drop(guard);
        self.open().remove(id);
        // Its approvals end with it (F04 §5.2); the close stands either way.
        if let Err(e) = i.ports.approvals.session_closed(id).await {
            tracing::warn!(session = %id, error = %e, "the closed session's approvals were not cancelled");
        }
        Ok(Some(CloseAck {
            session: id,
            closed_at: closed.at,
            closed_by: closed.by,
            reason: closed.reason,
            cascade: closed.cascade,
            audit_seq,
        }))
    }

    /// `POST /v2/sessions/{id}/taint`: record the sources (all of them,
    /// so the fold reproduces the dropped count), also on a closed
    /// session, and append them to every open ancestor with `via_child`
    /// (a closed ancestor is skipped, the ones above it still get them).
    ///
    /// # Errors
    /// `BadRequest` (1–16 sources, references of 1–256 characters),
    /// `NotFound`, `Forbidden`, storage failures.
    pub async fn taint(
        &self,
        by: Principal,
        id: SessionId,
        inputs: Vec<TaintInput>,
        now: DateTime<Utc>,
    ) -> Result<TaintAck, SessionError> {
        self.detached(move |s| async move { s.taint_inner(by, id, inputs, now).await })
            .await
    }

    async fn taint_inner(
        &self,
        by: Principal,
        id: SessionId,
        inputs: Vec<TaintInput>,
        now: DateTime<Utc>,
    ) -> Result<TaintAck, SessionError> {
        if !(1..=16).contains(&inputs.len()) {
            return Err(SessionError::BadRequest("sources: 1 to 16".into()));
        }
        let sources: Vec<TaintSource> = inputs
            .into_iter()
            .map(|s| TaintSource {
                kind: s.kind,
                reference: self.scrub(&s.reference),
                call: s.call,
                at: now,
            })
            .collect();
        if sources
            .iter()
            .any(|s| s.reference.is_empty() || s.reference.chars().count() > 256)
        {
            return Err(SessionError::BadRequest(
                "reference: 1 to 256 characters".into(),
            ));
        }
        let mut parent = None;
        let mut open = None;
        if let Some((slot, index)) = self.slot(id) {
            Self::may_see(by, index.created_by)?;
            parent = index.parent;
            let mut guard = Arc::clone(&slot).lock_owned().await;
            match self.ready(id, &mut guard).await {
                Ok(()) if guard.is_some() => open = Some(guard),
                // Closed while this request waited: the closed log takes it.
                Ok(()) | Err(SessionError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        // The session and its open ancestors in one transaction (T03-12),
        // a closed session's log in `closed/` too.
        let Up {
            own,
            ancestors,
            closed_root,
            ..
        } = if let Some(guard) = open {
            self.taint_up(id, Some(guard), None, parent, by, &sources, now)
                .await?
        } else {
            self.taint_closed(by, id, &sources, now).await?
        };
        let own = own.ok_or(SessionError::NotFound(id))?;
        let (taint, audit_seq) = (own.taint, own.audit_seq);
        let mut propagated_to = Vec::new();
        if let Some(r) = own.closed_ref
            && let Some(successor) = self.pass_on(&r, id, &sources, now).await?
        {
            propagated_to.push(successor);
        }
        propagated_to.extend(ancestors);
        if let Some((r, root)) = closed_root
            && let Some(successor) = self.pass_on(&r, root, &sources, now).await?
        {
            propagated_to.push(successor);
        }
        Ok(TaintAck {
            session: id,
            tainted: taint.is_tainted(),
            sources: taint.sources().len(),
            dropped: taint.dropped(),
            propagated_to,
            audit_seq,
        })
    }

    /// Record `sources` on `id` (when its locked state is given, as `by`;
    /// or its closed state, whose log the writer holds) and on every open
    /// ancestor (`via_child`, by the kernel) in one synced transaction
    /// (T03-12): a write or sync failure leaves none of them changed. Its
    /// records go highest ancestor first, the session itself last, and the
    /// writer syncs logs in the order it first wrote them: whatever part a
    /// crash keeps, a session never keeps the taint an ancestor of it lost.
    /// Locks are taken upwards from `id`. A closed ancestor is skipped and
    /// the ones above it still get them; the first closed Web root met is
    /// returned, its successor gets them through its link (`pass_on`).
    #[allow(clippy::too_many_arguments)] // the reported session, open or closed
    async fn taint_up(
        &self,
        id: SessionId,
        own: Option<OwnedMutexGuard<Option<Live>>>,
        closed: Option<&mut SessionState>,
        parent: Option<SessionId>,
        by: Principal,
        sources: &[TaintSource],
        now: DateTime<Utc>,
    ) -> Result<Up, SessionError> {
        // A closed Web root above: its conversation goes on in a successor,
        // which must get this taint too (review blocker 1, #208).
        let mut closed_root: Option<(String, SessionId)> = None;
        let web = |index: &IndexEntry| index.client_ref.clone().filter(|_| index.parent.is_none());
        let mut held: Vec<OwnedMutexGuard<Option<Live>>> = own.into_iter().collect();
        let mut ancestors = Vec::new();
        let mut at = parent;
        while let Some(ancestor) = at {
            if let Some((slot, index)) = self.slot(ancestor) {
                at = index.parent;
                let mut guard = Arc::clone(&slot).lock_owned().await;
                match self.ready(ancestor, &mut guard).await {
                    Ok(()) => {}
                    // Closed (and moved) while this request waited.
                    Err(SessionError::NotFound(_)) => {
                        closed_root = closed_root.or(web(&index).map(|r| (r, ancestor)));
                        continue;
                    }
                    Err(e) => return Err(e),
                }
                match guard.as_ref() {
                    Some(live) if live.state.closed.is_none() => {
                        held.push(guard);
                        ancestors.push(ancestor);
                    }
                    Some(_) => closed_root = closed_root.or(web(&index).map(|r| (r, ancestor))),
                    None => {}
                }
            } else {
                // A closed ancestor is skipped; its own parent may be open.
                // An I/O error is a 503 and nothing is recorded, the
                // session's own taint neither (one transaction): the harness
                // retries. A corrupt or deleted ancestor ends the chain, its
                // parent is unknown. Its log is folded whole: on the
                // blocking pool under `COLD_READS`, keeping only its Web
                // reference and parent (#441 review).
                at = match self
                    .read_log(ancestor, ColdRead::WholeLog, move |d| {
                        d.load_closed(ancestor)
                            .map(|state| (web_ref(&state).map(str::to_owned), state.parent))
                    })
                    .await
                {
                    Ok((web, parent)) => {
                        if let Some(r) = web {
                            closed_root = closed_root.or(Some((r, ancestor)));
                        }
                        parent
                    }
                    Err(SessionStoreError::Corrupt { .. } | SessionStoreError::NotFound(_)) => {
                        tracing::warn!(
                            session = %id,
                            ancestor = %ancestor,
                            "taint not propagated past an ancestor whose log is unusable"
                        );
                        None
                    }
                    Err(e) => return Err(e.into()),
                };
            }
        }
        let mut parts = Vec::with_capacity(held.len() + 1);
        for guard in held.iter_mut().rev() {
            let state = &mut guard.as_mut().ok_or(SessionError::NotFound(id))?.state;
            let (who, via_child) = if state.id == id {
                (by, None)
            } else {
                (Principal::Kernel, Some(id))
            };
            let (event, rec) = Self::taint_parts(state, who, sources, via_child, None)?;
            parts.push((state, event, rec));
        }
        if let Some(state) = closed {
            let (event, rec) = Self::taint_parts(state, by, sources, None, None)?;
            parts.push((state, event, rec));
        }
        if parts.is_empty() {
            return Ok(Up {
                own: None,
                last_seq: None,
                ancestors,
                closed_root,
            });
        }
        let seqs = self.append_many(parts, Durability::Sync, now).await?;
        let own = held
            .first()
            .and_then(|g| g.as_ref())
            .filter(|live| live.state.id == id)
            .map(|live| Own {
                taint: live.state.taint.clone(),
                // `parts` ran from the top down: the session's is last.
                audit_seq: *seqs.last().unwrap_or(&0),
                closed_ref: live
                    .state
                    .closed
                    .is_some()
                    .then(|| web_ref(&live.state).map(str::to_owned))
                    .flatten(),
            });
        Ok(Up {
            own,
            last_seq: seqs.last().copied(),
            ancestors,
            closed_root,
        })
    }

    /// The `session.tainted` audit record and `tainted` session record that
    /// add `sources` to `state`.
    fn taint_parts(
        state: &SessionState,
        by: Principal,
        sources: &[TaintSource],
        via_child: Option<SessionId>,
        via_predecessor: Option<SessionId>,
    ) -> Result<(AuditEvent, SessionRec), SessionError> {
        let mut after = state.taint.clone();
        for s in sources {
            after
                .record(s.clone())
                .map_err(|e| SessionError::BadRequest(e.to_string()))?;
        }
        let mut event = AuditEvent::new("session.tainted", by, "session read untrusted content");
        event.session = Some(state.id);
        event.data = serde_json::json!({
            "sources": sources
                .iter()
                .map(|s| serde_json::json!({"kind": s.kind, "reference": s.reference, "call": s.call}))
                .collect::<Vec<_>>(),
            "via_child": via_child,
            "via_predecessor": via_predecessor,
            "total_sources": after.sources().len(),
            "dropped": after.dropped(),
        });
        let rec = SessionRec::Tainted(TaintedRec {
            sources: sources.to_vec(),
            via_child,
            via_predecessor,
            dropped_total: after.dropped(),
            audit_seq: 0,
        });
        Ok((event, rec))
    }

    async fn add_taint(
        &self,
        state: &mut SessionState,
        by: Principal,
        sources: &[TaintSource],
        via_child: Option<SessionId>,
        via_predecessor: Option<SessionId>,
        now: DateTime<Utc>,
    ) -> Result<u64, SessionError> {
        let (event, rec) = Self::taint_parts(state, by, sources, via_child, via_predecessor)?;
        self.append(state, event, rec, Durability::Sync, now).await
    }

    /// The lock for changes to the link of `client_ref`.
    fn link_lock(&self, client_ref: &str) -> Arc<Mutex<()>> {
        Arc::clone(
            self.open()
                .link_locks
                .entry(client_ref.to_owned())
                .or_default(),
        )
    }

    /// Forget a link's lock once nobody else holds it.
    fn release_link_lock(&self, client_ref: &str, lock: Arc<Mutex<()>>) {
        drop(lock);
        let mut open = self.open();
        if open
            .link_locks
            .get(client_ref)
            .is_some_and(|l| Arc::strong_count(l) == 1)
        {
            open.link_locks.remove(client_ref);
        }
    }

    /// Write the link of a closing Web session (T03 §4.8): its taint
    /// merged with what the link already holds (a successor inherited it,
    /// and late taint may have been added since), so the link never loses
    /// a source.
    async fn link_closing(
        &self,
        state: &SessionState,
        now: DateTime<Utc>,
    ) -> Result<(), SessionError> {
        let Some(r) = web_ref(state) else {
            return Ok(());
        };
        let lock = self.link_lock(r);
        let result = async {
            let _held = lock.lock().await;
            let dirs = &self.inner.dirs;
            let old = dirs.read_link(r)?;
            let mut taint = state.taint.clone();
            if let Some(old) = &old {
                merge_taint(&mut taint, &old.taint).map_err(|reason| {
                    SessionStoreError::Corrupt {
                        id: old.predecessor.unwrap_or(state.id),
                        reason,
                    }
                })?;
            }
            let successor = old
                .filter(|o| o.predecessor == Some(state.id))
                .and_then(|o| o.successor);
            dirs.write_link(&RefLink {
                v: 1,
                client_ref: r.to_owned(),
                predecessor: Some(state.id),
                closed_at: Some(state.closed.as_ref().map_or(now, |c| c.at)),
                taint,
                successor,
            })?;
            Ok(())
        }
        .await;
        self.release_link_lock(r, lock);
        result
    }

    /// The link of a Web session whose log failed a check or is gone: an
    /// `unknown` source naming it, merged into whatever the link held. An
    /// open session (`holder`) was the newest under its reference, so the
    /// next session continues from it; a closed one only adds the source
    /// (`SessionDirs::link_unknown`).
    async fn link_unreadable(
        &self,
        client_ref: &str,
        id: SessionId,
        holder: bool,
    ) -> Result<(), SessionError> {
        let lock = self.link_lock(client_ref);
        let result = {
            let _held = lock.lock().await;
            self.inner
                .dirs
                .link_unknown(client_ref, id, holder, Utc::now())
        };
        self.release_link_lock(client_ref, lock);
        result.map_err(SessionError::from)
    }

    /// Late taint of a closed Web session `from`: added to its
    /// reference's link (under the link's lock, so a successor being
    /// created reads it or is registered before), then to the session that
    /// holds the reference now, if any (`via_predecessor`). Returns that
    /// session. The link is there from the reference's first creation on
    /// (the holder marker) and every close writes it, so it is missing only
    /// when an operator deleted it, which restarts the conversation clean
    /// (T03 §4.8): then nothing is passed on and no link is made.
    async fn pass_on(
        &self,
        client_ref: &str,
        from: SessionId,
        sources: &[TaintSource],
        now: DateTime<Utc>,
    ) -> Result<Option<SessionId>, SessionError> {
        let lock = self.link_lock(client_ref);
        let linked = async {
            let _held = lock.lock().await;
            let dirs = &self.inner.dirs;
            let Some(mut link) = dirs.read_link(client_ref)? else {
                return Ok(false);
            };
            let mut added = TaintState::default();
            for s in sources {
                added
                    .record(s.clone())
                    .map_err(|e| SessionError::BadRequest(e.to_string()))?;
            }
            merge_taint(&mut link.taint, &added).map_err(SessionError::BadRequest)?;
            dirs.write_link(&link)?;
            Ok::<bool, SessionError>(true)
        }
        .await;
        self.release_link_lock(client_ref, lock);
        // No link: deleted by an operator, the conversation restarted.
        if !linked? {
            return Ok(None);
        }
        let holder = match self.open().refs.get(client_ref) {
            Some(RefSlot::Open(s)) if *s != from => Some(*s),
            _ => None,
        };
        let Some((holder, (slot, _))) = holder.and_then(|h| self.slot(h).map(|s| (h, s))) else {
            return Ok(None);
        };
        let mut guard = slot.lock().await;
        match self.ready(holder, &mut guard).await {
            Ok(()) => {}
            Err(SessionError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        }
        let Some(live) = guard.as_mut() else {
            return Ok(None);
        };
        if live.state.closed.is_some() {
            // It closed too: its own link took the merged taint.
            return Ok(None);
        }
        self.add_taint(
            &mut live.state,
            Principal::Kernel,
            sources,
            None,
            Some(from),
            now,
        )
        .await?;
        Ok(Some(holder))
    }

    /// The lock for late appends to a closed session's log.
    fn closed_lock(&self, id: SessionId) -> Arc<Mutex<()>> {
        Arc::clone(self.open().closed_locks.entry(id).or_default())
    }

    /// Forget a closed session's lock once nobody else holds it.
    fn release_closed_lock(&self, id: SessionId, lock: Arc<Mutex<()>>) {
        drop(lock);
        let mut open = self.open();
        if open
            .closed_locks
            .get(&id)
            .is_some_and(|l| Arc::strong_count(l) == 1)
        {
            open.closed_locks.remove(&id);
        }
    }

    /// A late taint of the closed session `id` (T03 §4.8): its log in
    /// `closed/` takes it in the same transaction as its open ancestors
    /// (`taint_up`, T03-12), its record last, under the session's
    /// closed-log lock from load to release, so two late appends never
    /// write from the same head. No session lock is held while the
    /// closed-log lock is awaited, and nothing waits for a closed-log lock
    /// while holding a session lock, so taking the ancestors' locks under
    /// it cannot deadlock.
    async fn taint_closed(
        &self,
        by: Principal,
        id: SessionId,
        sources: &[TaintSource],
        now: DateTime<Utc>,
    ) -> Result<Up, SessionError> {
        let lock = self.closed_lock(id);
        let result = async {
            let _held = lock.lock().await;
            let i = &self.inner;
            let Some(mut state) = self.read_closed_locked(id).await? else {
                return Err(SessionError::NotFound(id));
            };
            Self::may_see(by, state.created_by)?;
            self.add_closed_log(id).await?;
            let parent = state.parent;
            let up = self
                .taint_up(id, None, Some(&mut state), parent, by, sources, now)
                .await;
            let removed = i.writer.remove_log(log_id(id)).await;
            let up = up?;
            removed?;
            Ok(Up {
                own: Some(Own {
                    taint: state.taint.clone(),
                    audit_seq: up.last_seq.unwrap_or_default(),
                    closed_ref: web_ref(&state).map(str::to_owned),
                }),
                ..up
            })
        }
        .await;
        self.release_closed_lock(id, lock);
        result
    }

    /// A closed session's state from `closed/`, its chain verified from
    /// genesis; `None` when there is none to read. A log that fails the
    /// check (startup checks a closed log only from its close checkpoint,
    /// T03 §4.9.1) is handled as a corrupt open log is (§4.3.4):
    /// `session.closed{reason:"corrupt"}` audited, a Web session's link
    /// given an `unknown` source, the log set aside in place. It then reads
    /// as one set aside at startup: `None` here, the `Corrupt` view to
    /// `GET`, never a storage error on every read. The caller holds the
    /// session's closed-log lock.
    async fn read_closed_locked(
        &self,
        id: SessionId,
    ) -> Result<Option<SessionState>, SessionError> {
        // A whole-log read (verified from genesis and folded): on the
        // blocking pool under `COLD_READS`, as the cold path's.
        let reason = match self
            .read_log(id, ColdRead::WholeLog, move |d| d.load_closed(id))
            .await
        {
            Ok(state) => return Ok(Some(state)),
            Err(SessionStoreError::NotFound(_)) => return Ok(None),
            Err(SessionStoreError::Corrupt { reason, .. }) => reason,
            Err(e) => return Err(e.into()),
        };
        self.set_aside_closed(id, &reason).await?;
        Ok(None)
    }

    /// A closed session's log failed a check when read: audited, a Web
    /// session's link given an `unknown` source, the log set aside in
    /// place. The caller holds the session's closed-log lock.
    async fn set_aside_closed(&self, id: SessionId, reason: &str) -> Result<(), SessionError> {
        let i = &self.inner;
        let event = Self::corrupt_event(id, reason);
        i.audit.append(event, Durability::Sync, Utc::now()).await?;
        if let Some(r) = i.dirs.closed_web_ref(id) {
            self.link_unreadable(&r, id, false).await?;
        }
        i.dirs.set_aside_closed(id)?;
        Ok(())
    }

    /// `call`'s entry in an open session: in memory, or, for a call the
    /// window may have dropped (`RecentCalls::may_be_older`), read from
    /// its log (the cold path, T03 §4.7.2). Any other ID is a call the
    /// session never had, known without reading anything, so a new call
    /// costs what it did before (but for the filter's rare false positive,
    /// which reads the log and finds nothing). A log that fails the check on the cold path is handled
    /// as at load (§4.3.4): the writer lets go of it, the session leaves
    /// memory and is set aside (audited, a Web link given an `unknown`
    /// source), and the caller gets `NotFound`.
    async fn open_call(
        &self,
        id: SessionId,
        live: &mut Option<Live>,
        call: CallId,
    ) -> Result<Option<CallEntry>, SessionError> {
        use super::callindex::{Fault, Lookup};
        let state = &live.as_ref().ok_or(SessionError::NotFound(id))?.state;
        let recent = &state.recent;
        if let Some(entry) = recent.get(call) {
            return Ok(Some(entry.clone()));
        }
        if !recent.may_be_older(call) {
            return Ok(None);
        }
        // Through the call index (T03 §4.4.6): an answer only from sidecar
        // blocks that hash to the kernel's values and log blocks that match
        // its hashes, the tail ending at the writer's last acknowledged
        // record; otherwise the verified full scan below, which rebuilds
        // the index. Both are cold reads ([`Self::read_log`]); the filter
        // may hold a call the session never had (a false positive), and
        // the log, read to the session's own seq, decides.
        let seq = state.seq;
        let held = state.calls.get().cloned();
        let looked = match held {
            Some(index) => Some(
                self.read_log(id, ColdRead::Index, move |d| {
                    Ok(index.lookup(&d.open_dir(id), call))
                })
                .await?,
            ),
            None => None,
        };
        let (mismatched, missing) = match looked {
            Some(Ok(Lookup::Answer(found))) => return Ok(found.map(|e| *e)),
            Some(Ok(Lookup::Sidecar {
                mismatched,
                missing,
            })) => (mismatched, missing),
            Some(Err(Fault::Corrupt(reason))) => {
                return Err(self.corrupt_cold(id, live, &reason).await);
            }
            Some(Err(Fault::Io(path, source))) => {
                return Err(SessionStoreError::Io { path, source }.into());
            }
            None => (0, 0),
        };
        match self
            .read_log(id, ColdRead::WholeLog, move |d| {
                d.find_call_building(id, call, seq)
            })
            .await
        {
            Ok((found, builder)) => {
                self.rebuilt(id, live, &builder, mismatched, missing)
                    .await?;
                Ok(found)
            }
            Err(SessionStoreError::Corrupt { reason, .. }) => {
                Err(self.corrupt_cold(id, live, &reason).await)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// A log that failed its check on the cold path: handled as at load
    /// (§4.3.4): the writer lets go of it, the session leaves memory and is
    /// set aside; the caller gets `NotFound`.
    async fn corrupt_cold(
        &self,
        id: SessionId,
        live: &mut Option<Live>,
        reason: &str,
    ) -> SessionError {
        if let Err(e) = self.inner.writer.remove_log(log_id(id)).await {
            return e.into();
        }
        *live = None;
        self.set_aside(id, reason).await
    }

    /// After a verified full scan of an open session's log: its call index
    /// from that pass, its sidecar rewritten where it was missing or wrong.
    /// The new anchors must be the ones the kernel held (else the log was
    /// rewritten under them: set aside) and end at the session's last
    /// record. `mismatched` sidecar blocks are audited
    /// (`session.index_rebuilt`, with a running count per session since
    /// start, and the blocks rewritten); a missing sidecar alone is rebuilt
    /// silently.
    async fn rebuilt(
        &self,
        id: SessionId,
        live: &mut Option<Live>,
        builder: &super::callindex::Builder,
        mismatched: usize,
        missing: usize,
    ) -> Result<(), SessionError> {
        let state = &mut live.as_mut().ok_or(SessionError::NotFound(id))?.state;
        let fresh = builder.index();
        let disagrees = match (&fresh, state.calls.get()) {
            (Some(f), _) if f.last_seq() != state.seq => {
                Some("the log does not end at the session's last record")
            }
            (Some(f), Some(held)) if !held.same_anchors(f) => {
                Some("the log does not match the hashes the kernel holds")
            }
            _ => None,
        };
        if let Some(reason) = disagrees {
            return Err(self.corrupt_cold(id, live, reason).await);
        }
        let blocks = mismatched + missing;
        if let Err(e) = builder.write(&self.inner.dirs.open_dir(id)) {
            tracing::warn!(session = %id, error = ?e, "the call index sidecar could not be rewritten");
        }
        state.calls.set(fresh);
        if mismatched > 0 {
            self.audit_index_rebuilt(id, blocks, Utc::now()).await;
        }
        Ok(())
    }

    /// The same for a closed session read from `closed/` (`state`), under
    /// the caller's closed-log lock; a log that fails the check is set
    /// aside as a read does, and the session is `NotFound`.
    async fn closed_call(
        &self,
        id: SessionId,
        state: &SessionState,
        call: CallId,
    ) -> Result<Option<CallEntry>, SessionError> {
        if let Some(entry) = state.recent.get(call) {
            return Ok(Some(entry.clone()));
        }
        if !state.recent.may_be_older(call) {
            return Ok(None);
        }
        let seq = state.seq;
        match self
            .read_log(id, ColdRead::WholeLog, move |d| d.find_call(id, call, seq))
            .await
        {
            Ok(found) => Ok(found),
            Err(SessionStoreError::Corrupt { reason, .. }) => {
                self.set_aside_closed(id, &reason).await?;
                Err(SessionError::NotFound(id))
            }
            Err(SessionStoreError::NotFound(_)) => Err(SessionError::NotFound(id)),
            Err(e) => Err(e.into()),
        }
    }

    /// A log read: on the blocking pool, so it holds no runtime worker, and
    /// under its permit ([`COLD_READS`] for a whole-log read, 0.29 / 0.34 s
    /// at 20 000 calls on M0, a closed session's lookup two of them in
    /// 0.46 / 0.37 s; [`INDEX_READS`] for an index lookup), so the memory
    /// reads hold is bounded. The permit belongs to the blocking
    /// read, not to this future: a caller that is cancelled (its future
    /// dropped) leaves the read running and the permit held until it ends
    /// (#406 review). The cold path's callers still hold the session's lock
    /// (or its closed-log lock), so that session's other requests wait
    /// (T03 §4.7.2).
    async fn read_log<T: Send + 'static>(
        &self,
        id: SessionId,
        kind: ColdRead,
        read: impl FnOnce(&SessionDirs) -> Result<T, SessionStoreError> + Send + 'static,
    ) -> Result<T, SessionStoreError> {
        let closed = |e: tokio::sync::AcquireError| SessionStoreError::Io {
            path: self.inner.dirs.open_dir(id),
            source: std::io::Error::other(e),
        };
        let permits = match kind {
            ColdRead::WholeLog => &self.inner.cold_reads,
            ColdRead::Index => &self.inner.index_reads,
        };
        // Never closed.
        let permit = Arc::clone(permits).acquire_owned().await.map_err(closed)?;
        let inner = Arc::clone(&self.inner);
        let blocking = move || {
            let _permit = permit;
            #[cfg(feature = "fault-injection")]
            let _gauge = ColdGauge::enter(match kind {
                ColdRead::WholeLog => &inner.cold_gauge,
                ColdRead::Index => &inner.index_gauge,
            });
            #[cfg(feature = "fault-injection")]
            if kind == ColdRead::WholeLog {
                let (held, released) = &inner.cold_hold;
                let mut held = held.lock().unwrap_or_else(PoisonError::into_inner);
                while held.stops(id) {
                    held = released.wait(held).unwrap_or_else(PoisonError::into_inner);
                }
            }
            read(&inner.dirs)
        };
        match tokio::task::spawn_blocking(blocking).await {
            Ok(result) => result,
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            // Cancelled: only when the runtime shuts down.
            Err(e) => Err(SessionStoreError::Io {
                path: self.inner.dirs.open_dir(id),
                source: std::io::Error::other(e),
            }),
        }
    }

    /// [`Self::read_closed_locked`] under the closed-log lock, so two
    /// reads of a log that fails its check set it aside (and audit it) once.
    async fn read_closed(&self, id: SessionId) -> Result<Option<SessionState>, SessionError> {
        let lock = self.closed_lock(id);
        let read = {
            let _held = lock.lock().await;
            self.read_closed_locked(id).await
        };
        self.release_closed_lock(id, lock);
        read
    }

    /// Give the writer the log of the closed session `id` for a late
    /// append, under its closed-log lock. One an earlier late append could
    /// not take back (the writer was failed then, so its removal failed)
    /// is taken back first and added again from disk.
    async fn add_closed_log(&self, id: SessionId) -> Result<(), SessionError> {
        let i = &self.inner;
        match i
            .writer
            .add_log(log_id(id), i.dirs.reopen_closed(id)?)
            .await
        {
            Ok(()) => Ok(()),
            Err(WriterError::Rejected(_)) if i.writer.heads().await?.contains_key(&log_id(id)) => {
                i.writer.remove_log(log_id(id)).await?;
                i.writer
                    .add_log(log_id(id), i.dirs.reopen_closed(id)?)
                    .await?;
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Why `env` must be re-issued under `snap` (T03 §4.9.3): its
    /// generation or posture is not the current one. An envelope not valid
    /// now is not re-issued (a re-issue cannot extend it; T02 refuses it
    /// as `envelope_expired`).
    fn stale(env: &Envelope, snap: &ContextSnapshot, now: DateTime<Utc>) -> Option<ResignReason> {
        if !(env.issued_at <= now && now < env.expires_at) {
            return None;
        }
        if env.generation != snap.generation {
            Some(ResignReason::Generation)
        } else if env.posture_digest != snap.posture_digest {
            Some(ResignReason::Posture)
        } else {
            None
        }
    }

    /// Re-issue `state`'s envelope under `snap` (T03 §4.9.3), adding `add`:
    /// no later expiry and no looser mode than the old one; its `Approval`
    /// and `Operator` grants still valid are kept as signed; a grant for a
    /// resource the old envelope held (or a narrower one, T02 `continued`)
    /// keeps that grant's ID, so its usage, confirmation, ledger lines and
    /// a subagent's allocations stay with it (`usage_carry` stays empty); a
    /// subagent keeps what it was lent, its parent re-issued first. Written
    /// synced with `session.resigned`.
    ///
    /// The inner error is the issuer's refusal, for this session or an
    /// ancestor; the caller closes the session it names (`resign_failed`)
    /// once it holds no session lock ([`Self::close_unissued`]).
    ///
    /// # Errors
    /// Signing and storage failures.
    async fn resign(
        &self,
        state: &mut SessionState,
        snap: &ContextSnapshot,
        reason: ResignReason,
        add: &[andromeda_core::Grant],
        now: DateTime<Utc>,
    ) -> Result<Result<(), Unissued>, SessionError> {
        let old = state.envelope.clone();
        let mut carry: Vec<andromeda_core::Grant> = old
            .grants
            .iter()
            .filter(|g| {
                !matches!(g.source, GrantSource::Generation { .. })
                    && g.expires_at.is_none_or(|end| now < end)
            })
            .cloned()
            .collect();
        carry.extend(add.iter().cloned());
        let parent = match state.parent {
            Some(p) => match self.current_parent(p, snap, now).await? {
                Ok(facts) => Some(facts),
                Err(unissued) => return Ok(Err(unissued)),
            },
            None => None,
        };
        let issued = self.inner.ports.issuer.issue(&IssueRequest {
            ctx: snap,
            session: state.id,
            origin: &state.origin,
            requested_mode: Some(old.mode),
            parent: parent.as_ref().map(|p| ParentUsage {
                envelope: &p.envelope,
                usage: &p.usage,
                grant_usage: &p.grant_usage,
                depth: p.depth,
            }),
            created_at: state.created_at,
            not_after: Some(old.expires_at),
            carry_grants: &carry,
            replaces: Some(&old),
            now,
        });
        let issued = match issued {
            Ok(issued) => issued,
            Err(IssueError::Other(e)) => return Err(SessionError::Issue(e)),
            // The parent is current (re-issued above) but not one to
            // delegate from now (its envelope ended): its own close cascades.
            Err(IssueError::InvalidParent) => {
                return Ok(Err(Unissued {
                    close: None,
                    refused: IssueError::InvalidParent,
                }));
            }
            Err(refused) => {
                return Ok(Err(Unissued {
                    close: Some(state.id),
                    refused,
                }));
            }
        };
        // A re-issue never extends the session (step 1): an issuer that
        // ignored `not_after` is an issuer fault. Fail closed: nothing is
        // stored, the call is not decided, the old envelope stays.
        if issued.envelope.expires_at > old.expires_at {
            return Err(SessionError::Issue(format!(
                "the re-issued envelope ends at {}, after the replaced one's {}",
                issued.envelope.expires_at, old.expires_at
            )));
        }
        // Nor loosens its mode: the old mode was requested, and the issuer
        // may only make it stricter (a posture can); one that ignored
        // `requested_mode` is an issuer fault, refused the same way (#364
        // review).
        let mode = issued.envelope.mode;
        if mode.stricter(old.mode) != mode {
            return Err(SessionError::Issue(format!(
                "the re-issued envelope's mode {mode:?} is looser than the replaced one's {:?}",
                old.mode
            )));
        }
        let mut event =
            AuditEvent::new("session.resigned", Principal::Kernel, "envelope re-issued");
        event.session = Some(state.id);
        event.data = serde_json::json!({
            "reason": reason,
            "old_envelope": old.id,
            "new_envelope": issued.envelope.id,
            "grants": issued.envelope.grants.len(),
            "generation": snap.generation,
            "posture_digest": snap.posture_digest,
        });
        // A rule's confirmations stay while the rule does (T02
        // `kept_confirm_rules`). Within a generation the rules are the same;
        // across one the old rules are gone by the next call, so only the
        // mode's keys stay and a `[[confirm]]` rule asks again (T03 §4.9.3).
        let kept_rules = if old.generation == snap.generation {
            andromeda_policy::kept_confirm_rules(&snap.rules, &snap.rules)
        } else {
            vec![andromeda_policy::session_confirm::MODE_RULE.to_owned()]
        };
        let rec = SessionRec::Resigned(Box::new(ResignedRec {
            reason,
            envelope: issued.envelope,
            usage_carry: vec![],
            kept_rules,
            audit_seq: 0,
        }));
        crash_point!(G1);
        self.append(state, event, rec, Durability::Sync, now)
            .await?;
        Ok(Ok(()))
    }

    /// The parent of a subagent being re-issued, current itself (re-issued
    /// first if it is not), as the issuer needs it. When it is not open the
    /// refusal closes nothing; when its own re-issue (or an ancestor's) is
    /// refused, the refusal names that session, for the caller to close
    /// after releasing every lock: the close cascades to this subagent.
    /// Takes the parent's lock while the child's is held: locks are only
    /// ever taken upwards like this.
    fn current_parent<'a>(
        &'a self,
        id: SessionId,
        snap: &'a ContextSnapshot,
        now: DateTime<Utc>,
    ) -> PortFuture<'a, Result<Result<ParentNow, Unissued>, SessionError>> {
        Box::pin(async move {
            let gone = || {
                Ok(Err(Unissued {
                    close: None,
                    refused: IssueError::InvalidParent,
                }))
            };
            let Some((slot, _)) = self.slot(id) else {
                return gone();
            };
            let mut guard = slot.lock().await;
            match self.ready(id, &mut guard).await {
                Ok(()) => {}
                Err(SessionError::NotFound(_)) => return gone(),
                Err(e) => return Err(e),
            }
            let Some(live) = guard.as_mut() else {
                return gone();
            };
            let state = &mut live.state;
            if state.closed.is_some() {
                return gone();
            }
            if let Some(reason) = Self::stale(&state.envelope, snap, now)
                && let Err(unissued) = self.resign(state, snap, reason, &[], now).await?
            {
                return Ok(Err(unissued));
            }
            Ok(Ok(ParentNow {
                envelope: state.envelope.clone(),
                usage: self.usage_of(state),
                grant_usage: self.grant_usage_of(state),
                depth: self.depth(id),
            }))
        })
    }

    /// A call refused because its session's envelope could not be
    /// re-issued: `envelope_stale` (audit only), and the session the
    /// refusal names closed `resign_failed` (T03 §4.9.3 step 4).
    async fn resign_refused(
        &self,
        id: SessionId,
        envelope: EnvelopeId,
        req: &CallRequest,
        unissued: Unissued,
        now: DateTime<Utc>,
    ) -> Result<Decision, SessionError> {
        self.close_unissued(unissued, now).await?;
        self.deny_audited(
            id,
            envelope,
            req,
            ReasonCode::EnvelopeStale,
            "the envelope predates the current generation or posture and cannot be re-issued",
            now,
        )
        .await
    }

    /// Close the session whose envelope the issuer refused to re-issue
    /// (`resign_failed`, with its descendants): the session itself, or the
    /// ancestor that was refused first, whose close cascades to it. Nothing
    /// when an ancestor was not open (its own close cascades). Called with
    /// no session lock held.
    async fn close_unissued(
        &self,
        unissued: Unissued,
        now: DateTime<Utc>,
    ) -> Result<(), SessionError> {
        let Some(id) = unissued.close else {
            return Ok(());
        };
        let refused = unissued.refused;
        tracing::warn!(session = %id, error = %refused, "envelope not re-issued: closing the session");
        match self
            .close_cascading(
                id,
                Principal::Kernel,
                CloseReason::ResignFailed,
                Some(refused.to_string()),
                now,
            )
            .await
        {
            Ok(_) | Err(SessionError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn eval_ctx<'a>(
        snap: &'a ContextSnapshot,
        state: &'a SessionState,
        session_usage: &'a Usage,
        grant_usage: &'a BTreeMap<CapabilityId, Usage>,
        approval: Option<&'a ApprovalFacts>,
        now: DateTime<Utc>,
    ) -> EvalContext<'a> {
        EvalContext {
            now,
            principal: Principal::Harness,
            stopped: snap.stopped,
            generation: snap.generation,
            posture: &snap.posture,
            isolation: IsolationFacts {
                executor: &snap.executor,
                harness: &snap.harness,
            },
            brokers: snap.brokers,
            taint: &state.taint,
            session_usage,
            grant_usage,
            confirmed: &state.confirmed,
            approval,
            // T08's capability store and T06's program resolver are not
            // wired yet: a harness change is refused (classification
            // mismatch) and a bare program name is not resolved.
            change: None,
            tool_profile: None,
            resolve_program: None,
        }
    }

    /// `POST /v2/sessions/{id}/authorize` (T03 §4.9.2). A call already
    /// allowed with the same request digest returns the stored decision
    /// without writing or charging; with another digest it is a conflict.
    /// An `Ask` reuses its pending approval while the call is unchanged.
    ///
    /// # Errors
    /// `Forbidden`, `BadRequest`, `NotFound`, `CallConflict`, `Approval`,
    /// storage failures. Policy refusals are `Deny` decisions, not errors.
    pub async fn authorize(
        &self,
        by: Principal,
        id: SessionId,
        req: CallRequest,
        now: DateTime<Utc>,
    ) -> Result<Decision, SessionError> {
        self.detached(move |s| async move { s.authorize_inner(by, id, req, now).await })
            .await
    }

    /// Whether a decision is written synced before it is answered: every
    /// refusal or question, a call a person approved, an external side
    /// effect, and a harness change.
    fn synced(req: &CallRequest, verdict: &Verdict, approved: bool) -> bool {
        verdict.effect != Effect::Allow
            || approved
            || verdict.risk >= Some(RiskLevel::L3ExternalSideEffect)
            || req
                .actions
                .iter()
                .any(|a| matches!(a, Action::HarnessChange { .. }))
    }

    #[allow(clippy::too_many_lines)] // T03 §4.9.2's steps, in order
    async fn authorize_inner(
        &self,
        by: Principal,
        id: SessionId,
        req: CallRequest,
        now: DateTime<Utc>,
    ) -> Result<Decision, SessionError> {
        check_call(by, &req)?;
        // The call record keeps the actions whole (T03 §4.13).
        self.refuse_secrets(
            "the call's tool or actions",
            &serde_json::to_string(&(&req.tool, &req.actions)).unwrap_or_default(),
        )?;
        let Some((slot, index)) = self.slot(id) else {
            return self.deny_closed(id, &req, now).await;
        };
        if index.created_by != Principal::Harness {
            return Err(SessionError::NotFound(id));
        }
        let mut guard = slot.lock().await;
        match self.ready(id, &mut guard).await {
            Ok(()) => {}
            Err(SessionError::NotFound(_)) => {
                drop(guard);
                return self.deny_closed(id, &req, now).await;
            }
            Err(e) => return Err(e),
        }
        // Closed but still in memory (a close that failed after its record
        // was written): refused like any closed session, never decided.
        if let Some(l) = guard.as_ref().filter(|l| l.state.closed.is_some()) {
            let envelope = l.state.envelope.id;
            return self.deny_closed_audited(id, envelope, &req, now).await;
        }
        // In memory, or on the cold path for a call the window dropped.
        let prior = match self.open_call(id, &mut guard, req.call).await {
            Ok(prior) => prior,
            // Its log failed the check on the cold path: set aside.
            Err(SessionError::NotFound(_)) => {
                drop(guard);
                return self.deny_closed(id, &req, now).await;
            }
            Err(e) => return Err(e),
        };
        let live = guard.as_mut().ok_or(SessionError::NotFound(id))?;
        let state = &mut live.state;
        let digest = request_digest(&req);
        let mut prior_approval = None;
        if let Some(prior) = &prior {
            match prior.decision.effect {
                Effect::Allow if prior.request_digest == digest => {
                    return Ok(prior.decision.clone());
                }
                Effect::Allow => return Err(SessionError::CallConflict(req.call)),
                // The call already ran and reported: it is never decided again.
                _ if prior.outcome.is_some() => return Err(SessionError::CallConflict(req.call)),
                Effect::Ask => prior_approval = prior.decision.approval,
                Effect::Deny => {}
            }
        }
        let i = &self.inner;
        let facts = prior_approval.and_then(|a| i.ports.approvals.view(a));
        let snap = i.ports.ctx.snapshot();
        // ② An envelope from another generation or posture is re-issued
        // first (T03 §4.9.3).
        if let Some(reason) = Self::stale(&state.envelope, &snap, now) {
            match self.resign(state, &snap, reason, &[], now).await? {
                Ok(()) => {}
                Err(unissued) => {
                    let envelope = state.envelope.id;
                    drop(guard);
                    return self.resign_refused(id, envelope, &req, unissued, now).await;
                }
            }
        }
        // Grants a person gave for the session not added yet (T03-16).
        self.add_owed(state, &snap, now).await;
        let session_usage = self.usage_of(state);
        let grant_usage = self.grant_usage_of(state);
        let ectx = Self::eval_ctx(
            &snap,
            state,
            &session_usage,
            &grant_usage,
            facts.as_ref(),
            now,
        );
        let mut verdict = evaluate(&snap.rules, &state.envelope, &req, &ectx);
        // The call is unchanged and only another approval's grants for the
        // session replaced the envelope its approval was asked under: the
        // new item says so (T03 §4.9.2, a known limit of v0.2.0).
        if Self::stale_for_grants(state, prior.as_ref(), &digest) {
            for r in &mut verdict.reasons {
                if r.code == ReasonCode::ApprovalStale.as_str() {
                    GRANTS_CHANGED.clone_into(&mut r.message);
                }
            }
        }
        let approved = verdict.effect == Effect::Allow
            && verdict
                .reasons
                .iter()
                .any(|r| r.code == ReasonCode::Approved.as_str());
        let details = Self::call_details(state, &verdict);
        // Approved for the rest of the session: the resources the person
        // saw offered, as the kernel computes them for this very digest.
        let session_grants = match prior_approval.zip(facts.as_ref()) {
            Some((a, f)) if approved && i.ports.approvals.for_session(a) => {
                Self::offered(&snap.rules, state, &req, &ectx, &f.digest)
            }
            _ => vec![],
        };
        // T01: only an `Ask` names an approval; the one an approved call
        // used goes to its audit record.
        let (verdict, approval) = self
            .ask(
                id,
                &req,
                verdict,
                facts.as_ref(),
                state.taint.is_tainted(),
                details,
            )
            .await?;
        let used = if approved { prior_approval } else { None };
        let execute = if verdict.effect == Effect::Allow {
            Self::authorized_exec(&req, &verdict, &state.envelope, &ectx)
        } else {
            None
        };
        let sync = Self::synced(&req, &verdict, approved);
        let mut decision = Decision {
            call: req.call,
            effect: verdict.effect,
            risk: verdict.risk,
            reasons: verdict.reasons.clone(),
            approval,
            constraints: verdict.constraints.clone(),
            audit_seq: 0,
        };
        let event = self.call_event(
            id,
            &req,
            &Judged {
                effect: decision.effect,
                risk: decision.risk,
                reason_codes: decision.reasons.iter().map(|r| r.code.as_str()).collect(),
                approval: used.or(decision.approval),
                envelope: state.envelope.id,
                generation: Some(state.envelope.generation),
                request_digest: &digest,
                sync,
            },
        );
        // An allowed call may be claimed by the hooked tool that runs it
        // (T03 §4.8 `claim`): by its tool and input digest; by its argv and
        // directory only when it is the shim's (`bash`).
        let claim_keys = (verdict.effect == Effect::Allow).then(|| {
            (
                super::claims::tool_key(&req.tool, &req.input_digest),
                execute
                    .as_ref()
                    .filter(|_| req.tool == super::claims::SHIM_TOOL)
                    .and_then(|e| super::claims::action_key(&e.action)),
            )
        });
        let rec = Self::call_record(
            &req,
            digest,
            &verdict,
            &decision,
            execute,
            sync,
            used,
            session_grants.clone(),
        );
        let durability = if sync {
            Durability::Sync
        } else {
            Durability::Batched
        };
        decision.audit_seq = self.append(state, event, rec, durability, now).await?;
        if let Some((tool, exec)) = claim_keys {
            self.open().claims.offer(id, req.call, tool, exec, now);
        }
        if let Some(a) = used {
            self.finish_approval(state, &snap, a, &session_grants, now)
                .await;
        }
        Ok(decision)
    }

    /// The call's earlier decision was for this same request, under an
    /// envelope replaced since only by `approval_grants` re-issues: an
    /// approval asked then is stale because another approval added the
    /// session's grants, not because the call changed.
    fn stale_for_grants(state: &SessionState, prior: Option<&CallEntry>, digest: &str) -> bool {
        prior.is_some_and(|prior| {
            prior.request_digest == digest
                && prior
                    .envelope
                    .is_some_and(|e| state.replaced_for_grants.contains(&e))
        })
    }

    /// What the approval `id` would add for the rest of the session: the
    /// `offered_grants` of the subject T02 computes for this call when no
    /// approval is assumed, provided its digest is the approved `digest`
    /// (it is: an approval is only used for its exact digest).
    fn offered(
        rules: &andromeda_policy::RuleSet,
        state: &SessionState,
        req: &CallRequest,
        ectx: &EvalContext<'_>,
        digest: &str,
    ) -> Vec<Resource> {
        let mut asked = *ectx;
        asked.approval = None;
        match evaluate(rules, &state.envelope, req, &asked).approval {
            Some((subject, d)) if d == digest => subject.offered_grants,
            _ => vec![],
        }
    }

    /// Step ⑨ (T03 §4.9.2), once the call an approval allowed is on disk:
    /// the grants a person gave for the rest of the session, signed and
    /// added by a re-issue (`approval_grants`) unless the envelope holds
    /// them already, then the approval marked used.
    ///
    /// The re-issue only adds them to an envelope current under `snap`
    /// (always so at step ⑨, after step ②): never under a context the
    /// envelope was not issued in (at start, the posture placeholder until
    /// step 7 determines the posture, T04 §4.2), and never folding a
    /// generation or posture change into an `approval_grants` re-issue.
    /// Grants not added here stay owed by the call's record, and the
    /// session's next call adds them ([`Self::add_owed`]); the approval is
    /// marked used all the same, as it allowed its call. Only a storage or
    /// signing failure leaves it unused, for the next start.
    async fn finish_approval(
        &self,
        state: &mut SessionState,
        snap: &ContextSnapshot,
        approval: andromeda_core::ApprovalId,
        resources: &[Resource],
        now: DateTime<Utc>,
    ) {
        let i = &self.inner;
        if !resources.is_empty()
            && !Self::holds(&state.envelope, approval)
            && state.closed.is_none()
            && Self::current(&state.envelope, snap, now)
        {
            match self
                .add_grants(state, snap, &[(approval, resources.to_vec())], now)
                .await
            {
                Ok(Ok(())) => {}
                Ok(Err(unissued)) => {
                    tracing::warn!(session = %state.id, approval = %approval, error = %unissued.refused, "the grants approved for the session were not added; the next call tries again");
                }
                // Storage or signing: left unused, so the next start adds them.
                Err(e) => {
                    tracing::warn!(session = %state.id, approval = %approval, error = %e, "the grants approved for the session could not be added now");
                    return;
                }
            }
        }
        if let Err(e) = i.ports.approvals.consume(approval).await {
            tracing::warn!(approval = %approval, error = %e, "could not mark an approval used");
        }
    }

    /// `env` holds the grants the approval `approval` gave.
    fn holds(env: &Envelope, approval: andromeda_core::ApprovalId) -> bool {
        super::state::holds(env, approval)
    }

    /// `env` is valid now and of `snap`'s generation and posture.
    fn current(env: &Envelope, snap: &ContextSnapshot, now: DateTime<Utc>) -> bool {
        env.issued_at <= now
            && now < env.expires_at
            && env.generation == snap.generation
            && env.posture_digest == snap.posture_digest
    }

    /// Sign the grants each approval gave for the rest of the session and
    /// add them by one re-issue (`approval_grants`).
    ///
    /// # Errors
    /// Signing and storage failures.
    async fn add_grants(
        &self,
        state: &mut SessionState,
        snap: &ContextSnapshot,
        owed: &[(andromeda_core::ApprovalId, Vec<Resource>)],
        now: DateTime<Utc>,
    ) -> Result<Result<(), Unissued>, SessionError> {
        let mut grants = Vec::new();
        for (approval, resources) in owed {
            grants.extend(
                self.inner
                    .ports
                    .issuer
                    .sign_grants(state.id, *approval, resources, now)
                    .map_err(|e| SessionError::Issue(e.to_string()))?,
            );
        }
        self.resign(state, snap, ResignReason::ApprovalGrants, &grants, now)
            .await
    }

    /// The grants approvals gave this session for the rest of it (the
    /// `call` records of the calls they allowed, kept in memory while owed:
    /// `CallEntry::pinned`) that its envelope does not hold: an add that
    /// failed, or one put off at start (T03-16).
    fn owed(state: &SessionState) -> Vec<(andromeda_core::ApprovalId, Vec<Resource>)> {
        let mut owed: Vec<(andromeda_core::ApprovalId, Vec<Resource>)> = Vec::new();
        for c in state.recent.all() {
            if let Some(a) = c.used_approval
                && c.decision.effect == Effect::Allow
                && !c.session_grants.is_empty()
                && !Self::holds(&state.envelope, a)
                && !owed.iter().any(|(o, _)| *o == a)
            {
                owed.push((a, c.session_grants.clone()));
            }
        }
        owed
    }

    /// Before a call is decided (after step ②, so the envelope is current):
    /// add what [`Self::owed`] finds. A failure is logged, and the call is
    /// decided without them; the next call tries again.
    async fn add_owed(&self, state: &mut SessionState, snap: &ContextSnapshot, now: DateTime<Utc>) {
        let owed = Self::owed(state);
        if owed.is_empty() || !Self::current(&state.envelope, snap, now) {
            return;
        }
        let error = match self.add_grants(state, snap, &owed, now).await {
            Ok(Ok(())) => return,
            Ok(Err(unissued)) => unissued.refused.to_string(),
            Err(e) => e.to_string(),
        };
        tracing::warn!(session = %state.id, error = %error, "the grants approved for the session could not be added before this call");
    }

    /// T03-16, at start: approvals approved but not marked used, each with
    /// the session and call it was asked for. One that allowed its call
    /// (the call's record names it) is finished as step ⑨ would have:
    /// the grants it gave for the session added, then marked used. The
    /// grants are added now only to an envelope current under the start
    /// context; otherwise (the posture placeholder before step 7, another
    /// generation) the session's next call adds them, under the context
    /// then ([`Self::finish_approval`]). Any other approval is left alone:
    /// it may still be used, or it expires. Sessions not open are skipped
    /// (their approvals are cancelled). The number finished.
    ///
    /// # Errors
    /// A session cannot be loaded.
    pub async fn settle_approvals(
        &self,
        items: Vec<(andromeda_core::ApprovalId, SessionId, CallId)>,
        now: DateTime<Utc>,
    ) -> Result<usize, SessionError> {
        self.detached(move |s| async move { s.settle_approvals_inner(items, now).await })
            .await
    }

    async fn settle_approvals_inner(
        &self,
        items: Vec<(andromeda_core::ApprovalId, SessionId, CallId)>,
        now: DateTime<Utc>,
    ) -> Result<usize, SessionError> {
        let snap = self.inner.ports.ctx.snapshot();
        let mut finished = 0;
        for (approval, id, call) in items {
            let Some((slot, _)) = self.slot(id) else {
                continue;
            };
            let mut guard = slot.lock().await;
            match self.ready(id, &mut guard).await {
                Ok(()) => {}
                Err(SessionError::NotFound(_)) => continue,
                Err(e) => return Err(e),
            }
            let entry = match self.open_call(id, &mut guard, call).await {
                Ok(Some(entry)) => entry,
                Ok(None) | Err(SessionError::NotFound(_)) => continue,
                Err(e) => return Err(e),
            };
            let Some(live) = guard.as_mut() else {
                continue;
            };
            let state = &mut live.state;
            if state.closed.is_some()
                || entry.decision.effect != Effect::Allow
                || entry.used_approval != Some(approval)
            {
                continue;
            }
            let resources = entry.session_grants.clone();
            self.finish_approval(state, &snap, approval, &resources, now)
                .await;
            finished += 1;
        }
        Ok(finished)
    }

    /// The verdict with the approval it names: an `Ask` the broker took, or
    /// a `Deny` with the broker's reason when it would not ask (F04 §3.4).
    async fn ask(
        &self,
        id: SessionId,
        req: &CallRequest,
        verdict: Verdict,
        facts: Option<&ApprovalFacts>,
        tainted: bool,
        details: Option<CallDetails>,
    ) -> Result<(Verdict, Option<andromeda_core::ApprovalId>), SessionError> {
        Ok(
            match self
                .approval_for(id, req, &verdict, facts, tainted, details)
                .await?
            {
                Some(Requested::Asked(a)) => (verdict, Some(a)),
                Some(Requested::Refused { code, message }) => {
                    let mut denied = verdict;
                    denied.effect = Effect::Deny;
                    denied.constraints = None;
                    denied.approval = None;
                    denied.reasons.push(code.reason(message));
                    (denied, None)
                }
                None => (verdict, None),
            },
        )
    }

    /// The approval an `Ask` points at: the pending one while the call is
    /// unchanged, otherwise a new request.
    async fn approval_for(
        &self,
        id: SessionId,
        req: &CallRequest,
        verdict: &Verdict,
        facts: Option<&ApprovalFacts>,
        tainted: bool,
        details: Option<CallDetails>,
    ) -> Result<Option<Requested>, SessionError> {
        let (Effect::Ask, Some((subject, want)), Some(details)) =
            (verdict.effect, &verdict.approval, details)
        else {
            return Ok(None);
        };
        if let Some(f) = facts
            && f.digest == *want
            && f.status == ApprovalStatus::Pending
        {
            return Ok(Some(Requested::Asked(f.id)));
        }
        self.inner
            .ports
            .approvals
            .request(ApprovalRequest {
                session: id,
                call: req.call,
                summary: self.scrub(&req.summary),
                subject: subject.clone(),
                digest: want.clone(),
                risk: verdict.risk,
                tainted,
                ttl_seconds: self.inner.cfg.call_approval_ttl_seconds,
                confirms: verdict
                    .confirms
                    .iter()
                    .map(andromeda_policy::ConfirmKey::describe)
                    .collect(),
                details,
            })
            .await
            .map(Some)
            .map_err(SessionError::Approval)
    }

    /// The kernel's account a person reads for an `Ask` (F04 §5.1
    /// `details`). What approving confirms for the session is not here:
    /// it is `ApprovalRequest.confirms`, T02's own keys (F04 §3.3).
    fn call_details(state: &SessionState, verdict: &Verdict) -> Option<CallDetails> {
        if verdict.effect != Effect::Ask || verdict.approval.is_none() {
            return None;
        }
        Some(CallDetails {
            reasons: verdict.reasons.clone(),
            taint_sources: state.taint.sources().to_vec(),
            taint_dropped: state.taint.dropped(),
            session_origin: state.envelope.origin.clone(),
            envelope_mode: state.envelope.mode,
        })
    }

    /// `call.authorized` (T03 §4.4.1). What the call asks for is the
    /// kernel's own account, from the actions ([`describe`]): the harness's
    /// `summary` is an agent's free text, shown to a person as such in the
    /// approval, and never becomes part of the audit.
    fn call_event(&self, id: SessionId, req: &CallRequest, judged: &Judged<'_>) -> AuditEvent {
        let actions: Vec<serde_json::Value> = req
            .actions
            .iter()
            .map(|a| serde_json::to_value(a).unwrap_or_default())
            .collect();
        let summary = describe::line(&actions).unwrap_or_else(|| "no actions".into());
        let mut event =
            AuditEvent::new("call.authorized", Principal::Harness, self.scrub(&summary));
        event.session = Some(id);
        event.call = Some(req.call);
        event.generation = judged.generation;
        event.data = serde_json::json!({
            "tool": req.tool,
            "effect": judged.effect,
            "risk": judged.risk,
            "reason_codes": judged.reason_codes,
            // Its name until v0.2.0, for readers of one more version.
            "reasons": judged.reason_codes,
            "action_kinds": describe::kinds(&actions),
            "envelope": judged.envelope,
            "input_digest": req.input_digest,
            "request_digest": judged.request_digest,
            "approval": judged.approval,
            "durability": record_durability(judged.sync),
        });
        event
    }

    #[allow(clippy::too_many_arguments)] // the call record's fields
    fn call_record(
        req: &CallRequest,
        digest: String,
        verdict: &Verdict,
        decision: &Decision,
        execute: Option<AuthorizedExec>,
        sync: bool,
        used_approval: Option<andromeda_core::ApprovalId>,
        session_grants: Vec<Resource>,
    ) -> SessionRec {
        SessionRec::Call(Box::new(CallRec {
            tool: req.tool.clone(),
            request_digest: digest,
            input_digest: req.input_digest.clone(),
            durability: record_durability(sync),
            charges: verdict
                .charges
                .iter()
                .map(|c| ChargeRec {
                    grant: c.grant,
                    usage: c.usage.clone(),
                })
                .collect(),
            newly_confirmed: verdict.newly_confirmed.clone(),
            decision: decision.clone(),
            execute,
            used_approval,
            session_grants,
        }))
    }

    /// The allowed `Execute` of a call, what it may reach and which
    /// personal paths a person granted for it.
    fn authorized_exec(
        req: &CallRequest,
        verdict: &Verdict,
        env: &Envelope,
        ectx: &EvalContext<'_>,
    ) -> Option<AuthorizedExec> {
        let action = req
            .actions
            .iter()
            .find(|a| matches!(a, Action::Execute { .. }))?
            .clone();
        let allowlist = verdict
            .constraints
            .as_ref()
            .is_some_and(|c| c.network == NetworkNeed::Allowlist);
        let charged: BTreeSet<CapabilityId> =
            verdict.charges.iter().filter_map(|c| c.grant).collect();
        let granted_personal = env
            .grants
            .iter()
            .filter(|g| {
                charged.contains(&g.id) && !matches!(g.source, GrantSource::Generation { .. })
            })
            .filter_map(|g| match &g.resource {
                Resource::Files { root, .. } => Some(root.clone()),
                _ => None,
            })
            .collect();
        Some(AuthorizedExec {
            action,
            egress_hosts: if allowlist {
                egress_hosts(env, ectx)
            } else {
                vec![]
            },
            granted_personal,
        })
    }

    /// A call on a closed session is a `Deny` (`envelope_expired`, T03
    /// §4.8), audited but not written to the closed log.
    async fn deny_closed(
        &self,
        id: SessionId,
        req: &CallRequest,
        now: DateTime<Utc>,
    ) -> Result<Decision, SessionError> {
        let Some(state) = self.read_closed(id).await? else {
            return Err(SessionError::NotFound(id));
        };
        if state.created_by != Principal::Harness {
            return Err(SessionError::NotFound(id));
        }
        self.deny_closed_audited(id, state.envelope.id, req, now)
            .await
    }

    async fn deny_closed_audited(
        &self,
        id: SessionId,
        envelope: EnvelopeId,
        req: &CallRequest,
        now: DateTime<Utc>,
    ) -> Result<Decision, SessionError> {
        self.deny_audited(
            id,
            envelope,
            req,
            ReasonCode::EnvelopeExpired,
            "the session is closed",
            now,
        )
        .await
    }

    /// A `Deny` for `code` written to the audit log only: the session's
    /// own log does not take it (closed, or not re-issued).
    async fn deny_audited(
        &self,
        id: SessionId,
        envelope: EnvelopeId,
        req: &CallRequest,
        code: ReasonCode,
        text: &str,
        now: DateTime<Utc>,
    ) -> Result<Decision, SessionError> {
        let reasons = vec![code.reason(text)];
        let event = self.call_event(
            id,
            req,
            &Judged {
                effect: Effect::Deny,
                risk: None,
                reason_codes: vec![code.as_str()],
                approval: None,
                envelope,
                generation: None,
                request_digest: &request_digest(req),
                sync: true,
            },
        );
        let audit_seq = self
            .inner
            .audit
            .append(event, Durability::Sync, now)
            .await?;
        Ok(Decision {
            call: req.call,
            effect: Effect::Deny,
            risk: None,
            reasons,
            approval: None,
            constraints: None,
            audit_seq,
        })
    }

    /// `POST /v2/sessions/{id}/outcomes`: one outcome per call; the same
    /// report again gets the same answer, a different one a conflict. An
    /// outcome for a call that was not allowed is kept as evidence
    /// (`authorized = false`, synced). A closed session still takes it.
    ///
    /// The call is named, or matched ([`OutcomeCall::Match`]): an outcome
    /// that matches no call is not recorded, and is audited (`NoMatch`).
    ///
    /// # Errors
    /// `Forbidden`, `BadRequest`, `NotFound`, `CallNotFound` (a call the
    /// session never had; older calls are found on disk, T03 §4.7.2),
    /// `NoMatch`, `OutcomeConflict`, storage failures.
    pub async fn record_outcome(
        &self,
        by: Principal,
        id: SessionId,
        report: OutcomeReport,
        now: DateTime<Utc>,
    ) -> Result<OutcomeAck, SessionError> {
        self.detached(move |s| async move { s.record_outcome_inner(by, id, report, now).await })
            .await
    }

    async fn record_outcome_inner(
        &self,
        by: Principal,
        id: SessionId,
        report: OutcomeReport,
        now: DateTime<Utc>,
    ) -> Result<OutcomeAck, SessionError> {
        if by != Principal::Harness {
            return Err(SessionError::Forbidden);
        }
        let report = self.checked_outcome(report)?;
        if let Some((slot, index)) = self.slot(id) {
            if index.created_by != Principal::Harness {
                return Err(SessionError::NotFound(id));
            }
            let mut guard = slot.lock().await;
            match self.ready(id, &mut guard).await {
                Ok(()) => {
                    let (call, entry) = match &report.call {
                        OutcomeCall::Id(call) => (
                            *call,
                            self.open_call(id, &mut guard, *call)
                                .await?
                                .ok_or(SessionError::CallNotFound(*call))?,
                        ),
                        OutcomeCall::Match { tool, input_digest } => {
                            let live = guard.as_ref().ok_or(SessionError::NotFound(id))?;
                            match Self::matched(&live.state, tool, input_digest) {
                                Some(found) => found,
                                None => return Err(self.unmatched(id, &report, now).await),
                            }
                        }
                    };
                    let live = guard.as_mut().ok_or(SessionError::NotFound(id))?;
                    return self
                        .outcome_into(&mut live.state, call, entry, report, now)
                        .await;
                }
                // Closed while this request waited: the closed log takes it.
                Err(SessionError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let lock = self.closed_lock(id);
        let recorded = async {
            let _held = lock.lock().await;
            let i = &self.inner;
            let Some(mut state) = self.read_closed_locked(id).await? else {
                return Err(SessionError::NotFound(id));
            };
            if state.created_by != Principal::Harness {
                return Err(SessionError::NotFound(id));
            }
            let (call, entry) = match &report.call {
                OutcomeCall::Id(call) => (
                    *call,
                    self.closed_call(id, &state, *call)
                        .await?
                        .ok_or(SessionError::CallNotFound(*call))?,
                ),
                OutcomeCall::Match { tool, input_digest } => {
                    match Self::matched(&state, tool, input_digest) {
                        Some(found) => found,
                        None => return Err(self.unmatched(id, &report, now).await),
                    }
                }
            };
            self.add_closed_log(id).await?;
            let recorded = self
                .outcome_into(&mut state, call, entry, report, now)
                .await;
            i.writer.remove_log(log_id(id)).await?;
            recorded
        }
        .await;
        self.release_closed_lock(id, lock);
        recorded
    }

    /// `report` checked (T03 §4.8 limits, no stored secret in `exec`) and
    /// with the harness's text scrubbed (T03 §4.13).
    fn checked_outcome(&self, report: OutcomeReport) -> Result<OutcomeReport, SessionError> {
        check_outcome(&report)?;
        if let Some(exec) = &report.exec {
            self.refuse_secrets("the outcome's exec", exec)?;
        }
        let keys_before: usize = report.evidence.iter().map(|e| e.attributes.len()).sum();
        let report = OutcomeReport {
            error: report.error.map(|e| self.scrub(&e)),
            evidence: report
                .evidence
                .into_iter()
                .map(|e| Evidence {
                    kind: self.scrub(&e.kind),
                    summary: self.scrub(&e.summary),
                    attributes: e
                        .attributes
                        .into_iter()
                        .map(|(k, v)| (self.scrub(&k), self.scrub(&v)))
                        .collect(),
                })
                .collect(),
            ..report
        };
        if report
            .evidence
            .iter()
            .map(|e| e.attributes.len())
            .sum::<usize>()
            != keys_before
        {
            return Err(SessionError::BadRequest(
                "evidence: attribute keys that differ only in control characters".into(),
            ));
        }
        Ok(report)
    }

    /// The call an outcome by `match` is for, with its entry: the oldest
    /// allowed and unreported call in memory with this tool and input
    /// digest (T03 §4.8). Nothing is read from the log.
    fn matched(
        state: &SessionState,
        tool: &str,
        input_digest: &str,
    ) -> Option<(CallId, CallEntry)> {
        let call = state.recent.oldest_unreported(tool, input_digest)?;
        Some((call, state.recent.get(call)?.clone()))
    }

    /// An outcome by `match` that matched no call: nothing is recorded in
    /// the session, and `call.outcome` is audited with `matched: false`
    /// and no `call` (synced: the harness reports a call no allowed call
    /// accounts for). `NoMatch`, or the audit log's failure.
    async fn unmatched(
        &self,
        id: SessionId,
        report: &OutcomeReport,
        now: DateTime<Utc>,
    ) -> SessionError {
        let OutcomeCall::Match { tool, input_digest } = &report.call else {
            return SessionError::NoMatch;
        };
        let mut event = AuditEvent::new(
            "call.outcome",
            Principal::Harness,
            "call outcome matched no call",
        );
        event.session = Some(id);
        event.data = serde_json::json!({
            "status": report.status,
            "matched": false,
            "tool": self.scrub(tool).chars().take(256).collect::<String>(),
            "input_digest": input_digest,
            "duration_ms": duration_ms(report.started_at, report.finished_at),
            "exit_code": report.exit_code,
            "evidence_count": report.evidence.len(),
            // As in `outcome_into`.
            "evidence": report.evidence.len(),
        });
        match self.inner.audit.append(event, Durability::Sync, now).await {
            Ok(_) => SessionError::NoMatch,
            Err(e) => e.into(),
        }
    }

    /// Record `report` for `call`, whose entry is `entry` (in memory or
    /// from the cold path).
    async fn outcome_into(
        &self,
        state: &mut SessionState,
        call: CallId,
        entry: CallEntry,
        report: OutcomeReport,
        now: DateTime<Utc>,
    ) -> Result<OutcomeAck, SessionError> {
        let rec = OutcomeRec {
            call,
            status: report.status,
            authorized: entry.decision.effect == Effect::Allow,
            started_at: report.started_at,
            finished_at: report.finished_at,
            exec: report.exec,
            exit_code: report.exit_code,
            output_bytes: report.output_bytes,
            output_digest: report.output_digest,
            evidence: report.evidence,
            error: report.error.map(|e| e.chars().take(512).collect()),
            audit_seq: 0,
        };
        if let Some(existing) = entry.outcome {
            let same = OutcomeRec {
                audit_seq: existing.audit_seq,
                ..rec
            } == *existing;
            return if same {
                Ok(OutcomeAck {
                    call,
                    recorded: true,
                    authorized: existing.authorized,
                    audit_seq: existing.audit_seq,
                })
            } else {
                Err(SessionError::OutcomeConflict(call))
            };
        }
        let authorized = rec.authorized;
        // A closed session's log is released right after: its audit record
        // must be on disk before the session line can be (#165, W2).
        let sync = !authorized
            || entry.decision.risk >= Some(RiskLevel::L3ExternalSideEffect)
            || state.closed.is_some();
        let mut event = AuditEvent::new("call.outcome", Principal::Harness, "call outcome");
        event.session = Some(state.id);
        event.call = Some(call);
        event.data = serde_json::json!({
            "status": rec.status,
            "authorized": authorized,
            "duration_ms": duration_ms(rec.started_at, rec.finished_at),
            "exec": rec.exec,
            "exit_code": rec.exit_code,
            "output_bytes": rec.output_bytes,
            "evidence_count": rec.evidence.len(),
            // Its name until v0.2.0, for readers of one more version.
            "evidence": rec.evidence.len(),
        });
        let durability = if sync {
            Durability::Sync
        } else {
            Durability::Batched
        };
        let audit_seq = self
            .append(
                state,
                event,
                SessionRec::Outcome(Box::new(rec)),
                durability,
                now,
            )
            .await?;
        Ok(OutcomeAck {
            call,
            recorded: true,
            authorized,
            audit_seq,
        })
    }

    /// T05's hot path: decide one model request under the session lock and,
    /// if allowed, hold its upper bound in the ledger (synced) before the
    /// request goes out.
    ///
    /// # Errors
    /// `NotFound` (unknown or closed session), storage failures.
    pub async fn model_call(
        &self,
        id: SessionId,
        provider: &ProviderId,
        model: &str,
        reserve: Usage,
        now: DateTime<Utc>,
    ) -> Result<ModelCallGrant, SessionError> {
        let (provider, model) = (provider.clone(), model.to_owned());
        self.detached(move |s| async move {
            s.model_call_inner(id, &provider, &model, reserve, now)
                .await
        })
        .await
    }

    async fn model_call_inner(
        &self,
        id: SessionId,
        provider: &ProviderId,
        model: &str,
        reserve: Usage,
        now: DateTime<Utc>,
    ) -> Result<ModelCallGrant, SessionError> {
        let (slot, _) = self.slot(id).ok_or(SessionError::NotFound(id))?;
        let mut guard = slot.lock().await;
        self.ready(id, &mut guard).await?;
        let state = &mut guard.as_mut().ok_or(SessionError::NotFound(id))?.state;
        if state.closed.is_some() {
            return Err(SessionError::NotFound(id));
        }
        let i = &self.inner;
        let snap = i.ports.ctx.snapshot();
        // As `authorize` does (T03 §4.9.3): a model call after a generation
        // or posture change is not refused only for its envelope's age.
        let mut unissued = None;
        if let Some(reason) = Self::stale(&state.envelope, &snap, now) {
            unissued = self.resign(state, &snap, reason, &[], now).await?.err();
        }
        let session_usage = self.usage_of(state);
        let grant_usage = self.grant_usage_of(state);
        let ectx = Self::eval_ctx(&snap, state, &session_usage, &grant_usage, None, now);
        let verdict = evaluate_model_call(&snap.rules, &state.envelope, provider, model, &ectx);
        if let Some(unissued) = unissued {
            // Still the old envelope: `envelope_stale`.
            drop(guard);
            self.close_unissued(unissued, now).await?;
            return Ok(ModelCallGrant::Denied(Box::new(verdict)));
        }
        if verdict.effect != Effect::Allow {
            return Ok(ModelCallGrant::Denied(Box::new(verdict)));
        }
        let grant = verdict.charges.iter().find_map(|c| c.grant);
        let ticket = self
            .reserve_within(
                state,
                Reservation {
                    session: Some(id),
                    grant,
                    principal: Principal::Harness,
                    source: Source::Model,
                    origin: origin_kind(&state.origin),
                    provider: Some(provider.clone()),
                    model: Some(model.to_owned()),
                    usage: reserve,
                    unpriced: false,
                },
                now,
            )
            .await?;
        Ok(ModelCallGrant::Allowed {
            verdict: Box::new(verdict),
            ticket,
        })
    }

    /// Reserve only if the session's budget (and that of the grant charged,
    /// if it has one) still holds the whole bound, checked in the ledger's
    /// lock against every reservation already made (T03 §4.5).
    async fn reserve_within(
        &self,
        state: &SessionState,
        what: Reservation,
        now: DateTime<Utc>,
    ) -> Result<UsageTicket, SessionError> {
        let id = state.id;
        let budget = state.envelope.budget.clone();
        let calls = state.usage.clone();
        let grant = what.grant.and_then(|g| {
            state
                .envelope
                .grants
                .iter()
                .find(|x| x.id == g)
                .and_then(|x| x.budget.clone())
                .map(|b| (g, b, state.grant_usage.get(&g).cloned().unwrap_or_default()))
        });
        let take = what.usage.clone();
        self.inner
            .usage
            .reserve_if(what, now, move |view| {
                fits(&budget, &calls.saturating_add(&view.session(id)), &take)
                    && grant.as_ref().is_none_or(|(g, cap, used)| {
                        fits(cap, &used.saturating_add(&view.grant(*g)), &take)
                    })
            })
            .await?
            .ok_or(SessionError::OverBudget(id))
    }

    /// T06: hold an execution's upper bound (wall and CPU seconds) for the
    /// session before it starts; the executor settles the ticket at
    /// `exec.finished`.
    ///
    /// # Errors
    /// `NotFound`, `CallNotFound`, storage failures.
    pub async fn exec_started(
        &self,
        id: SessionId,
        call: CallId,
        reserve: Usage,
        now: DateTime<Utc>,
    ) -> Result<UsageTicket, SessionError> {
        self.detached(move |s| async move { s.exec_started_inner(id, call, reserve, now).await })
            .await
    }

    async fn exec_started_inner(
        &self,
        id: SessionId,
        call: CallId,
        reserve: Usage,
        now: DateTime<Utc>,
    ) -> Result<UsageTicket, SessionError> {
        let (slot, _) = self.slot(id).ok_or(SessionError::NotFound(id))?;
        let mut guard = slot.lock().await;
        self.ready(id, &mut guard).await?;
        if guard.as_ref().is_none_or(|l| l.state.closed.is_some()) {
            return Err(SessionError::NotFound(id));
        }
        let entry = self.open_call(id, &mut guard, call).await?;
        if entry.is_none_or(|c| c.execute.is_none()) {
            return Err(SessionError::CallNotFound(call));
        }
        let state = &guard.as_ref().ok_or(SessionError::NotFound(id))?.state;
        self.reserve_within(
            state,
            Reservation {
                session: Some(id),
                grant: None,
                principal: Principal::Harness,
                source: Source::Exec,
                origin: origin_kind(&state.origin),
                provider: None,
                model: None,
                usage: reserve,
                unpriced: false,
            },
            now,
        )
        .await
    }

    fn lookup(
        state: &SessionState,
        entry: Option<&CallEntry>,
        open: bool,
        now: DateTime<Utc>,
    ) -> ExecLookup {
        let Some(entry) = entry else {
            return ExecLookup::NotFound;
        };
        if entry.decision.effect != Effect::Allow {
            return ExecLookup::NotAllowed;
        }
        let (Some(exec), Some(constraints)) = (&entry.execute, &entry.decision.constraints) else {
            return ExecLookup::NoExecute;
        };
        let env = &state.envelope;
        ExecLookup::Found(Box::new(AuthorizedCall {
            action: exec.action.clone(),
            constraints: constraints.clone(),
            decided_at: entry.at,
            envelope_valid: open
                && state.closed.is_none()
                && env.issued_at <= now
                && now < env.expires_at,
            generation: entry.generation,
            posture_digest: entry.posture_digest.clone(),
            consumed_by: entry.consumed_by.clone(),
            granted_personal: exec.granted_personal.clone(),
            egress_hosts: exec.egress_hosts.clone(),
        }))
    }

    /// The executor's lookup of an authorized call (T06 §4.12.3).
    ///
    /// # Errors
    /// Storage failures.
    pub async fn authorized_execute(
        &self,
        id: SessionId,
        call: CallId,
        now: DateTime<Utc>,
    ) -> Result<ExecLookup, SessionError> {
        let Some((slot, _)) = self.slot(id) else {
            let lock = self.closed_lock(id);
            let found = async {
                let _held = lock.lock().await;
                let Some(state) = self.read_closed_locked(id).await? else {
                    return Ok(ExecLookup::NotFound);
                };
                Ok(match self.closed_call(id, &state, call).await {
                    Ok(entry) => Self::lookup(&state, entry.as_ref(), false, now),
                    Err(SessionError::NotFound(_)) => ExecLookup::NotFound,
                    Err(e) => return Err(e),
                })
            }
            .await;
            self.release_closed_lock(id, lock);
            return found;
        };
        let mut guard = slot.lock().await;
        self.ready(id, &mut guard).await?;
        let entry = self.open_call(id, &mut guard, call).await?;
        let state = &guard.as_ref().ok_or(SessionError::NotFound(id))?.state;
        Ok(Self::lookup(state, entry.as_ref(), true, now))
    }

    /// Mark an allowed `Execute` started, at most once (synced before the
    /// answer). `false` when it was already started, or the call cannot run.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn consume_execute(
        &self,
        id: SessionId,
        call: CallId,
        exec: String,
        now: DateTime<Utc>,
    ) -> Result<bool, SessionError> {
        self.detached(move |s| async move { s.consume_execute_inner(id, call, exec, now).await })
            .await
    }

    async fn consume_execute_inner(
        &self,
        id: SessionId,
        call: CallId,
        exec: String,
        now: DateTime<Utc>,
    ) -> Result<bool, SessionError> {
        let Some((slot, _)) = self.slot(id) else {
            return Ok(false);
        };
        let mut guard = slot.lock().await;
        match self.ready(id, &mut guard).await {
            Ok(()) => {}
            Err(SessionError::NotFound(_)) => return Ok(false),
            Err(e) => return Err(e),
        }
        if guard.as_ref().is_none_or(|l| l.state.closed.is_some()) {
            return Ok(false);
        }
        let entry = match self.open_call(id, &mut guard, call).await {
            Ok(entry) => entry,
            Err(SessionError::NotFound(_)) => return Ok(false),
            Err(e) => return Err(e),
        };
        let runnable = entry.is_some_and(|c| {
            c.decision.effect == Effect::Allow && c.execute.is_some() && c.consumed_by.is_none()
        });
        if !runnable {
            return Ok(false);
        }
        let state = &mut guard.as_mut().ok_or(SessionError::NotFound(id))?.state;
        let rec = SessionRec::Executed(ExecutedRec { call, exec });
        let ack = self
            .inner
            .writer
            .write(Txn {
                appends: vec![op(id, rec.clone(), now)],
                durability: Durability::Sync,
            })
            .await?;
        state
            .apply(&line(ack.assigned[0].seq, now, rec))
            .map_err(|reason| SessionStoreError::Corrupt { id, reason })?;
        self.touch(state);
        self.note_appended(state, &ack.assigned[0]).await;
        Ok(true)
    }

    /// T03 §4.9.4, every 60 seconds from T04: close expired sessions (a
    /// Web session's taint goes to its reference's link first, for the
    /// session that continues it, T03 §4.8), close idle subagents, finish
    /// closes that failed
    /// after their record, evict idle sessions from memory, delete closed
    /// sessions past retention, prune the audit log and fold the ledger.
    ///
    /// Each step, and each session within a step, runs on its own: a
    /// failure is logged and reported in `failed`, and the rest still runs
    /// (retention, say, while the writer is failed and the disk full).
    ///
    /// # Errors
    /// Only when the request cannot run at all (the service stopped).
    pub async fn maintain(&self, now: DateTime<Utc>) -> Result<MaintainReport, SessionError> {
        self.detached(move |s| async move { s.maintain_inner(now).await })
            .await
    }

    async fn maintain_inner(&self, now: DateTime<Utc>) -> Result<MaintainReport, SessionError> {
        let mut report = MaintainReport::default();
        // 1. Expired (a Web session writes its link first, T03 §4.8).
        let expired: Vec<SessionId> = self
            .open()
            .sessions
            .values()
            .filter(|e| e.index.expires_at <= now)
            .map(|e| e.index.id)
            .collect();
        for id in expired {
            match self.close_inner(Principal::Kernel, id, None, now).await {
                Ok(ack) if ack.audit_seq.is_some() => report.expired.push(id),
                Ok(_) | Err(SessionError::NotFound(_)) => {}
                Err(e) => report.fail("expire", Some(id), &e),
            }
        }
        // 1a. Idle subagents.
        match self.close_idle_inner(now).await {
            Ok(acks) => report.idle_closed = acks.into_iter().map(|a| a.session).collect(),
            Err(e) => report.fail("idle_close", None, &e),
        }
        // 2 and 5: finish failed closes; evict idle sessions.
        self.finish_and_evict(now, &mut report).await;
        // 3. Retention of closed sessions.
        self.prune_closed(now, &mut report).await;
        // 4. Audit retention and ledger folding (blocking I/O off the workers).
        match self.inner.audit.prune(now).await {
            Ok(pruned) => report.audit_segments_pruned = pruned.len(),
            Err(e) => report.fail("audit_prune", None, &e),
        }
        let usage = self.inner.usage.clone();
        let (raw, aggregate) = (
            self.inner.cfg.raw_retain_days,
            self.inner.cfg.aggregate_retain_days,
        );
        match tokio::task::spawn_blocking(move || usage.compact(now, raw, aggregate)).await {
            Ok(Ok(folded)) => report.ledger_files_folded = folded.len(),
            Ok(Err(e)) => report.fail("ledger_compact", None, &e),
            Err(e) => report.fail("ledger_compact", None, &e),
        }
        for f in &report.failed {
            tracing::warn!(step = f.step, session = ?f.session, error = %f.error, "maintenance step failed");
        }
        Ok(report)
    }

    /// Step 2 (a close that failed after its `closed` record, in memory or
    /// not: `close_one` empties the slot when it fails past the release of
    /// the log) and step 5 (sessions with no record for
    /// `idle_evict_seconds`: checkpoint, release the log, empty the slot;
    /// the next request loads them again). Busy sessions are skipped; a
    /// session that fails is reported and the others still run.
    async fn finish_and_evict(&self, now: DateTime<Utc>, report: &mut MaintainReport) {
        let evict_before = i64::try_from(self.inner.cfg.idle_evict_seconds)
            .ok()
            .and_then(chrono::TimeDelta::try_seconds)
            .and_then(|d| now.checked_sub_signed(d));
        let entries: Vec<(SessionId, Slot, DateTime<Utc>, bool)> = self
            .open()
            .sessions
            .values()
            .map(|e| {
                (
                    e.index.id,
                    Arc::clone(&e.slot),
                    e.index.active_at,
                    e.index.summary.closed,
                )
            })
            .collect();
        for (id, slot, active_at, closed) in entries {
            let Ok(mut guard) = slot.try_lock() else {
                continue;
            };
            // Not in memory, and not a close that failed once the writer had
            // let go of the log (`close_one` empties the slot then).
            if guard.is_none() && !closed {
                continue;
            }
            // After a writer failure memory may be ahead of the disk: decide
            // on what the log holds, never on a `closed` that was not written.
            match self.ready(id, &mut guard).await {
                Ok(()) => {}
                Err(SessionError::NotFound(_)) => continue,
                Err(e) => {
                    report.fail("finish", Some(id), &e);
                    continue;
                }
            }
            if guard.as_ref().is_some_and(|l| l.state.closed.is_some()) {
                drop(guard);
                match self.close_inner(Principal::Kernel, id, None, now).await {
                    Ok(_) => report.finished.push(id),
                    Err(SessionError::NotFound(_)) => {}
                    Err(e) => report.fail("finish", Some(id), &e),
                }
                continue;
            }
            if evict_before.is_none_or(|t| active_at > t) {
                continue;
            }
            let head = match self.inner.writer.remove_log(log_id(id)).await {
                Ok(head) => head,
                Err(e) => {
                    report.fail("evict", Some(id), &e);
                    continue;
                }
            };
            let Some(live) = guard.take() else {
                continue;
            };
            let s = self.clone();
            // The slot's lock is held to the end: a request that comes
            // meanwhile loads the session after it.
            let parked = tokio::task::spawn_blocking(move || {
                // A checkpoint that cannot be written (or does not match the
                // head) only makes the next load replay more of the log.
                let _ = s.inner.dirs.write_checkpoint(&live.state, &head);
                // The call index's kernel-held anchors wait in the index for
                // the next load (T03 §4.4.6), as startup recovery's do: a
                // reload does not fall back to a full scan, nor accept a
                // rebuilt index without them. Only if they end at the
                // writer's head.
                let index = live.state.calls.get();
                index.filter(|index| index.at_head(&head)).cloned()
            })
            .await;
            if let Ok(Some(index)) = parked
                && let Some(e) = self.open().sessions.get_mut(&id)
            {
                e.index.calls = Some(Arc::new(index));
            }
            report.evicted.push(id);
        }
    }

    /// Step 3: delete closed sessions older than `retain_closed_days`, then
    /// the oldest while `closed/` exceeds `retain_closed_max_bytes`. A
    /// session is skipped (until the next run) while its closed-log lock is
    /// held, while it is still in memory, or while the writer still holds
    /// its log (a late append whose release failed): its directory is never
    /// deleted under an open log. The disk is read and written on the
    /// blocking pool; a checkpoint is read once ([`ClosedTimes`]).
    async fn prune_closed(&self, now: DateTime<Utc>, report: &mut MaintainReport) {
        let s = self.clone();
        let listed = tokio::task::spawn_blocking(move || {
            // What a deletion a crash interrupted left (renamed, not
            // removed).
            let stale = s.inner.dirs.remove_stale_deletions();
            let mut known = s
                .inner
                .closed_times
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (stale, s.inner.dirs.closed_inventory_with(&mut known))
        })
        .await;
        let inventory = match listed {
            Ok((stale, inventory)) => {
                if let Err(e) = stale {
                    report.fail("retention", None, &e);
                }
                match inventory {
                    Ok(i) => i,
                    Err(e) => return report.fail("retention", None, &e),
                }
            }
            Err(e) => return report.fail("retention", None, &e),
        };
        let cfg = &self.inner.cfg;
        let cutoff = now - chrono::TimeDelta::days(i64::from(cfg.retain_closed_days));
        let mut total: u64 = inventory.iter().map(|e| e.bytes).sum();
        let due =
            |at: DateTime<Utc>, total: u64| at < cutoff || total > cfg.retain_closed_max_bytes;
        if !inventory.iter().any(|e| due(e.at, total)) {
            return;
        }
        for entry in inventory {
            if !due(entry.at, total) {
                continue;
            }
            let lock = self.closed_lock(entry.id);
            let removed = match Arc::clone(&lock).try_lock_owned() {
                Ok(held) => self.delete_closed(entry.id, held).await,
                // A late record is being appended now: next time.
                Err(_) => Ok(false),
            };
            self.release_closed_lock(entry.id, lock);
            match removed {
                Ok(true) => {
                    total = total.saturating_sub(entry.bytes);
                    report.deleted_closed.push(entry.id);
                }
                Ok(false) => {}
                Err(e) => report.fail("retention", Some(entry.id), &e),
            }
        }
    }

    /// Delete the closed session `id`, whose closed-log lock is `held`
    /// until it is gone; `false` while something still holds its log. The
    /// writer is asked under that lock: a late append takes it first.
    async fn delete_closed(
        &self,
        id: SessionId,
        held: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<bool, SessionError> {
        let heads = self.inner.writer.heads().await?;
        if heads.contains_key(&log_id(id)) || self.slot(id).is_some() {
            return Ok(false);
        }
        let dirs = self.inner.dirs.clone();
        tokio::task::spawn_blocking(move || {
            let deleted = dirs.delete_closed(id);
            drop(held);
            deleted
        })
        .await
        .map_err(|e| {
            SessionError::from(SessionStoreError::Io {
                path: self.inner.dirs.closed_dir(id),
                source: std::io::Error::other(e),
            })
        })??;
        Ok(true)
    }

    /// The ids of the open sessions, for T04 and `maintain`.
    #[must_use]
    pub fn open_sessions(&self) -> BTreeSet<SessionId> {
        self.open().sessions.keys().copied().collect()
    }

    /// Test hook (`fault-injection`): the state an open session has in
    /// memory, as it is (nothing loaded, nothing written); `None` when it
    /// is not open or not in memory (evicted, or not used since the
    /// start). The property tests compare it with the fold of the
    /// session's log (T03 §6 P1).
    /// Test hook (`fault-injection`): the most whole-log reads ever in
    /// flight at once (at most [`COLD_READS`]).
    #[cfg(feature = "fault-injection")]
    #[must_use]
    pub fn cold_reads_at_once(&self) -> usize {
        self.inner
            .cold_gauge
            .1
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Test hook (`fault-injection`): whole-log reads running now.
    #[cfg(feature = "fault-injection")]
    #[must_use]
    pub fn cold_reads_now(&self) -> usize {
        self.inner
            .cold_gauge
            .0
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Test hook (`fault-injection`): the most index lookups ever in
    /// flight at once (at most [`INDEX_READS`]).
    #[cfg(feature = "fault-injection")]
    #[must_use]
    pub fn index_reads_at_once(&self) -> usize {
        self.inner
            .index_gauge
            .1
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Test hook (`fault-injection`): while `on`, every whole-log read
    /// waits before it reads, holding its permit; off lets them go.
    #[cfg(feature = "fault-injection")]
    pub fn hold_whole_log_reads(&self, on: bool) {
        self.hold(if on { Hold::All } else { Hold::Off });
    }

    /// Test hook (`fault-injection`): from now on only the whole-log reads
    /// of `id` wait before they read, holding their permit, until
    /// `hold_whole_log_reads(false)`.
    #[cfg(feature = "fault-injection")]
    pub fn hold_whole_log_reads_of(&self, id: SessionId) {
        self.hold(Hold::Of(id));
    }

    #[cfg(feature = "fault-injection")]
    fn hold(&self, which: Hold) {
        let (held, released) = &self.inner.cold_hold;
        *held.lock().unwrap_or_else(PoisonError::into_inner) = which;
        released.notify_all();
    }

    #[cfg(feature = "fault-injection")]
    pub async fn state_in_memory(&self, id: SessionId) -> Option<SessionState> {
        let (slot, _) = self.slot(id)?;
        let guard = slot.lock().await;
        guard.as_ref().map(|live| live.state.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dimension the parent's own template limits to 0 (such as
    /// `wall_seconds = 0` in the personal channel and heartbeat templates)
    /// never makes the parent starved; one with less than 2 left does.
    #[test]
    fn a_zero_limit_is_not_starvation() {
        let cap = Budget {
            wall_seconds: Some(0),
            tokens_out: Some(100),
            ..Budget::default()
        };
        assert!(!starved(&cap, &Usage::default()));
        let used = |tokens_out| Usage {
            tokens_out,
            ..Usage::default()
        };
        assert!(!starved(&cap, &used(98)));
        assert!(starved(&cap, &used(99)));
        assert!(starved(&cap, &used(100)));
    }
}
