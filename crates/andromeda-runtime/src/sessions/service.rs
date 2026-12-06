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
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use andromeda_core::{
    Action, ApprovalId, Budget, CallId, CallRequest, CapabilityId, Decision, Effect, Envelope,
    Evidence, ExecConstraints, GenerationId, GrantSource, NetworkNeed, OutcomeStatus,
    PermissionMode, Principal, ProviderId, Resource, RiskLevel, SessionId, SessionOrigin,
    TaintKind, TaintSource, TaintState, Usage,
};
use andromeda_policy::{
    ApprovalFacts, ApprovalStatus, EvalContext, IsolationFacts, ReasonCode, Verdict, egress_hosts,
    evaluate, evaluate_model_call,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use tokio::sync::{Mutex, OwnedMutexGuard};

use super::ports::{
    ApprovalRequest, ContextSnapshot, IssueError, IssueRequest, ParentUsage, Ports,
};
use super::record::{
    AuthorizedExec, CallRec, ChargeRec, CloseReason, ClosedRec, ExecutedRec, OpenedRec, OutcomeRec,
    RecordDurability, SessionLine, SessionRec, TaintedRec,
};
use super::state::{ClosedInfo, SessionState};
use super::store::{IndexEntry, SessionDirs, SessionStoreError, log_id, op, op_after_audit};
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
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            max_sessions: 64,
            call_approval_ttl_seconds: 900,
            subagent_idle_close_seconds: 900,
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
    /// The open session with this `client_ref` has another origin or mode:
    /// 409 `already_exists` (T03 §4.8).
    #[error("client_ref {0} belongs to an open session with another origin or mode")]
    ClientRefInUse(String),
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

/// `POST /v2/sessions/{id}/outcomes` (T03 §4.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomeReport {
    pub call: CallId,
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
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    if req.input_digest.len() != 64 || !req.input_digest.bytes().all(hex) {
        return Err(SessionError::BadRequest(
            "input_digest: 64 lowercase hex".into(),
        ));
    }
    Ok(())
}

fn check_outcome(r: &OutcomeReport) -> Result<(), SessionError> {
    let bad = |what: &str| Err(SessionError::BadRequest(what.into()));
    if let (Some(start), Some(end)) = (r.started_at, r.finished_at)
        && end < start
    {
        return bad("finished_at before started_at");
    }
    if r.evidence.len() > 16 {
        return bad("evidence: at most 16");
    }
    for e in &r.evidence {
        if e.summary.chars().count() > 200
            || e.attributes.len() > 16
            || e.attributes.values().any(|v| v.chars().count() > 256)
        {
            return bad("evidence: summary 200, 16 attributes of 256 characters");
        }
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

type Slot = Arc<Mutex<Option<Live>>>;

#[derive(Debug)]
struct Entry {
    index: IndexEntry,
    slot: Slot,
}

/// Who has a `client_ref`: an open session, or a creation in progress that
/// later requests for it wait for.
#[derive(Debug)]
enum RefSlot {
    Open(SessionId),
    Creating(Arc<Mutex<()>>),
}

#[derive(Debug, Default)]
struct Open {
    sessions: BTreeMap<SessionId, Entry>,
    /// Creations in progress, counted against the session limit.
    creating: usize,
    refs: HashMap<String, RefSlot>,
}

impl Open {
    fn remove(&mut self, id: SessionId) {
        if let Some(e) = self.sessions.remove(&id)
            && let Some(r) = e.index.client_ref
            && matches!(self.refs.get(&r), Some(RefSlot::Open(o)) if *o == id)
        {
            self.refs.remove(&r);
        }
    }
}

/// A creation counted against the session limit; dropping it uncounts it,
/// also when the request is cancelled.
struct Counted<'a>(&'a SessionService);

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.open().creating -= 1;
    }
}

/// The right to create the session for a `client_ref`. Dropping it before
/// the session is in the map (a failure, a cancelled request) frees the
/// reference; the lock wakes the requests waiting for it.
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

struct Inner {
    dirs: SessionDirs,
    writer: Writer,
    audit: AuditLog,
    usage: UsageStore,
    ports: Ports,
    cfg: SessionConfig,
    open: StdMutex<Open>,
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

fn line(seq: u64, ts: DateTime<Utc>, rec: SessionRec) -> SessionLine {
    SessionLine {
        v: 1,
        seq,
        ts,
        prev: String::new(),
        rec,
    }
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
                // Only an older build could leave two open sessions with
                // one reference; the most recently active one answers.
                let newer = refs.get(r).is_none_or(|(at, _)| e.active_at > *at);
                if refs.contains_key(r) {
                    tracing::warn!(client_ref = %r, "two open sessions share a client_ref");
                }
                if newer {
                    refs.insert(r.clone(), (e.active_at, e.id));
                }
            }
        }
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
                    creating: 0,
                    refs: refs
                        .into_iter()
                        .map(|(r, (_, id))| (r, RefSlot::Open(id)))
                        .collect(),
                }),
            }),
        };
        service.reconcile_allocations(now).await?;
        Ok(service)
    }

    fn open(&self) -> std::sync::MutexGuard<'_, Open> {
        self.inner
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    async fn reconcile_allocations(&self, now: DateTime<Utc>) -> Result<(), SessionError> {
        let i = &self.inner;
        for (id, a) in i.usage.allocations() {
            if self.open().sessions.contains_key(&a.child) {
                continue;
            }
            let actual = if i.dirs.is_corrupt(a.child) {
                a.usage.clone()
            } else {
                match i.dirs.load_closed(a.child) {
                    Ok(state) => self.spent_from(&state, &a),
                    Err(SessionStoreError::NotFound(_)) => self.ledger_part(&a),
                    Err(SessionStoreError::Corrupt { .. }) => a.usage.clone(),
                    Err(e) => return Err(e.into()),
                }
            };
            i.usage
                .release(&id, &actual, SettledBy::Reconciled, now)
                .await?;
        }
        Ok(())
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
            Some(l) => {
                let (state, _) = i.dirs.read_open(id)?;
                *l = Live { state, epoch };
                return Ok(());
            }
            None => {}
        }
        let loaded = match i.dirs.load(id) {
            Err(SessionStoreError::Corrupt { reason, .. }) => {
                return Err(self.set_aside(id, &reason).await);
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
        *live = Some(Live {
            state: loaded.state,
            epoch,
        });
        Ok(())
    }

    /// Keep a bad log as evidence, close the session and report it gone.
    async fn set_aside(&self, id: SessionId, reason: &str) -> SessionError {
        let i = &self.inner;
        let mut event = AuditEvent::new(
            "session.closed",
            Principal::Kernel,
            "session log failed a check",
        );
        event.session = Some(id);
        event.data = serde_json::json!({"reason": "corrupt", "detail": reason});
        if let Err(e) = i.audit.append(event, Durability::Sync, Utc::now()).await {
            return e.into();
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
        if let Err(e) = i.audit.after_append(now).await {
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
        Ok(audit_seq)
    }

    /// Copy a session's last activity to the index the idle close reads.
    fn touch(&self, state: &SessionState) {
        if let Some(e) = self.open().sessions.get_mut(&state.id) {
            e.index.active_at = state.active_at;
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
    /// Idempotent by `client_ref` while its session is open: requests that
    /// race for one reference wait for the first, and all get its session
    /// (one session, one allocation). A closed session's reference is free
    /// again, so the next request creates a new session.
    ///
    /// # Errors
    /// `BadRequest`, `Forbidden`, `ParentUnavailable`, `TooManySessions`,
    /// `TooDeep`, `NoTemplate`, `ParentBudget`, `ClientRefInUse`, storage
    /// failures.
    pub async fn create(
        &self,
        by: Principal,
        req: CreateSession,
        now: DateTime<Utc>,
    ) -> Result<Created, SessionError> {
        if !matches!(by, Principal::Harness | Principal::Kernel) {
            return Err(SessionError::Forbidden);
        }
        let Some(key) = req.client_ref.clone() else {
            let view = self.create_limited(by, req, now).await?;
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
                RefStep::Found(id) => {
                    if let Some(view) = self.existing(by, id, &req).await? {
                        return Ok(Created { view, new: false });
                    }
                }
                RefStep::Wait(m) => drop(m.lock().await),
                RefStep::Mine(claim) => {
                    // `create_with` puts the reference in the map with the
                    // session; the claim then only wakes the waiters.
                    let view = self.create_limited(by, req, now).await;
                    drop(claim);
                    return view.map(|view| Created { view, new: true });
                }
            }
        }
    }

    /// The open session a `client_ref` names, if it is still open.
    async fn existing(
        &self,
        by: Principal,
        id: SessionId,
        req: &CreateSession,
    ) -> Result<Option<SessionView>, SessionError> {
        let Some((slot, index)) = self.slot(id) else {
            return Ok(None);
        };
        Self::may_see(by, index.created_by)?;
        let mut guard = slot.lock().await;
        match self.ready(id, &mut guard).await {
            Err(SessionError::NotFound(_)) => return Ok(None),
            other => other?,
        }
        let Some(live) = guard.as_ref() else {
            return Ok(None);
        };
        let state = &live.state;
        if state.closed.is_some() {
            return Ok(None);
        }
        if state.origin != req.origin || state.requested_mode != req.requested_mode {
            return Err(SessionError::ClientRefInUse(
                req.client_ref.clone().unwrap_or_default(),
            ));
        }
        Ok(Some(self.view(state, 20)))
    }

    async fn create_limited(
        &self,
        by: Principal,
        req: CreateSession,
        now: DateTime<Utc>,
    ) -> Result<SessionView, SessionError> {
        let counted = {
            let mut open = self.open();
            let max = self.inner.cfg.max_sessions;
            if open.sessions.len() + open.creating >= max {
                return Err(SessionError::TooManySessions(max));
            }
            open.creating += 1;
            Counted(self)
        };
        let created = self.create_counted(by, req, now).await;
        drop(counted);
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
            return self.create_with(by, &req, None, now).await;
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
        self.ready(parent, &mut guard).await?;
        let state = &guard
            .as_ref()
            .ok_or(SessionError::ParentUnavailable(parent))?
            .state;
        if state.closed.is_some() {
            return Err(SessionError::ParentUnavailable(parent));
        }
        let depth = self.depth(parent);
        self.create_with(by, &req, Some((state, depth)), now).await
    }

    async fn create_with(
        &self,
        by: Principal,
        req: &CreateSession,
        parent: Option<(&SessionState, u32)>,
        now: DateTime<Utc>,
    ) -> Result<SessionView, SessionError> {
        let i = &self.inner;
        let snap = i.ports.ctx.snapshot();
        let id = SessionId::new();
        let parent_usage = parent.map(|(p, _)| (self.usage_of(p), self.grant_usage_of(p)));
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
                .unwrap_or_default(),
            envelope: issued.envelope.clone(),
            audit_seq: 0,
        }));
        let mut event = AuditEvent::new("session.created", by, "session created");
        event.session = Some(id);
        event.generation = Some(snap.generation);
        event.data = serde_json::json!({
            "origin": req.origin,
            "parent": parent.map(|(p, _)| p.id),
            "mode": issued.envelope.mode,
            "rules_digest": snap.rules.digest(),
            "allocation": issued.allocation,
        });
        match self.write_opened(id, event, opened.clone(), now).await {
            Ok((audit_seq, seq)) => {
                let state = SessionState::first(&line(seq, now, opened.with_audit_seq(audit_seq)))
                    .map_err(|reason| SessionStoreError::Corrupt { id, reason })?;
                Ok(self.register(state))
            }
            Err(e) => {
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
        };
        let view = self.view(&state, 20);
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
            .filter_map(|g| g.budget.clone().map(|b| (g.id, b)))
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
    ) -> Result<(u64, u64), SessionError> {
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
                if let Err(e) = i.audit.after_append(now).await {
                    tracing::warn!(error = %e, "audit rotation failed after session.created");
                }
                Ok((ack.assigned[0].seq, ack.assigned[1].seq))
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

    fn view(&self, state: &SessionState, calls: usize) -> SessionView {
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
            recent_calls: state
                .recent
                .newest(calls.min(200))
                .map(|c| RecentCallView {
                    call: c.decision.call,
                    at: c.at,
                    tool: c.tool.clone(),
                    effect: c.decision.effect,
                    risk: c.decision.risk,
                    approval: c.decision.approval,
                    audit_seq: c.decision.audit_seq,
                    outcome: c.outcome.as_ref().map(|o| o.status),
                })
                .collect(),
        }))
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
            self.ready(id, &mut guard).await?;
            let live = guard.as_ref().ok_or(SessionError::NotFound(id))?;
            return Ok(self.view(&live.state, calls));
        }
        if self.inner.dirs.is_corrupt(id) {
            return Ok(SessionView::Corrupt { id });
        }
        match self.inner.dirs.load_closed(id) {
            Ok(state) => {
                Self::may_see(by, state.created_by)?;
                Ok(self.view(&state, calls))
            }
            Err(SessionStoreError::NotFound(_)) => Err(SessionError::NotFound(id)),
            Err(e) => Err(e.into()),
        }
    }

    /// `POST /v2/sessions/{id}/close`: closes the session and every open
    /// descendant (deepest first, `parent_closed`), and gives each subagent's
    /// unused share back to its parent. Idempotent.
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
            return match self.inner.dirs.load_closed(id) {
                Ok(state) => {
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
                Err(SessionStoreError::NotFound(_)) => Err(SessionError::NotFound(id)),
                Err(e) => Err(e.into()),
            };
        };
        Self::may_see(by, index.created_by)?;
        if by == Principal::Harness && index.created_by != Principal::Harness {
            return Err(SessionError::Forbidden);
        }
        let cascade = self.descendants(id);
        self.close_children(&cascade, now).await?;
        let ack = self
            .close_one(id, by, reason, message, cascade, None, now)
            .await?
            .ok_or(SessionError::NotFound(id))?;
        // A child created while its parent was waiting for its lock: no
        // child can be created once the parent is closed.
        let late = self.descendants(id);
        self.close_children(&late, now).await?;
        Ok(ack)
    }

    async fn close_children(
        &self,
        children: &[SessionId],
        now: DateTime<Utc>,
    ) -> Result<(), SessionError> {
        for child in children {
            match self
                .close_one(
                    *child,
                    Principal::Kernel,
                    CloseReason::ParentClosed,
                    None,
                    vec![],
                    None,
                    now,
                )
                .await
            {
                Ok(_) | Err(SessionError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Close the subagent sessions that have had no record for
    /// `subagent_idle_close_seconds`, deepest first, and give back what they
    /// did not use (Q14 (b), T03 §4.5). A session with an open child is
    /// kept; one that became active meanwhile is kept. T03-8 `maintain`
    /// calls it.
    ///
    /// # Errors
    /// Storage failures.
    pub async fn close_idle(&self, now: DateTime<Utc>) -> Result<Vec<CloseAck>, SessionError> {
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

    /// Close one session. With `idle_since`, only if it is still open, has
    /// had no record after that time and has no open child, checked under
    /// its lock (children are created under their parent's lock).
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
        let live = guard.as_mut().ok_or(SessionError::NotFound(id))?;
        let state = &mut live.state;
        if let Some(cutoff) = idle_since
            && (state.closed.is_some() || state.active_at > cutoff || !self.children(id).is_empty())
        {
            return Ok(None);
        }
        let mut audit_seq = None;
        if state.closed.is_none() {
            let mut event = AuditEvent::new("session.closed", by, "session closed");
            event.session = Some(id);
            event.data = serde_json::json!({"reason": reason, "cascade": cascade});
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
        i.dirs.write_checkpoint(state, &head)?;
        i.dirs.move_to_closed(id)?;
        let closed = state.closed.clone().ok_or(SessionError::NotFound(id))?;
        *guard = None;
        drop(guard);
        self.open().remove(id);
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
    /// session, and append them to every open ancestor with `via_child`.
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
        if !(1..=16).contains(&inputs.len()) {
            return Err(SessionError::BadRequest("sources: 1 to 16".into()));
        }
        if inputs
            .iter()
            .any(|s| s.reference.is_empty() || s.reference.chars().count() > 256)
        {
            return Err(SessionError::BadRequest(
                "reference: 1 to 256 characters".into(),
            ));
        }
        let sources: Vec<TaintSource> = inputs
            .into_iter()
            .map(|s| TaintSource {
                kind: s.kind,
                reference: s.reference,
                call: s.call,
                at: now,
            })
            .collect();
        let (taint, audit_seq) = match self.slot(id) {
            Some((slot, index)) => {
                Self::may_see(by, index.created_by)?;
                let mut guard = slot.lock().await;
                self.ready(id, &mut guard).await?;
                let live = guard.as_mut().ok_or(SessionError::NotFound(id))?;
                let seq = self
                    .add_taint(&mut live.state, by, &sources, None, now)
                    .await?;
                (live.state.taint.clone(), seq)
            }
            None => self.taint_closed(by, id, &sources, now).await?,
        };
        let mut propagated_to = Vec::new();
        let mut at = self.open().sessions.get(&id).and_then(|e| e.index.parent);
        if at.is_none() {
            at = self.inner.dirs.load_closed(id).ok().and_then(|s| s.parent);
        }
        while let Some(ancestor) = at {
            let Some((slot, index)) = self.slot(ancestor) else {
                break;
            };
            let mut guard = slot.lock().await;
            self.ready(ancestor, &mut guard).await?;
            if let Some(live) = guard.as_mut()
                && live.state.closed.is_none()
            {
                self.add_taint(&mut live.state, Principal::Kernel, &sources, Some(id), now)
                    .await?;
                propagated_to.push(ancestor);
            }
            at = index.parent;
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

    async fn add_taint(
        &self,
        state: &mut SessionState,
        by: Principal,
        sources: &[TaintSource],
        via_child: Option<SessionId>,
        now: DateTime<Utc>,
    ) -> Result<u64, SessionError> {
        let mut after = state.taint.clone();
        for s in sources {
            after
                .record(s.clone())
                .map_err(|e| SessionError::BadRequest(e.to_string()))?;
        }
        let mut event = AuditEvent::new("session.tainted", by, "session read untrusted content");
        event.session = Some(state.id);
        event.data = serde_json::json!({"sources": sources.len(), "via_child": via_child});
        let rec = SessionRec::Tainted(TaintedRec {
            sources: sources.to_vec(),
            via_child,
            dropped_total: after.dropped(),
            audit_seq: 0,
        });
        self.append(state, event, rec, Durability::Sync, now).await
    }

    /// A closed session's log in `closed/` takes the late record (T03 §4.8).
    async fn taint_closed(
        &self,
        by: Principal,
        id: SessionId,
        sources: &[TaintSource],
        now: DateTime<Utc>,
    ) -> Result<(TaintState, u64), SessionError> {
        let i = &self.inner;
        let mut state = match i.dirs.load_closed(id) {
            Ok(state) => state,
            Err(SessionStoreError::NotFound(_)) => return Err(SessionError::NotFound(id)),
            Err(e) => return Err(e.into()),
        };
        Self::may_see(by, state.created_by)?;
        i.writer
            .add_log(log_id(id), i.dirs.reopen_closed(id)?)
            .await?;
        let added = self.add_taint(&mut state, by, sources, None, now).await;
        i.writer.remove_log(log_id(id)).await?;
        Ok((state.taint, added?))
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
            confirmed_grants: &state.confirmed,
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
        check_call(by, &req)?;
        let Some((slot, index)) = self.slot(id) else {
            return self.deny_closed(id, &req, now).await;
        };
        if index.created_by != Principal::Harness {
            return Err(SessionError::NotFound(id));
        }
        let mut guard = slot.lock().await;
        self.ready(id, &mut guard).await?;
        let live = guard.as_mut().ok_or(SessionError::NotFound(id))?;
        let state = &mut live.state;
        let digest = request_digest(&req);
        let mut prior_approval = None;
        if let Some(prior) = state.recent.get(req.call) {
            match prior.decision.effect {
                Effect::Allow if prior.request_digest == digest => {
                    return Ok(prior.decision.clone());
                }
                Effect::Allow => return Err(SessionError::CallConflict(req.call)),
                Effect::Ask => prior_approval = prior.decision.approval,
                Effect::Deny => {}
            }
        }
        let i = &self.inner;
        let facts = prior_approval.and_then(|a| i.ports.approvals.view(a));
        let snap = i.ports.ctx.snapshot();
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
        let verdict = evaluate(&snap.rules, &state.envelope, &req, &ectx);
        let approved = verdict.effect == Effect::Allow
            && verdict
                .reasons
                .iter()
                .any(|r| r.code == ReasonCode::Approved.as_str());
        // T01: only an `Ask` names an approval; the one an approved call
        // used goes to its audit record.
        let approval =
            self.approval_for(id, &req, &verdict, facts.as_ref(), state.taint.is_tainted())?;
        let used = if approved { prior_approval } else { None };
        let execute = if verdict.effect == Effect::Allow {
            Self::authorized_exec(&req, &verdict, &state.envelope, &ectx)
        } else {
            None
        };
        let sync = verdict.effect != Effect::Allow
            || approved
            || verdict.risk >= Some(RiskLevel::L3ExternalSideEffect)
            || req
                .actions
                .iter()
                .any(|a| matches!(a, Action::HarnessChange { .. }));
        let mut decision = Decision {
            call: req.call,
            effect: verdict.effect,
            risk: verdict.risk,
            reasons: verdict.reasons.clone(),
            approval,
            constraints: verdict.constraints.clone(),
            audit_seq: 0,
        };
        let mut event = Self::call_event(id, &req, &decision, &digest, state.envelope.generation);
        if let Some(a) = used {
            event.data["approval"] = serde_json::json!(a);
        }
        let rec = Self::call_record(&req, digest, &verdict, &decision, execute, sync);
        let durability = if sync {
            Durability::Sync
        } else {
            Durability::Batched
        };
        decision.audit_seq = self.append(state, event, rec, durability, now).await?;
        if let Some(a) = used
            && let Err(e) = i.ports.approvals.consume(a)
        {
            // The decision is on disk; T03-16 consumes it again at start.
            tracing::warn!(approval = %a, error = %e, "could not mark an approval used");
        }
        Ok(decision)
    }

    /// The approval an `Ask` points at: the pending one while the call is
    /// unchanged, otherwise a new request.
    fn approval_for(
        &self,
        id: SessionId,
        req: &CallRequest,
        verdict: &Verdict,
        facts: Option<&ApprovalFacts>,
        tainted: bool,
    ) -> Result<Option<ApprovalId>, SessionError> {
        let (Effect::Ask, Some((subject, want))) = (verdict.effect, &verdict.approval) else {
            return Ok(None);
        };
        if let Some(f) = facts
            && f.digest == *want
            && f.status == ApprovalStatus::Pending
        {
            return Ok(Some(f.id));
        }
        self.inner
            .ports
            .approvals
            .request(ApprovalRequest {
                session: id,
                call: req.call,
                summary: req.summary.clone(),
                subject: subject.clone(),
                digest: want.clone(),
                risk: verdict.risk,
                tainted,
                ttl_seconds: self.inner.cfg.call_approval_ttl_seconds,
            })
            .map(Some)
            .map_err(SessionError::Approval)
    }

    fn call_event(
        id: SessionId,
        req: &CallRequest,
        decision: &Decision,
        digest: &str,
        generation: GenerationId,
    ) -> AuditEvent {
        let mut event = AuditEvent::new("call.authorized", Principal::Harness, req.summary.clone());
        event.session = Some(id);
        event.call = Some(req.call);
        event.generation = Some(generation);
        event.data = serde_json::json!({
            "tool": req.tool,
            "effect": decision.effect,
            "risk": decision.risk,
            "reasons": decision.reasons.iter().map(|r| r.code.clone()).collect::<Vec<_>>(),
            "approval": decision.approval,
            "request_digest": digest,
        });
        event
    }

    fn call_record(
        req: &CallRequest,
        digest: String,
        verdict: &Verdict,
        decision: &Decision,
        execute: Option<AuthorizedExec>,
        sync: bool,
    ) -> SessionRec {
        SessionRec::Call(Box::new(CallRec {
            tool: req.tool.clone(),
            request_digest: digest,
            input_digest: req.input_digest.clone(),
            durability: if sync {
                RecordDurability::Sync
            } else {
                RecordDurability::Batched
            },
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
        let state = match self.inner.dirs.load_closed(id) {
            Ok(state) => state,
            Err(SessionStoreError::NotFound(_)) => return Err(SessionError::NotFound(id)),
            Err(e) => return Err(e.into()),
        };
        if state.created_by != Principal::Harness {
            return Err(SessionError::NotFound(id));
        }
        let reasons = vec![ReasonCode::EnvelopeExpired.reason("the session is closed")];
        let mut event = AuditEvent::new("call.authorized", Principal::Harness, req.summary.clone());
        event.session = Some(id);
        event.call = Some(req.call);
        event.data = serde_json::json!({
            "tool": req.tool, "effect": "deny", "risk": null,
            "reasons": ["envelope_expired"], "approval": null,
        });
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
    /// # Errors
    /// `Forbidden`, `BadRequest`, `NotFound`, `CallNotFound` (calls older
    /// than the ones kept in memory too), `OutcomeConflict`, storage failures.
    pub async fn record_outcome(
        &self,
        by: Principal,
        id: SessionId,
        report: OutcomeReport,
        now: DateTime<Utc>,
    ) -> Result<OutcomeAck, SessionError> {
        if by != Principal::Harness {
            return Err(SessionError::Forbidden);
        }
        check_outcome(&report)?;
        if let Some((slot, index)) = self.slot(id) {
            if index.created_by != Principal::Harness {
                return Err(SessionError::NotFound(id));
            }
            let mut guard = slot.lock().await;
            self.ready(id, &mut guard).await?;
            let live = guard.as_mut().ok_or(SessionError::NotFound(id))?;
            return self.outcome_into(&mut live.state, report, now).await;
        }
        let i = &self.inner;
        let mut state = match i.dirs.load_closed(id) {
            Ok(state) => state,
            Err(SessionStoreError::NotFound(_)) => return Err(SessionError::NotFound(id)),
            Err(e) => return Err(e.into()),
        };
        if state.created_by != Principal::Harness {
            return Err(SessionError::NotFound(id));
        }
        i.writer
            .add_log(log_id(id), i.dirs.reopen_closed(id)?)
            .await?;
        let recorded = self.outcome_into(&mut state, report, now).await;
        i.writer.remove_log(log_id(id)).await?;
        recorded
    }

    async fn outcome_into(
        &self,
        state: &mut SessionState,
        report: OutcomeReport,
        now: DateTime<Utc>,
    ) -> Result<OutcomeAck, SessionError> {
        let call = report.call;
        let entry = state
            .recent
            .get(call)
            .cloned()
            .ok_or(SessionError::CallNotFound(call))?;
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
            } == existing;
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
        let sync = !authorized || entry.decision.risk >= Some(RiskLevel::L3ExternalSideEffect);
        let mut event = AuditEvent::new("call.outcome", Principal::Harness, "call outcome");
        event.session = Some(state.id);
        event.call = Some(call);
        event.data = serde_json::json!({
            "status": rec.status,
            "authorized": authorized,
            "exec": rec.exec,
            "exit_code": rec.exit_code,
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
        let (slot, _) = self.slot(id).ok_or(SessionError::NotFound(id))?;
        let mut guard = slot.lock().await;
        self.ready(id, &mut guard).await?;
        let state = &guard.as_ref().ok_or(SessionError::NotFound(id))?.state;
        let i = &self.inner;
        let snap = i.ports.ctx.snapshot();
        let session_usage = self.usage_of(state);
        let grant_usage = self.grant_usage_of(state);
        let ectx = Self::eval_ctx(&snap, state, &session_usage, &grant_usage, None, now);
        let verdict = evaluate_model_call(&snap.rules, &state.envelope, provider, model, &ectx);
        if verdict.effect != Effect::Allow {
            return Ok(ModelCallGrant::Denied(Box::new(verdict)));
        }
        let ticket = i
            .usage
            .reserve(
                Reservation {
                    session: Some(id),
                    grant: verdict.charges.iter().find_map(|c| c.grant),
                    principal: Principal::Harness,
                    source: Source::Model,
                    origin: origin_kind(&state.origin),
                    provider: Some(provider.clone()),
                    model: Some(model.to_owned()),
                    usage: reserve,
                },
                now,
            )
            .await?;
        Ok(ModelCallGrant::Allowed {
            verdict: Box::new(verdict),
            ticket,
        })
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
        let (slot, _) = self.slot(id).ok_or(SessionError::NotFound(id))?;
        let mut guard = slot.lock().await;
        self.ready(id, &mut guard).await?;
        let state = &guard.as_ref().ok_or(SessionError::NotFound(id))?.state;
        if state.recent.get(call).is_none_or(|c| c.execute.is_none()) {
            return Err(SessionError::CallNotFound(call));
        }
        Ok(self
            .inner
            .usage
            .reserve(
                Reservation {
                    session: Some(id),
                    grant: None,
                    principal: Principal::Harness,
                    source: Source::Exec,
                    origin: origin_kind(&state.origin),
                    provider: None,
                    model: None,
                    usage: reserve,
                },
                now,
            )
            .await?)
    }

    fn lookup(state: &SessionState, call: CallId, open: bool, now: DateTime<Utc>) -> ExecLookup {
        let Some(entry) = state.recent.get(call) else {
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
            return match self.inner.dirs.load_closed(id) {
                Ok(state) => Ok(Self::lookup(&state, call, false, now)),
                Err(SessionStoreError::NotFound(_)) => Ok(ExecLookup::NotFound),
                Err(e) => Err(e.into()),
            };
        };
        let mut guard = slot.lock().await;
        self.ready(id, &mut guard).await?;
        let state = &guard.as_ref().ok_or(SessionError::NotFound(id))?.state;
        Ok(Self::lookup(state, call, true, now))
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
        let Some((slot, _)) = self.slot(id) else {
            return Ok(false);
        };
        let mut guard = slot.lock().await;
        self.ready(id, &mut guard).await?;
        let state = &mut guard.as_mut().ok_or(SessionError::NotFound(id))?.state;
        let runnable = state.closed.is_none()
            && state.recent.get(call).is_some_and(|c| {
                c.decision.effect == Effect::Allow && c.execute.is_some() && c.consumed_by.is_none()
            });
        if !runnable {
            return Ok(false);
        }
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
        Ok(true)
    }

    /// The ids of the open sessions, for T04 and `maintain`.
    #[must_use]
    pub fn open_sessions(&self) -> BTreeSet<SessionId> {
        self.open().sessions.keys().copied().collect()
    }
}
