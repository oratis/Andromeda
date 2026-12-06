//! The session service (T03 §4.7.2, T03-7): create, get, taint and close,
//! with the subagent budget allocations of Q14 (b) and upward taint
//! propagation. `authorize`, `record_outcome`, `model_call` and
//! `exec_started` build on this in the second part of T03-7.
//!
//! Every open session has a lock of its own, held while its state changes
//! and across the write of its records; the map of open sessions is only
//! locked briefly and never across an await. A writer failure leaves memory
//! ahead of the disk, so a session loaded at an earlier writer epoch is
//! read again from its log before use (T03 §4.9.2).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use andromeda_core::{
    Budget, CallId, CapabilityId, Effect, Envelope, OutcomeStatus, PermissionMode, Principal,
    RiskLevel, SessionId, SessionOrigin, TaintKind, TaintSource, TaintState, Usage,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::Mutex;

use super::ports::{EnvelopeIssuer, IssueError, IssueRequest, KernelContext, ParentUsage};
use super::record::{CloseReason, ClosedRec, OpenedRec, SessionLine, SessionRec, TaintedRec};
use super::state::{ClosedInfo, SessionState};
use super::store::{IndexEntry, SessionDirs, SessionStoreError, log_id, op_after_audit};
use crate::audit::{AuditError, AuditEvent, AuditLog};
use crate::usage::{AllocatedFrom, Allocation, SettledBy, UsageError, UsageStore};
use crate::writer::{Durability, Txn, Writer, WriterError};

/// `[sessions]` and T04 `limits` settings the service uses.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// T04 `limits.max_sessions`.
    pub max_sessions: usize,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self { max_sessions: 64 }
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
    issuer: Arc<dyn EnvelopeIssuer>,
    ctx: Arc<dyn KernelContext>,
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

/// `session.created` (T03 §4.4.1).
fn created_event(
    by: Principal,
    req: &CreateSession,
    parent: Option<&SessionState>,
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
        "inherited_taint": parent.map_or(0, |p| p.taint.sources().len()),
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
        issuer: Arc<dyn EnvelopeIssuer>,
        ctx: Arc<dyn KernelContext>,
        cfg: SessionConfig,
        index: Vec<IndexEntry>,
        now: DateTime<Utc>,
    ) -> Result<Self, SessionError> {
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
                issuer,
                ctx,
                cfg,
                open: StdMutex::new(Open {
                    sessions,
                    ..Open::default()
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
                match i.dirs.load_closed(a.child) {
                    Ok(state) => self.spent_from(&state, a),
                    Err(SessionStoreError::NotFound(_)) => self.ledger_part(a),
                    Err(SessionStoreError::Corrupt { .. }) => a.usage.clone(),
                    Err(e) => return Err(e.into()),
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
            // Closed (and moved) while this request waited for the lock:
            // no longer open, so it leaves the map if it is still there.
            Err(SessionStoreError::NotFound(_)) => {
                self.open().sessions.remove(&id);
                return Err(SessionError::NotFound(id));
            }
            other => other?,
        };
        if loaded.state.envelope.grants.len() > 256
            || !i.issuer.verify_envelope(&loaded.state.envelope)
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
        event.data = serde_json::json!({
            "reason": "corrupt",
            "by": Principal::Kernel,
            "cascade": [],
            "detail": reason,
        });
        if let Err(e) = i.audit.append(event, Durability::Sync, Utc::now()).await {
            return e.into();
        }
        if let Err(e) = i.dirs.mark_corrupt(id) {
            return e.into();
        }
        self.open().sessions.remove(&id);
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
        Ok(audit_seq)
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
    ) -> Result<SessionView, SessionError> {
        self.detached(move |s| async move { s.create_inner(by, req, now).await })
            .await
    }

    async fn create_inner(
        &self,
        by: Principal,
        req: CreateSession,
        now: DateTime<Utc>,
    ) -> Result<SessionView, SessionError> {
        if !matches!(by, Principal::Harness | Principal::Kernel) {
            return Err(SessionError::Forbidden);
        }
        if req
            .client_ref
            .as_deref()
            .is_some_and(|r| !valid_client_ref(r))
        {
            return Err(SessionError::BadRequest("client_ref".into()));
        }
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
        let snap = i.ctx.snapshot();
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
        let event = created_event(by, req, parent.map(|(p, _)| p), &issued, &snap);
        match self.write_opened(id, event, opened.clone(), now).await {
            Ok((audit_seq, seq)) => {
                let state = SessionState::first(&line(seq, now, opened.with_audit_seq(audit_seq)))
                    .map_err(|reason| SessionStoreError::Corrupt { id, reason })?;
                let index = IndexEntry {
                    id,
                    created_by: by,
                    parent: state.parent,
                    expires_at: state.envelope.expires_at,
                };
                let view = self.view(&state, 20);
                let live = Live {
                    state,
                    epoch: i.writer.epoch(),
                };
                self.open().sessions.insert(
                    id,
                    Entry {
                        index,
                        slot: Arc::new(Mutex::new(Some(live))),
                    },
                );
                Ok(view)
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
        let snap = self.inner.ctx.snapshot();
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
            match self.ready(id, &mut guard).await {
                Ok(()) => {
                    if let Some(live) = guard.as_ref() {
                        return Ok(self.view(&live.state, calls));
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
        let message = message.map(|m| clean(&m));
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
            return self.closed_ack(by, id);
        };
        Self::may_see(by, index.created_by)?;
        if by == Principal::Harness && index.created_by != Principal::Harness {
            return Err(SessionError::Forbidden);
        }
        self.open().closing.insert(id);
        let _closing = Closing { service: self, id };
        let mut cascade = Vec::new();
        loop {
            self.close_below(id, &mut cascade, now).await?;
            match self
                .close_one(id, by, reason, message.clone(), cascade.clone(), now)
                .await
            {
                Ok(Some(ack)) => return Ok(ack),
                // A child registered after the last pass: close it first.
                Ok(None) => {}
                Err(SessionError::NotFound(_)) => return self.closed_ack(by, id),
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

    /// The answer for a session that is already closed.
    fn closed_ack(&self, by: Principal, id: SessionId) -> Result<CloseAck, SessionError> {
        match self.inner.dirs.load_closed(id) {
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
        }
    }

    /// Close one session that has no open child, checked under its lock
    /// (children are created under their parent's lock); `None` when it
    /// still has one.
    async fn close_one(
        &self,
        id: SessionId,
        by: Principal,
        reason: CloseReason,
        message: Option<String>,
        cascade: Vec<SessionId>,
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
        let mut audit_seq = None;
        if state.closed.is_none() {
            let mut event = AuditEvent::new("session.closed", by, "session closed");
            event.session = Some(id);
            event.data = serde_json::json!({"reason": reason, "by": by, "cascade": cascade});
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
        self.open().sessions.remove(&id);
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
                reference: clean(&s.reference),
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
        let mut open_result = None;
        if let Some((slot, index)) = self.slot(id) {
            Self::may_see(by, index.created_by)?;
            parent = index.parent;
            let mut guard = slot.lock().await;
            match self.ready(id, &mut guard).await {
                Ok(()) => {
                    if let Some(live) = guard.as_mut() {
                        let seq = self
                            .add_taint(&mut live.state, by, &sources, None, now)
                            .await?;
                        open_result = Some((live.state.taint.clone(), seq));
                    }
                }
                // Closed while this request waited: the closed log takes it.
                Err(SessionError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        let (taint, audit_seq) = if let Some(done) = open_result {
            done
        } else {
            let (taint, seq, closed_parent) = self.taint_closed(by, id, &sources, now).await?;
            parent = closed_parent;
            (taint, seq)
        };
        let mut propagated_to = Vec::new();
        let mut at = parent;
        while let Some(ancestor) = at {
            if let Some((slot, index)) = self.slot(ancestor) {
                at = index.parent;
                let mut guard = slot.lock().await;
                match self.ready(ancestor, &mut guard).await {
                    Ok(()) => {}
                    Err(SessionError::NotFound(_)) => continue,
                    Err(e) => return Err(e),
                }
                if let Some(live) = guard.as_mut()
                    && live.state.closed.is_none()
                {
                    self.add_taint(&mut live.state, Principal::Kernel, &sources, Some(id), now)
                        .await?;
                    propagated_to.push(ancestor);
                }
            } else {
                // A closed ancestor is skipped; its own parent may be open.
                // An I/O error is a 503 (the harness retries; the taint is
                // recorded again, which only repeats sources); a corrupt or
                // deleted ancestor ends the chain, its parent is unknown.
                at = match self.inner.dirs.load_closed(ancestor) {
                    Ok(state) => state.parent,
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
        event.data = serde_json::json!({
            "sources": sources
                .iter()
                .map(|s| serde_json::json!({"kind": s.kind, "reference": s.reference, "call": s.call}))
                .collect::<Vec<_>>(),
            "via_child": via_child,
            "total_sources": after.sources().len(),
            "dropped": after.dropped(),
        });
        let rec = SessionRec::Tainted(TaintedRec {
            sources: sources.to_vec(),
            via_child,
            dropped_total: after.dropped(),
            audit_seq: 0,
        });
        self.append(state, event, rec, Durability::Sync, now).await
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

    /// A closed session's log in `closed/` takes the late record (T03 §4.8),
    /// under the session's closed-log lock from load to release, so two
    /// late appends never write from the same head. Returns the taint, the
    /// audit seq and the session's parent.
    async fn taint_closed(
        &self,
        by: Principal,
        id: SessionId,
        sources: &[TaintSource],
        now: DateTime<Utc>,
    ) -> Result<(TaintState, u64, Option<SessionId>), SessionError> {
        let lock = self.closed_lock(id);
        let result = async {
            let _held = lock.lock().await;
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
            Ok((state.taint, added?, state.parent))
        }
        .await;
        self.release_closed_lock(id, lock);
        result
    }

    /// The ids of the open sessions, for T04 and `maintain`.
    #[must_use]
    pub fn open_sessions(&self) -> BTreeSet<SessionId> {
        self.open().sessions.keys().copied().collect()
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
