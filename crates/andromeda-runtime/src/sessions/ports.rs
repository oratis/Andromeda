//! What the session service needs from the rest of `andromedad` (T03
//! §4.7.2): the envelope issuer (T04, over T02 `envelope_spec`), the
//! approval broker (T04) and the current kernel context. They are traits so
//! this crate does not depend on the daemon; T04 implements them.

use std::collections::BTreeMap;
use std::sync::Arc;

use andromeda_core::{
    ApprovalId, CallId, CapabilityId, Envelope, GenerationId, Grant, IsolationAttestation,
    PermissionMode, Posture, ProviderId, Resource, RiskLevel, SessionId, SessionOrigin, Usage,
};
use andromeda_policy::{ApprovalFacts, ApprovalSubject, BrokerFacts, ReasonCode, RuleSet};
use chrono::{DateTime, Utc};

/// One consistent view of the kernel's policy, posture and brokers; T04
/// swaps it when a generation activates or the posture changes.
#[derive(Debug, Clone)]
pub struct ContextSnapshot {
    pub rules: Arc<RuleSet>,
    pub generation: GenerationId,
    pub posture: Arc<Posture>,
    pub posture_digest: String,
    pub executor: Arc<IsolationAttestation>,
    pub harness: Arc<IsolationAttestation>,
    pub brokers: BrokerFacts,
    pub stopped: bool,
    pub model_routes: Arc<Vec<(ProviderId, Vec<String>)>>,
}

pub trait KernelContext: Send + Sync + 'static {
    fn snapshot(&self) -> Arc<ContextSnapshot>;
}

/// A subagent's parent, as the issuer needs it for T02 `ParentFacts`.
#[derive(Debug, Clone, Copy)]
pub struct ParentUsage<'a> {
    pub envelope: &'a Envelope,
    /// Calls and ledger usage, counting what its open children hold.
    pub usage: &'a Usage,
    pub grant_usage: &'a BTreeMap<CapabilityId, Usage>,
    /// Root sessions have depth zero.
    pub depth: u32,
}

pub struct IssueRequest<'a> {
    pub ctx: &'a ContextSnapshot,
    pub session: SessionId,
    pub origin: &'a SessionOrigin,
    pub requested_mode: Option<PermissionMode>,
    pub parent: Option<ParentUsage<'a>>,
    pub created_at: DateTime<Utc>,
    /// A re-issue may not end later than the envelope it replaces.
    pub not_after: Option<DateTime<Utc>>,
    /// `Approval` and `Operator` grants kept by a re-issue.
    pub carry_grants: &'a [Grant],
    /// The envelope a re-issue replaces (T03 §4.9.3): its grants for the
    /// same resources keep their IDs, and a subagent keeps its budgets.
    pub replaces: Option<&'a Envelope>,
    pub now: DateTime<Utc>,
}

/// A child's copy of a finite parent grant and what it takes from it
/// (T02 `GrantSpec.allocated_from`, with the id the issuer assigned).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantLending {
    pub child: CapabilityId,
    pub parent: CapabilityId,
    pub usage: Usage,
}

/// A signed envelope and, for a subagent, what it takes from its parent
/// (Q14 (b), T02 §4.5): `EnvelopeSpec.allocation` and the grant lendings.
#[derive(Debug, Clone)]
pub struct Issued {
    pub envelope: Envelope,
    pub allocation: Usage,
    pub lendings: Vec<GrantLending>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IssueError {
    #[error("no envelope template for this origin and posture")]
    NoTemplate,
    #[error("subagent depth exceeds the policy ceiling")]
    TooDeep,
    #[error("the parent session cannot be delegated from")]
    InvalidParent,
    #[error("{0}")]
    Other(String),
}

pub trait EnvelopeIssuer: Send + Sync + 'static {
    /// # Errors
    /// What T02 `envelope_spec` refuses, or a signing failure.
    fn issue(&self, req: &IssueRequest<'_>) -> Result<Issued, IssueError>;

    /// `resources` signed as grants a person gave `session` for the rest
    /// of it (T03 §4.9.2 step ⑨, F04 §3.3 `scope = session`): `source =
    /// Approval`, issued to the harness, confirmed `never`, no budget of
    /// their own, valid as long as the envelope they are added to.
    ///
    /// # Errors
    /// A signing failure.
    fn sign_grants(
        &self,
        session: SessionId,
        approval: ApprovalId,
        resources: &[Resource],
        now: DateTime<Utc>,
    ) -> Result<Vec<Grant>, IssueError>;

    /// The envelope and each of its grants carry this kernel's signature
    /// (T02 §4.6: T03 checks once when it loads a session).
    fn verify_envelope(&self, envelope: &Envelope) -> bool;
}

/// What a person is asked to confirm (T04 `NewApproval{kind: Call, …}`).
#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    pub session: SessionId,
    pub call: CallId,
    /// The harness's own words; the interface marks them as such.
    pub summary: String,
    pub subject: ApprovalSubject,
    /// T02 `approval_digest(subject)`.
    pub digest: String,
    pub risk: Option<RiskLevel>,
    pub tainted: bool,
    pub ttl_seconds: u64,
    /// What approving this call confirms for the rest of the session, in a
    /// person's words (F04 §3.3; T02 `ConfirmKey::describe`): empty when it
    /// asks every time.
    pub confirms: Vec<String>,
    /// The kernel's account of why (F04 §5.1 `details`).
    pub details: CallDetails,
}

/// Why a call is asked, all from typed kernel data (F04 §5.1 `details`):
/// nothing here is the harness's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallDetails {
    /// T02's reasons, codes and texts, in order.
    pub reasons: Vec<andromeda_core::Reason>,
    /// Where the session's taint came from: the sources it kept.
    pub taint_sources: Vec<andromeda_core::TaintSource>,
    /// How many more sources tainted the session than it kept (a session
    /// keeps at most 64, T01 `TaintState`): never silently left out, as
    /// the newest are the ones dropped (#298 review, ADR 0007).
    pub taint_dropped: u64,
    pub session_origin: andromeda_core::SessionOrigin,
    pub envelope_mode: andromeda_core::PermissionMode,
}

/// A boxed future, for the async methods of the ports.
pub type PortFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// What the broker did with a request (F04 §3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requested {
    /// A person is asked: a new item, or the pending one for the same call
    /// and content.
    Asked(ApprovalId),
    /// Not asked at all: the call is denied with this reason
    /// (`approval_denied` during the cooldown after a person refused the
    /// same actions, `too_many_pending` at the caps).
    Refused { code: ReasonCode, message: String },
}

/// T04's approval broker, as far as calls need it.
pub trait ApprovalPort: Send + Sync + 'static {
    /// Record a request, with its `approval.requested` audit record, before
    /// answering.
    ///
    /// # Errors
    /// The broker cannot take it (storage or audit): 503.
    fn request(&self, req: ApprovalRequest) -> PortFuture<'_, Result<Requested, String>>;

    /// The current facts of an earlier request, if it is known.
    fn view(&self, id: ApprovalId) -> Option<ApprovalFacts>;

    /// Whether `id` was approved for the rest of the session (F04 §3.3
    /// `scope = session`), not only for its call.
    fn for_session(&self, id: ApprovalId) -> bool {
        let _ = id;
        false
    }

    /// Mark an approval used. Idempotent.
    ///
    /// # Errors
    /// The broker cannot record it now.
    fn consume(&self, id: ApprovalId) -> PortFuture<'_, Result<(), String>>;

    /// `session` is closed: its items still waiting or approved and unused
    /// are cancelled (F04 §5.2 `session_closed`). Called after the close is
    /// on record; a failure is logged, and the next minute's maintenance
    /// (or the next start) catches up. No default: a broker that forgot it
    /// would cancel nothing, silently (#298 review).
    ///
    /// # Errors
    /// The broker cannot record it now.
    fn session_closed(&self, session: SessionId) -> PortFuture<'_, Result<(), String>>;
}

/// The stored secret values (T05 `SecretStore::scan`): the harness's text
/// is checked against them before it reaches a session log or the audit
/// chain, where nothing can be removed later (T03 §4.13, T04-5).
pub trait SecretScan: Send + Sync {
    /// The names of stored secrets that appear in `text` (literally or
    /// encoded); never the values.
    fn secrets_in(&self, text: &str) -> Vec<String>;
}

/// No stored secrets (tests, and a kernel without a secret store).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSecrets;

impl SecretScan for NoSecrets {
    fn secrets_in(&self, _text: &str) -> Vec<String> {
        Vec::new()
    }
}

/// The service's collaborators.
#[derive(Clone)]
pub struct Ports {
    pub issuer: Arc<dyn EnvelopeIssuer>,
    pub approvals: Arc<dyn ApprovalPort>,
    pub ctx: Arc<dyn KernelContext>,
    pub secrets: Arc<dyn SecretScan>,
}
