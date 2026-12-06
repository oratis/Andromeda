//! What the session service needs from the rest of `andromedad` (T03
//! §4.7.2): the envelope issuer (T04, over T02 `envelope_spec`) and the
//! current kernel context. They are traits so this crate does not depend on
//! the daemon; T04 implements them.

use std::collections::BTreeMap;
use std::sync::Arc;

use andromeda_core::{
    CapabilityId, Envelope, GenerationId, Grant, IsolationAttestation, PermissionMode, Posture,
    ProviderId, SessionId, SessionOrigin, Usage,
};
use andromeda_policy::{BrokerFacts, RuleSet};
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

    /// The envelope and each of its grants carry this kernel's signature
    /// (T02 §4.6: T03 checks once when it loads a session).
    fn verify_envelope(&self, envelope: &Envelope) -> bool;
}
