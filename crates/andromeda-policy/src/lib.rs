//! Deterministic authorization for Andromeda actions.

pub mod confirm;
pub mod evaluate;
mod hosts;
mod paths;
pub mod reason;
pub mod rules;
pub mod template;
pub mod v1;

pub use confirm::{APPROVAL_DOMAIN, ApprovalSubject, approval_digest};
pub use evaluate::{
    ApprovalFacts, ApprovalStatus, BrokerFacts, ChangeFacts, Charge, EvalContext, IsolationFacts,
    ProgramResolver, Verdict, evaluate, evaluate_model_call,
};
pub use reason::ReasonCode;
pub use rules::{PathVars, RuleError, RuleErrorKind, RuleSet, RuleSource};
pub use template::{
    EnvelopeRequest, EnvelopeSpec, GrantAllocation, GrantSpec, ParentFacts, TemplateError,
    envelope_spec,
};
pub use v1::{DecisionEffect, EvaluationContext, PolicyDecision, PolicyEngine, PolicySet};
