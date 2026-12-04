//! Deterministic authorization for Andromeda actions.

mod hosts;
mod paths;
pub mod reason;
pub mod rules;
pub mod template;
pub mod v1;

pub use reason::ReasonCode;
pub use rules::{PathVars, RuleError, RuleErrorKind, RuleSet, RuleSource};
pub use template::{
    EnvelopeRequest, EnvelopeSpec, GrantSpec, ParentFacts, TemplateError, envelope_spec,
};
pub use v1::{DecisionEffect, EvaluationContext, PolicyDecision, PolicyEngine, PolicySet};
