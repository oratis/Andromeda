//! Deterministic authorization for Andromeda actions.

pub mod confirm;
pub mod direction;
pub mod egress;
pub mod evaluate;
mod hosts;
pub mod mapping;
mod paths;
pub mod reason;
pub mod rules;
pub mod session_confirm;
pub mod template;
pub mod v1;

pub use confirm::{APPROVAL_DOMAIN, ApprovalSubject, approval_digest};
pub use direction::{DirectionReport, rules_direction};
pub use egress::{
    EgressDecision, decide_egress, denied_address, egress_hosts, generation_egress_hosts,
    harness_egress_hosts,
};
pub use evaluate::{
    ApprovalFacts, ApprovalStatus, BrokerFacts, ChangeFacts, ChangeRows, ChangeRule, Charge,
    EvalContext, IsolationFacts, ProgramResolver, RouteRemoval, Verdict, change_rows, evaluate,
    evaluate_model_call,
};
pub use mapping::{WardenMapping, warden_mapping};
pub use reason::ReasonCode;
pub use rules::{PathVars, RuleError, RuleErrorKind, RuleSet, RuleSource};
pub use session_confirm::{ConfirmKey, ConfirmOrigin, kept_confirm_rules};
pub use template::{
    EnvelopeRequest, EnvelopeSpec, GrantAllocation, GrantSpec, ParentFacts, TemplateError,
    ToolExec, envelope_spec, template_budget,
};
pub use v1::{DecisionEffect, EvaluationContext, PolicyDecision, PolicyEngine, PolicySet};
