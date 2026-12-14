//! Schema v1 task, action and capability contracts.

mod action;
mod capability;
mod task;

pub(crate) use action::validate_dependencies;
pub use action::{
    ActionId, ActionKind, ActionOutcome, ActionPlan, ActionSpec, Evidence, OutcomeStatus,
    PlanValidationError, RecoverySemantics, RiskLevel,
};
pub use capability::{
    Capability, CapabilityId, CapabilityResource, CapabilitySignature, FileAccess, IsolationLevel,
    SignatureHex, normalized_absolute,
};
pub use task::{Intent, TaskId, TaskState, TaskTransitionError};
