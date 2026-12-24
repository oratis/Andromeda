//! Stable, model-independent contracts for the Andromeda task runtime.
//!
//! The model may propose an [`ActionPlan`], but only deterministic host code
//! may grant capabilities, transition task state, execute actions, or record
//! evidence.

pub mod action;
pub mod audit;
pub mod budget;
pub mod call;
pub mod capability_signing;
pub mod change;
pub mod describe;
pub mod encoding;
pub mod envelope;
pub mod grant;
pub mod ids;
pub mod isolation;
pub mod paths;
pub mod plan;
pub mod posture;
pub mod principal;

pub mod signing;
pub mod taint;
pub mod text;
pub mod v1;

pub use action::{
    Action, EnvPolicy, ExecLimits, InvalidAction, ModelPurpose, NetworkNeed, PackageManager,
    PackageOp,
};
pub use audit::{AuditRecord, InvalidAuditRecord};
pub use budget::{Budget, BudgetDimension, Usage};
pub use call::{CallRequest, Decision, Effect, ExecConstraints, InvalidCall, Reason};
pub use capability_signing::{
    CapabilityKeyring, CapabilitySignatureStatus, CapabilitySigningKey, SignatureError,
    verify_capability_signature,
};
pub use change::{ChangeClassification, ChangeDirection, HarnessKind, InvalidClassification, Ring};
pub use envelope::{Envelope, PermissionMode, SessionOrigin};
pub use grant::{
    ConfirmationPolicy, Coverage, Grant, GrantSource, HostPattern, InvalidHostPattern,
    PackageOperations, ProgramSelector, Resource, default_port,
};
pub use ids::{
    ApprovalId, CallId, ChangeId, EnvelopeId, GenerationId, InvalidId, ItemName, ProviderId,
    SecretName, SessionId,
};
pub use isolation::{IsolationAttestation, MachineBoundary, SandboxFeature, isolation_satisfied};
pub use paths::{Executable, InstallLayout, Paths, PathsConfig, PathsError, install_layout};
pub use plan::{ActionPlan as VersionedActionPlan, ActionPlanV2, ActionSpecV2, PlanUpgradeError};
pub use posture::{DegradedReason, EgressControl, Posture, PostureKind, PrincipalSeparation};
pub use principal::{Principal, PrincipalInfo, UnknownPrincipal};
pub use signing::{
    Keyring, Signable, SignatureStatus, SigningKey, key_id, sign, signing_bytes, verify,
};
pub use taint::{InvalidTaint, TaintKind, TaintSource, TaintState};
pub use v1::*;
