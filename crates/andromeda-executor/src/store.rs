//! What `ExecService` needs from the rest of `andromedad`: the authorized
//! call (T03), the audit log (T03), and the current policy, posture and
//! stop state (T02, T04, T07). They are traits so the executor does not
//! depend on those crates; `andromedad` implements them.

use std::path::PathBuf;

use andromeda_core::{
    Action, CallId, ExecConstraints, GenerationId, Posture, Principal, SessionId,
};
use chrono::{DateTime, Utc};
use thiserror::Error;

use crate::api::ExecId;
use crate::backend::BoxFut;
use crate::proto::ProfileName;

/// An authorized `Execute` as T03 stored it (T06 §4.12.3, §10 #11).
#[derive(Debug, Clone, PartialEq)]
pub struct AuthorizedExecute {
    /// The `Execute` action T02 allowed. This is what runs.
    pub action: Action,
    pub constraints: ExecConstraints,
    pub decided_at: DateTime<Utc>,
    /// The envelope is open and unexpired.
    pub envelope_valid: bool,
    pub generation: GenerationId,
    pub posture_digest: String,
    /// Set once the call has been executed.
    pub consumed_by: Option<ExecId>,
    /// Personal-data paths a human granted for this call (`Approval` or
    /// `Operator` grants): they are not hidden.
    pub granted_personal: Vec<PathBuf>,
    /// The hosts of the envelope's `Network` grants when T02 decided, for
    /// an `allowlist` execution's proxy credential (T06 §4.9.3).
    pub egress_hosts: Vec<String>,
}

/// The outcome of looking a call up.
#[derive(Debug, Clone, PartialEq)]
pub enum CallLookup {
    /// No such call in this session.
    NotFound,
    /// The decision was not `Allow`.
    NotAllowed,
    /// The call has no `Execute` action.
    NoExecute,
    Found(Box<AuthorizedExecute>),
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("storage unavailable: {0}")]
    Unavailable(String),
}

/// T03's call store, as far as the executor needs it.
pub trait CallStore: Send + Sync {
    fn authorized_execute(
        &self,
        session: SessionId,
        call: CallId,
    ) -> BoxFut<'_, Result<CallLookup, StoreError>>;
    /// Atomically mark the call executed. `Ok(false)` when another
    /// execution won the race.
    fn consume_execute(
        &self,
        session: SessionId,
        call: CallId,
        exec: ExecId,
    ) -> BoxFut<'_, Result<bool, StoreError>>;
}

/// One audit record to append (00 §7).
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEvent {
    pub kind: &'static str,
    pub principal: Principal,
    pub session: Option<SessionId>,
    pub call: Option<CallId>,
    pub summary: String,
    pub data: serde_json::Value,
}

/// T03's audit log.
pub trait AuditSink: Send + Sync {
    /// Append and return the sequence number.
    fn append(&self, event: AuditEvent) -> BoxFut<'_, Result<u64, StoreError>>;
}

/// The T02 `[exec]` limits (and the ceiling) without the volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyLimits {
    pub wall_seconds: u32,
    pub memory_bytes: u64,
    pub max_processes: u32,
    pub output_bytes: u64,
}

/// The parts of the current policy `ExecService` enforces itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRules {
    /// T02 `[exec].default_profile`.
    pub default_profile: ProfileName,
    /// T02 `[exec].max`.
    pub max: PolicyLimits,
    /// T02 `[ceiling].exec`.
    pub ceiling: PolicyLimits,
    /// T02 `[ceiling].exec_max_network` for the current posture.
    pub max_network: andromeda_core::NetworkNeed,
}

/// Live state of `andromedad`.
pub trait ExecContext: Send + Sync {
    /// Emergency stop is in force.
    fn stopped(&self) -> bool;
    fn posture(&self) -> Posture;
    fn posture_digest(&self) -> String;
    fn generation(&self) -> GenerationId;
    fn rules(&self) -> ExecRules;
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}
