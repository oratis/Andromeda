//! Durable orchestration for Andromeda tasks.
//!
//! This crate persists plans, grants, state changes, and policy decisions. It
//! deliberately does not execute model-proposed tools. Executors are added
//! behind separately attested isolation and broker interfaces.

pub mod audit;
pub mod audit_export;
pub mod audit_offline;
pub mod audit_wire;
pub mod chain;
pub mod sessions;
mod tasks;
pub mod usage;
pub mod volume;
pub mod writer;

pub use audit::{
    AuditError, AuditEvent, AuditLog, AuditPage, AuditQuery, AuditSettings, ChainStatus,
    OnBrokenChain, OpenedAudit, VerifyReport, mark_verified, open_audit, verify_all,
};
pub use chain::{ChainError, ChainHead, ChainStart, ChainedLog, Recovery};
pub use tasks::admission::{AdmissionError, CapabilityAdmission};
pub use tasks::service::{
    CreateTaskRequest, EvaluationReport, EvaluationRequest, GrantCapabilitiesRequest,
    MAX_PLAN_ACTIONS, MAX_TASK_CAPABILITIES, RecordOutcomeRequest, ServiceError,
    StateTransitionRequest, TaskEvent, TaskEventKind, TaskRecord, TaskService,
    TransitionGuardError, ValidationError,
};
pub use tasks::store::{FileTaskStore, ListWarning, StoreError, TaskListing};
pub use usage::{
    AllocatedFrom, Allocation, BucketKey, DayTotals, LedgerKey, LedgerState, LedgerView,
    OpenedLedger, Reservation, SettledBy, Source, UsageError, UsageStore, UsageTicket, open_ledger,
};
pub use writer::{
    Ack, Append, AppendCtx, Assigned, Durability, LogId, MakeLog, Txn, Writer, WriterConfig,
    WriterError,
};
