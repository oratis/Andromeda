//! Session storage (T03 §4.3): the six record types, the state folded from
//! them, checkpoints, the `open/` and `closed/` directories, startup
//! recovery and the in-memory cache. The session service (T03-7) builds on
//! these.

pub mod ports;
pub mod record;
mod service;
pub mod state;
pub mod store;

pub use ports::{
    ContextSnapshot, EnvelopeIssuer, GrantLending, IssueError, IssueRequest, Issued, KernelContext,
    ParentUsage,
};
pub use record::{
    CallRec, ChargeRec, CloseReason, ClosedRec, OpenedRec, OutcomeRec, RecordDurability,
    ResignReason, ResignedRec, SessionLine, SessionRec, TaintedRec, UsageCarry,
};
pub use service::{
    CloseAck, CreateSession, FullView, RecentCallView, SessionConfig, SessionError, SessionService,
    SessionView, StoreError, TaintAck, TaintInput, TaintView,
};
pub use state::{CallEntry, ClosedInfo, RECENT_CALLS, RecentCalls, SessionState};
pub use store::{
    IndexEntry, LoadedSession, RecoveryReport, SessionCache, SessionDirs, SessionStoreError,
    children_of, log_id, op, op_after_audit,
};
