//! Session storage (T03 §4.3): the record types, the state folded from
//! them, checkpoints, the `open/` and `closed/` directories, startup
//! recovery and the in-memory cache; and the session service (T03-7) over
//! them.

pub mod callindex;
pub mod claims;
pub mod ports;
pub mod record;
mod service;
pub mod state;
pub mod store;
pub mod wire;

pub use claims::{CLAIM_WINDOW_SECONDS, CLAIMABLE_CALLS, ClaimMatch, ClaimRequest, Claimed};
pub use ports::{
    ApprovalPort, ApprovalRequest, CallDetails, ContextSnapshot, EnvelopeIssuer, GrantLending,
    IssueError, IssueRequest, Issued, KernelContext, NoSecrets, ParentUsage, PortFuture, Ports,
    Requested, SecretScan,
};
#[cfg(feature = "fault-injection")]
pub use record::parse_line_direct;
pub use record::{
    AuthorizedExec, CallRec, ChargeRec, CloseReason, ClosedRec, ExecutedRec, OpenedRec, OutcomeRec,
    RecordDurability, ResignReason, ResignedRec, SessionLine, SessionRec, TaintedRec, UsageCarry,
    parse_line,
};
pub use service::{
    AuthorizedCall, COLD_READS, ChangeJudgement, CloseAck, CreateSession, Created,
    EXEC_OUTCOME_GRACE_SECONDS, ExecLookup, FullView, GRANTS_CHANGED, INDEX_READS, ListedSession,
    MaintainFailure, MaintainReport, ModelCallGrant, OutcomeAck, OutcomeCall, OutcomeReport,
    RecentCallView, SessionConfig, SessionError, SessionService, SessionView, StoreError, TaintAck,
    TaintInput, TaintView, request_digest,
};
pub use state::{
    CallEntry, CallTrail, ClosedInfo, OLDER_CAPACITY, PINNED_CALLS, Pin, RECENT_CALLS, RecentCalls,
    SessionState, merge_taint, with_dropped,
};
pub use store::{
    BrokenLogCode, BrokenSession, ClosedEntry, ClosedTimes, IndexCode, IndexEntry, IndexMismatch,
    LoadedSession, RecoveryReport, RefLink, SessionCache, SessionDirs, SessionStoreError,
    SessionSummary, SessionsVerifyReport, children_of, log_id, op, op_after_audit,
    verify_session_logs,
};
pub use store::{KernelKeyError, SIGNING_KEY_FILE, kernel_keyring};
#[cfg(feature = "fault-injection")]
pub use store::{on_delete_closed_between, on_verify_between_passes};
