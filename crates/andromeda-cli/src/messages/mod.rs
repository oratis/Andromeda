//! The message catalog (T10 §4.9).
//!
//! Every human-readable line of the v2 commands is a [`Msg`] variant; each
//! language file renders all of them with an exhaustive `match`, so a message
//! missing from a language does not compile. JSON output, error codes, audit
//! event names, command and flag names are never localized.

mod en;
mod zh;

/// Display language of human-readable output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Lang {
    #[default]
    En,
    Zh,
}

impl Lang {
    /// A `--lang` value or a locale: Chinese when it starts with `zh`
    /// (`zh`, `zh_CN.UTF-8`, `zh-TW`), English otherwise.
    pub(crate) fn from_tag(tag: &str) -> Self {
        if tag
            .get(..2)
            .is_some_and(|head| head.eq_ignore_ascii_case("zh"))
        {
            Self::Zh
        } else {
            Self::En
        }
    }

    /// The language of this invocation (T10 §4.4): `--lang` when given;
    /// otherwise the first of `LC_ALL`, `LC_MESSAGES`, `LANG` that is set and
    /// not empty, as POSIX orders them; otherwise English.
    pub(crate) fn select(flag: Option<&str>, var: impl Fn(&str) -> Option<String>) -> Self {
        if let Some(flag) = flag {
            return Self::from_tag(flag);
        }
        ["LC_ALL", "LC_MESSAGES", "LANG"]
            .into_iter()
            .find_map(|name| var(name).filter(|value| !value.is_empty()))
            .map_or(Self::En, |locale| Self::from_tag(&locale))
    }
}

/// What the client was doing when a request failed (`ClientError`'s
/// `action`), so each language can say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Connect,
    Configure,
    Send,
    Read,
    ReceiveWhole,
    Resolve,
    /// An action this catalog does not know yet, shown as the client wrote
    /// it.
    Other(&'static str),
}

impl Step {
    pub(crate) fn of(action: &'static str) -> Self {
        match action {
            "connect to" => Self::Connect,
            "configure the connection to" => Self::Configure,
            "send the request to" => Self::Send,
            "read the response from" => Self::Read,
            "receive the whole response from" => Self::ReceiveWhole,
            "resolve" => Self::Resolve,
            other => Self::Other(other),
        }
    }
}

/// The daemon's error codes (00 §4.4) that have no message of their own
/// above: each language explains every one, and the daemon's `message` is
/// appended (T10 §4.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Code {
    BadRequest,
    ExecNotAuthorized,
    HostManaged,
    NotFound,
    GenerationUnknown,
    AlreadyExists,
    RevisionConflict,
    GenerationConflict,
    ApprovalDigestMismatch,
    NothingToRollBack,
    DriftPending,
    RecoveryPending,
    InvalidTask,
    InvalidChange,
    ApprovalRequired,
    SecretMissing,
    ProviderUnknown,
    PostureViolation,
    ActionMismatch,
    AuthorizationStale,
    PackageFailed,
    BudgetExhausted,
    LimitExceeded,
    SandboxUnavailable,
    ToolHomeUnavailable,
    ApplyUnavailable,
    StorageUnavailable,
    InternalError,
}

impl Code {
    pub(crate) const ALL: [Self; 28] = [
        Self::BadRequest,
        Self::ExecNotAuthorized,
        Self::HostManaged,
        Self::NotFound,
        Self::GenerationUnknown,
        Self::AlreadyExists,
        Self::RevisionConflict,
        Self::GenerationConflict,
        Self::ApprovalDigestMismatch,
        Self::NothingToRollBack,
        Self::DriftPending,
        Self::RecoveryPending,
        Self::InvalidTask,
        Self::InvalidChange,
        Self::ApprovalRequired,
        Self::SecretMissing,
        Self::ProviderUnknown,
        Self::PostureViolation,
        Self::ActionMismatch,
        Self::AuthorizationStale,
        Self::PackageFailed,
        Self::BudgetExhausted,
        Self::LimitExceeded,
        Self::SandboxUnavailable,
        Self::ToolHomeUnavailable,
        Self::ApplyUnavailable,
        Self::StorageUnavailable,
        Self::InternalError,
    ];

    /// The wire code (00 §4.4).
    pub(crate) fn wire(self) -> &'static str {
        match self {
            Self::BadRequest => "bad_request",
            Self::ExecNotAuthorized => "exec_not_authorized",
            Self::HostManaged => "host_managed",
            Self::NotFound => "not_found",
            Self::GenerationUnknown => "generation_unknown",
            Self::AlreadyExists => "already_exists",
            Self::RevisionConflict => "revision_conflict",
            Self::GenerationConflict => "generation_conflict",
            Self::ApprovalDigestMismatch => "approval_digest_mismatch",
            Self::NothingToRollBack => "nothing_to_roll_back",
            Self::DriftPending => "drift_pending",
            Self::RecoveryPending => "recovery_pending",
            Self::InvalidTask => "invalid_task",
            Self::InvalidChange => "invalid_change",
            Self::ApprovalRequired => "approval_required",
            Self::SecretMissing => "secret_missing",
            Self::ProviderUnknown => "provider_unknown",
            Self::PostureViolation => "posture_violation",
            Self::ActionMismatch => "action_mismatch",
            Self::AuthorizationStale => "authorization_stale",
            Self::PackageFailed => "package_failed",
            Self::BudgetExhausted => "budget_exhausted",
            Self::LimitExceeded => "limit_exceeded",
            Self::SandboxUnavailable => "sandbox_unavailable",
            Self::ToolHomeUnavailable => "tool_home_unavailable",
            Self::ApplyUnavailable => "apply_unavailable",
            Self::StorageUnavailable => "storage_unavailable",
            Self::InternalError => "internal_error",
        }
    }

    pub(crate) fn parse(wire: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|code| code.wire() == wire)
    }
}

/// A user's identity as the CLI can describe it. Rendered by each
/// language file, never by `Display`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Who {
    pub(crate) uid: Option<u32>,
    pub(crate) user: Option<String>,
}

/// How the calling user stands with the `andromeda-operators` group, as far
/// as the local account files tell (T10 §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Membership {
    /// Not a member, or the group does not exist here.
    NotMember,
    /// Listed as a member, but this login session started before that:
    /// the process does not carry the group yet.
    NeedsRelogin,
    /// The process already carries the group: the daemon has not seen the
    /// change yet (it caches memberships for 60 s, T04 §4.4) or resolves
    /// accounts from another database.
    Active,
}

/// Every human-readable message of the v2 commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Msg {
    /// 401 `principal_unknown`, explained with the local identity (T10 §4.3).
    PrincipalUnknown { who: Who, membership: Membership },
    /// 403: the caller was identified as `tool`.
    NeedsOperatorTool { who: Who },
    /// 403: the caller was identified as `harness`.
    NeedsOperatorHarness { who: Who },
    /// 403 for an operator without a stated reason: the endpoint belongs to
    /// another principal (the harness, the host app).
    OperatorNotAllowed,
    /// 403 with `details.reason`: the daemon's own reason, explained when
    /// the CLI knows it (F04 §6.2.2 `agent_surface`).
    Refused {
        reason: String,
        evidence: Option<String>,
    },
    /// 403 for any other principal.
    NeedsOperatorOther { principal: String, who: Who },
    /// 403 `ring0_immutable`.
    Ring0Immutable,
    /// 503 `stopped`, with when and by whom when the daemon says.
    Stopped {
        since: Option<String>,
        by: Option<String>,
    },
    /// The daemon's own message, appended to an explanation.
    DaemonSaid { message: String },
    /// `andromeda whoami`.
    WhoamiLine {
        principal: String,
        uid: Option<u32>,
        listener: Option<String>,
    },
    /// `andromeda version`, CLI part.
    VersionCli {
        version: &'static str,
        commit: &'static str,
        target: &'static str,
    },
    /// `andromeda version`, daemon part.
    VersionDaemon { version: String },
    /// `andromeda version` when the daemon cannot be reached.
    VersionDaemonUnreachable,
    /// `andromeda version` when the daemon speaks another API version.
    VersionDaemonMismatch { found: Option<String> },
    /// `andromeda version` when the daemon refused (401/403).
    VersionDaemonRefused { status: u16 },
    /// `andromeda version` when the daemon answered something else.
    VersionDaemonFailed,
    /// 503 `apply_unavailable` (00 §4.4, T08): the approved change cannot
    /// take effect now, by `details.reason` (`not_wired`,
    /// `components_not_ready`, or another, escaped), naming
    /// `details.part` when the daemon gives it (`packages`: the part of the
    /// change that cannot apply yet; coordinator, 2026-12-13).
    ApplyUnavailable {
        reason: Option<String>,
        part: Option<String>,
    },
    /// A daemon error code from 00 §4.4 (the four above excepted).
    Code { code: Code },
    /// A daemon error whose code this CLI does not know, or none.
    HttpFailed {
        request: String,
        status: u16,
        code: Option<String>,
    },
    /// The socket path does not exist.
    SocketMissing { path: String },
    /// The socket exists but nothing listens.
    NotListening { path: String },
    /// Connecting failed (for example permission denied).
    ConnectFailed { target: String, error: String },
    /// A step of the exchange timed out.
    TimedOut { target: String, step: Step },
    /// A step of the exchange failed.
    TransportFailed {
        target: String,
        step: Step,
        error: String,
    },
    /// The daemon closed the connection before answering.
    ClosedWithoutAnswer { target: String },
    /// A streamed answer ended before its end marker.
    StreamInterrupted { target: String, reason: String },
    /// The daemon speaks another control API version.
    ApiVersionMismatch {
        target: String,
        found: Option<String>,
    },
    /// The answer could not be read (`detail` is the client's own,
    /// technical description).
    UnreadableResponse { detail: String },
    /// The request could not be built.
    InvalidRequest { detail: String },
    /// `andromeda keys` (T10 §4.6.1, F01 §3.5).
    Keys(KeysMsg),
    /// `andromeda gen` (T10 §4.6.4).
    Gen(GenMsg),
    /// `andromeda change` (T10 §4.6.4).
    Change(ChangeMsg),
    /// `andromeda session` (T10 §4.6.6).
    Session(SessionMsg),
    /// `andromeda console` (T10 §4.7).
    Console(ConsoleMsg),
    /// `andromeda services`, `stop` and `resume` (T10 §4.6.6).
    Ops(OpsMsg),
    /// `andromeda approvals` (T10 §4.6.3).
    Approvals(ApprovalsMsg),
    /// `andromeda audit tail|query` (T10 §4.6.5).
    Audit(AuditMsg),
    /// `andromeda usage` and `harness describe` (T10 §4.6.4, §4.6.5).
    View(ViewMsg),
    /// `andromeda chat` (T10 §4.6.12).
    Chat(ChatMsg),
    /// `andromeda exec` (T10 §4.6.7).
    Exec(ExecMsg),
    /// `andromeda doctor` (T10 §4.6.2, F06 §3.1).
    Doctor(DoctorMsg),
    /// `andromeda rescue` (T10 §4.8).
    Rescue(RescueMsg),
    /// `andromeda state export|import` (T10 §4.6.9, F07 §5.3).
    State(StateMsg),
}

/// What a rerun of `state import` found of an earlier one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StateResumed {
    RolledBack,
    Finished,
    Cleaned,
}

/// The lines of `andromeda state export|import`. Paths, errors and names
/// from the volume or the archive are sanitized by the caller; credential
/// paths are never shown, only counts per class (`excluded`, keyed by the
/// `EXPORT.json` class names).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StateMsg {
    NeedsRoot,
    Held {
        pid: String,
    },
    NeverStarted {
        home: String,
    },
    Locked {
        home: String,
        created: bool,
    },
    OutputExists {
        path: String,
    },
    OutputInVolume {
        path: String,
    },
    StdoutJson,
    StdoutTerminal,
    ArchiveMissing {
        path: String,
    },
    Exported {
        generations: u64,
        current: Option<u64>,
        audit: Option<u64>,
        sessions: bool,
        workspace: bool,
    },
    LeftOut {
        workspace: bool,
    },
    Excluded {
        counts: Vec<(String, u64)>,
    },
    Written {
        path: String,
        bytes: u64,
        sha256: String,
    },
    WrittenStdout {
        bytes: u64,
        sha256: String,
    },
    Posture {
        posture: Option<String>,
    },
    WorkspaceNotice,
    Unaudited {
        error: String,
    },
    AuditRefused {
        error: String,
    },
    Refused {
        error: String,
    },
    /// The import is in place but its last step did not finish
    /// (`StateError::Unfinished`): said as such, never as a refusal.
    Unfinished {
        error: String,
    },
    Verify {
        error: String,
    },
    Version {
        error: String,
    },
    Target {
        error: String,
    },
    Pending {
        error: String,
    },
    Io {
        error: String,
    },
    Resumed {
        what: StateResumed,
        staging: String,
    },
    Verified {
        export_id: String,
        created_at: String,
        version: String,
        generations: u64,
        current: Option<u64>,
        audit: Option<u64>,
    },
    Replaces {
        never_started: bool,
    },
    Prompt,
    NeedsYes,
    NeedsYesStdin,
    Cancelled,
    Imported {
        current: Option<u64>,
    },
    AuditArchive {
        path: String,
    },
    ReenterKeys {
        names: String,
    },
    NewSigningKey,
    /// The target's `lisa/` holds more than `rescue factory-reset --level
    /// lisa` leaves: by class and count.
    LisaInUse {
        classes: Vec<(String, u64)>,
    },
    /// `[accounts] workspace_group` names no group.
    UnknownGroup {
        group: String,
    },
    /// `[approvals] call_ttl_seconds` is not one andromedad accepts.
    CallTtl {
        error: String,
    },
    /// `--resume` found no import cut short.
    NothingToResume,
    /// A rerun finished an earlier import: this archive was not imported.
    FinishedEarlier {
        staging: String,
    },
    /// An import was cut short: `state import --resume` first.
    ResumeFirst {
        staging: String,
    },
}

/// What `rescue clear-*` clears.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RescueTarget {
    Stop,
    SafeMode,
}

/// The lines of `andromeda rescue`. Text from the volume or the daemon is
/// sanitized by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RescueMsg {
    NeedsRoot,
    Hung {
        pid: String,
    },
    LockUnreadable {
        path: String,
        error: String,
    },
    Config {
        path: String,
        error: String,
    },
    Header {
        direct: bool,
        locked: bool,
        home: String,
    },
    CannotSwitch {
        account: String,
        error: String,
    },
    UnknownAccount {
        account: String,
    },
    RootAccount {
        account: String,
    },
    SafeModeNoService,
    PermsOwner {
        path: String,
        from: u32,
        to: String,
    },
    PermsMode {
        path: String,
        from: u32,
        to: u32,
    },
    PermsRefused {
        path: String,
        why: String,
    },
    PermsNothing,
    PermsPrompt {
        count: usize,
    },
    PermsNeedsYes,
    PermsCancelled,
    PermsApplied {
        count: usize,
    },
    PermsOnline,
    BackupListed {
        from: u32,
        to: u32,
        migration: String,
        committed: Option<String>,
        by: String,
        files: usize,
    },
    BackupUnfinished {
        from: u32,
        to: u32,
        phase: String,
    },
    NoBackups,
    RestorePrompt {
        version: u32,
        target: u32,
    },
    RestoreNeedsYes,
    Restored {
        from: u32,
        to: u32,
        undone: usize,
    },
    RestoreNext {
        schema: u32,
    },
    RestoreOnline,
    RestoreFailed {
        code: String,
        error: String,
    },
    /// A factory reset while an import was cut short (`state import
    /// --resume` first).
    ResetImportPending {
        staging: String,
    },
    ResetEmpties {
        path: String,
    },
    ResetKeeps {
        keep_workspace: bool,
    },
    ResetPrompt,
    ResetHarnessPrompt,
    ResetNeedsYes,
    ResetLeft {
        path: String,
        why: String,
    },
    ResetDone {
        removed: usize,
        left: usize,
    },
    ResetOnlineOnlyHarness {
        level: String,
    },
    ResetHarnessDone {
        generation: Option<u64>,
    },
    ResetKeepIgnored {
        level: String,
    },
    ResetRollbackNotServed,
    /// `all` as root off Linux: nothing there tells a mount point apart.
    #[cfg_attr(
        all(target_os = "linux", not(test)),
        expect(
            dead_code,
            reason = "refused only off Linux; the catalog's samples build it in tests"
        )
    )]
    ResetNeedsLinux,
    PermsRefusedLeft {
        count: usize,
    },
    SafeModeUnknown,
    Volume {
        version: Option<String>,
        free: Option<u64>,
    },
    Generations {
        current: Option<u64>,
        good: Option<u64>,
    },
    Stopped {
        active: bool,
    },
    SafeMode {
        active: bool,
        service: Option<String>,
    },
    KernelDir {
        owner: Option<u32>,
        mode: Option<u32>,
    },
    StartupFailure {
        step: Option<u64>,
        code: String,
        message: String,
    },
    NoStartupFailure,
    AuditRecord {
        seq: u64,
        ts: String,
        kind: String,
    },
    AuditUnreadable {
        error: String,
    },
    AuditIntact {
        first: u64,
        last: u64,
        segments: usize,
        bridges: usize,
    },
    AuditBroken {
        error: String,
    },
    /// `audit-verify --sessions`: how many session logs and records were
    /// verified, and how many logs are broken.
    SessionsChecked {
        sessions: u64,
        records: u64,
        broken: usize,
    },
    /// One broken session log, by its stable code (T03 §4.3.5).
    SessionBroken {
        session: String,
        code: andromeda_runtime::sessions::BrokenLogCode,
    },
    /// Logs ending with an incomplete record: a write in progress or a
    /// torn tail startup recovery cuts (informational).
    SessionsTorn {
        sessions: Vec<String>,
    },
    /// Call-index files missing (informational: an open session's are
    /// rewritten at its next start or on a lookup fallback, a closed
    /// session's never).
    SidecarsMissing {
        count: u64,
    },
    /// A call-index file that does not match its log (informational: the
    /// log is intact; an open session's file is rewritten at its next start
    /// or on a lookup fallback, a closed session's never, and a file for no
    /// block is never removed).
    IndexMismatch {
        session: String,
        block: u64,
        expected: u64,
        found: Option<u64>,
    },
    SessionsKeyUnreadable {
        error: String,
    },
    SessionsUnreadable {
        error: String,
    },
    /// The error `--sessions` ends with when a log is broken.
    SessionsNotIntact {
        broken: usize,
        sessions: u64,
    },
    NothingToClear {
        target: RescueTarget,
    },
    Cleared {
        target: RescueTarget,
    },
    FileFailed {
        path: String,
        error: String,
    },
    NoLockFile {
        path: String,
    },
    AuditRefused {
        error: String,
    },
    WithoutAudit {
        log: String,
    },
    NextStep,
    /// Rescue part 2 (T10 §4.8): the capability store in direct mode, and
    /// `rescue rollback` online.
    RollbackPrompt {
        current: Option<u64>,
        to: u64,
    },
    ResetRoutesPrompt {
        current: Option<u64>,
    },
    LisaPrompt {
        kept: usize,
    },
    NoGood,
    StoreRecoveryPending,
    StoreRefused {
        code: String,
        error: String,
    },
    DriftAdopted {
        generation: u64,
        count: usize,
    },
    DriftReverted {
        count: usize,
    },
    DriftUnreverted {
        path: String,
        error: String,
        more: usize,
    },
    NotRecorded {
        error: String,
    },
    RolledBack {
        generation: u64,
        to: u64,
    },
    StoreLeaves,
    RoutesReset {
        generation: u64,
    },
    RoutesAlready,
    RollbackAlready,
    LisaRemoved {
        path: String,
    },
    LisaCleared {
        count: usize,
    },
    /// Online `reset-routes` (form A): the change to confirm.
    RoutesOnlinePrompt {
        current: Option<u64>,
        files: String,
    },
    RoutesOnlineRefused {
        change: String,
        reasons: String,
    },
    RoutesOnlineApplied {
        generation: Option<u64>,
        change: String,
    },
    /// The verification failed and the generation was rolled back.
    RoutesOnlineRolledBack {
        change: String,
        reason: String,
    },
    /// Another generation was activated while the change waited.
    RoutesOnlineSuperseded {
        change: String,
    },
    /// Submitted, but what became of it is not known.
    RoutesOnlineUnknown {
        change: String,
        why: String,
    },
    /// Applied, but its verification failed and could not be rolled back.
    RoutesOnlineUnverified {
        generation: Option<u64>,
        change: String,
        code: String,
    },
    RoutesOnlineUnclear {
        field: String,
        change: Option<String>,
        /// POST /v2/changes answered (without the field), so a change may
        /// exist.
        submitted: bool,
    },
    /// T02 asks for an approval, which this CLI cannot give a change; the
    /// change is withdrawn (or could not be).
    RoutesOnlineNeedsApproval {
        change: String,
        reasons: String,
        /// The approval to approve, when andromedad named it.
        approval: Option<String>,
        /// An equivalent change was already waiting; this run's copy was
        /// withdrawn.
        again: bool,
    },
    RoutesOnlineMoved {
        view: Option<u64>,
        current: u64,
    },
    /// The online form keeps the overlay entries, equal to the factory's.
    RoutesPinned,
    ChangesNotServed,
    RollbackOnlinePrompt {
        current: Option<u64>,
        to: u64,
    },
    RollbackDone {
        generation: Option<u64>,
    },
    RollbackNotServed,
    GenerationUnknown {
        generation: u64,
    },
    DriftNotRecorded {
        error: String,
    },
    LisaLeft {
        path: String,
        why: String,
    },
    LisaNotCleared {
        left: usize,
    },
    SafeModeStays,
    RollbackNeedsTarget,
    Online {
        status: String,
        generation: Option<u64>,
        stopped: Option<bool>,
        safe_mode: Option<bool>,
        tail_seq: Option<u64>,
    },
}

/// The lines of `andromeda gen` (T10 §4.6.4). Text from the daemon is
/// sanitized by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GenMsg {
    /// The `gen list` column names, tab-separated.
    ListColumns,
    /// Where a generation came from.
    Source(GenSource),
    /// Its verification: passed, failed, or not run (`None`).
    Verified {
        ok: Option<bool>,
    },
    /// Its marks: pending review (tainted; `None` when the answer does not
    /// say), pinned, good.
    Marks {
        tainted: Option<bool>,
        pinned: bool,
        good: bool,
    },
    /// `gen list` found none.
    NoGenerations,
    /// The answer has no list `key`, or not as a list.
    Unreadable {
        key: &'static str,
    },
    /// `gen show`: the first line.
    ShowTitle {
        generation: u64,
        title: Option<String>,
    },
    /// `gen show`: parent, time, source and marks.
    ShowFacts {
        parent: Option<u64>,
        created: String,
        source: String,
        tainted: Option<bool>,
        good_since: Option<String>,
    },
    /// `gen show`: the change classification of a generation (T01 §4.5).
    Classification {
        ring: String,
        kinds: String,
        executable: bool,
        egress: String,
    },
    /// `gen show`: factory files that changed under the overlay (T08 §4.4).
    FactoryConflicts {
        paths: String,
    },
    /// One verification check.
    Check {
        name: String,
        ok: bool,
        ms: Option<u64>,
    },
    /// The manifest entries' column names, tab-separated.
    EntryColumns,
    /// A file in a diff: its header.
    File {
        domain: String,
        path: String,
        op: String,
    },
    /// The daemon cut a long text diff.
    DiffCut,
    /// A binary file in a diff.
    Binary {
        size: Option<u64>,
        sha256: Option<String>,
    },
    /// A binary file a diff deletes.
    BinaryDeleted,
    /// Two generations with the same content.
    NoDifference {
        from: u64,
        to: u64,
    },
    /// No current generation.
    NoCurrent,
    /// `rollback --previous`: the current generation has no parent.
    NoPrevious,
    /// `rollback --last-good`: none is marked good.
    NoGood,
    /// A rollback to the current generation.
    AlreadyCurrent {
        generation: u64,
    },
    /// What a rollback will do (on stderr, before asking): the files that
    /// change from the current generation `from`.
    RollbackPlan {
        from: u64,
        to: u64,
        files: usize,
    },
    /// One file of the plan.
    PlanFile {
        domain: String,
        path: String,
        op: String,
    },
    /// The plan changes `packages.toml`.
    RollbackPackages,
    /// The target's review mark, which the new generation inherits, and
    /// its verification.
    RollbackTarget {
        generation: u64,
        tainted: Option<bool>,
        verified: Option<bool>,
    },
    /// The plan does not judge the policy: `gen diff` shows the content.
    RollbackUnassessed {
        from: u64,
        to: u64,
    },
    /// The current generation is not the one the plan was made from.
    CurrentMoved {
        was: u64,
        now: u64,
    },
    /// The confirmation prompt (no newline: the answer follows).
    Prompt,
    /// No terminal to ask on and no `--yes`.
    RollbackNeedsYes,
    /// The answer was not yes.
    Cancelled,
    /// The rollback is done.
    RolledBack {
        generation: Option<u64>,
        to: u64,
        verified: Option<bool>,
    },
    Pinned {
        generation: u64,
    },
    Unpinned {
        generation: u64,
    },
    /// `mark-good` without a number: which generation, and whether it is
    /// pending review.
    MarkGoodTarget {
        generation: u64,
        tainted: Option<bool>,
    },
    /// No terminal to ask on and no `--yes`.
    MarkGoodNeedsYes,
    /// Marked good; `good` is the good pointer when it stays elsewhere.
    MarkedGood {
        generation: u64,
        good: Option<u64>,
    },
}

/// The lines of `andromeda change` (T10 §4.6.4). Text from the daemon and
/// file names are sanitized by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChangeMsg {
    /// The `change list` column names, tab-separated.
    ListColumns,
    NoChanges,
    /// A change's first line.
    Head {
        id: String,
        state: String,
        title: Option<String>,
    },
    /// Its base generation, proposer, session and taint (`None`: the
    /// answer does not say).
    Facts {
        base: Option<u64>,
        proposer: Option<String>,
        tainted: Option<bool>,
        session: Option<String>,
    },
    /// Why, as the proposer says.
    Rationale {
        text: String,
    },
    /// T08 §4.7's classification. A list the answer does not give is
    /// `None` (shown as `?`); an empty one is "none".
    Classification {
        ring: String,
        direction: String,
        kinds: Option<String>,
        executable: Option<bool>,
        egress: Option<String>,
        secrets: Option<String>,
        packages: Option<String>,
    },
    /// The answer has no classification.
    NoClassification,
    /// A validation finding.
    Finding {
        severity: String,
        code: String,
        path: Option<String>,
        message: Option<String>,
    },
    /// The policy decision and its reasons.
    Decision {
        effect: String,
        reasons: String,
    },
    /// One operation.
    Operation {
        op: String,
        domain: String,
        path: String,
        mode: Option<String>,
    },
    /// The digest a person approves and `apply` sends back.
    Digest {
        digest: String,
    },
    /// In a final state: the generation made, or why not.
    Outcome {
        generation: Option<u64>,
        failure: Option<String>,
    },
    /// The preview's effects (`None`: not in the answer).
    Effects {
        restarts: Option<String>,
        egress: Option<String>,
        secrets: Option<String>,
        install: Option<String>,
        remove: Option<String>,
    },
    /// Whether a person must confirm, and why (`None`: not said).
    Confirmation {
        needed: Option<bool>,
        why: String,
    },
    /// `apply`: the change follows, on stderr, before the question.
    ApplyTitle,
    /// `apply`: no terminal to ask on and no `--yes`.
    ApplyNeedsYes,
    /// `propose`: the operations follow, on stderr, before the question.
    ProposePlan {
        generation: u64,
        count: usize,
    },
    /// `propose`: no terminal to ask on and no `--yes`.
    ProposeNeedsYes,
    /// A manifest entry without its path, op, digest or mode.
    BadEntry,
    /// `propose --rationale` over 2000 characters.
    BadRationale,
    Withdrawn {
        id: String,
    },
    /// `apply` done.
    Applied {
        id: String,
        state: Option<String>,
        generation: Option<u64>,
    },
    /// The change has no digest to send back.
    NoDigest,
    NoCurrent,
    /// `propose --from`: neither `andromeda/` nor `lisa/` in DIR.
    NoDomain,
    /// `propose --from`: DIR equals the current generation.
    NothingChanged,
    TooManyOperations {
        count: usize,
    },
    TooLarge {
        bytes: u64,
    },
    FileTooLarge {
        path: String,
    },
    NotAFile {
        path: String,
    },
    BadPath {
        path: String,
    },
    BadTitle,
    Unreadable {
        path: String,
        error: String,
    },
}

/// The lines of `andromeda session` (T10 §4.6.6). Text from the daemon is
/// sanitized by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionMsg {
    /// The first line.
    Head {
        id: String,
        state: String,
        created_by: Option<String>,
        origin: Option<String>,
        mode: Option<String>,
    },
    Times {
        created: String,
        expires: Option<String>,
        client_ref: Option<String>,
    },
    /// Parent, children, predecessor, successor: `Some("")` for none,
    /// `None` when the answer does not give it.
    Lineage {
        parent: Option<String>,
        children: Option<String>,
        predecessor: Option<String>,
        successor: Option<String>,
    },
    /// Whether the envelope's generation and posture are the current ones.
    Envelope {
        current: Option<bool>,
    },
    /// Taint sources, joined (empty for none, `None` when not given), and
    /// how many were dropped past the cap.
    Taint {
        sources: Option<String>,
        dropped: Option<u64>,
    },
    /// Use against budget, preformatted per dimension.
    Usage {
        line: String,
    },
    Closed {
        at: String,
        by: String,
        reason: String,
        message: Option<String>,
    },
    /// Before the calls.
    Calls {
        shown: usize,
        total: Option<u64>,
    },
    Call {
        at: String,
        tool: String,
        effect: String,
        outcome: Option<String>,
        call: String,
        risk: Option<String>,
        approval: Option<String>,
    },
    /// `close`: done; `again` when it was closed already (`None`: not
    /// said), with when, by whom and why.
    ClosedNow {
        id: String,
        cascade: usize,
        again: Option<bool>,
        at: Option<String>,
        by: Option<String>,
        reason: Option<String>,
    },
    MessageTooLong,
    /// The answer has no `session` object.
    NoSession,
    /// `list`'s column titles, tab-separated.
    ListHeader,
    /// `list`: no session is open.
    NoneOpen,
    /// `list`'s answer has no `sessions` array.
    NoSessionList,
    /// `list`'s taint cell: tainted, clean, or not said (`None`).
    TaintCell {
        tainted: Option<bool>,
    },
}

/// Where a generation came from (T08 §4.4 `meta.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GenSource {
    Change {
        change: String,
        proposer: Option<String>,
    },
    Rollback {
        to: Option<u64>,
    },
    Factory,
    Drift,
    FactoryUpdate,
    Other {
        kind: Option<String>,
    },
}

/// The lines of `andromeda usage` and `harness describe`. Every text from
/// the daemon is sanitized by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ViewMsg {
    /// The window's start, the session attribution, pricing on or off.
    UsageHeader {
        since: String,
        attribution: String,
        pricing: bool,
    },
    /// `--by session` or `--session`: andromedad keeps no per-session
    /// history in this version (400 `per_session_usage_not_recorded`).
    UsagePerSessionUnrecorded,
    /// A cost cell with no price for any of its requests (T05 §4.11.4,
    /// release item 48): never `$0.00`.
    CostUnknown {
        unpriced: u64,
    },
    /// A cost that leaves requests out: a lower bound, with how many
    /// (`None`: the ledger does not record it).
    CostAtLeast {
        cost: String,
        unpriced: Option<u64>,
    },
    /// The budgets' header, tab-separated.
    BudgetsHeader,
    BudgetToday,
    BudgetMonth,
    BudgetUnattributedToday,
    BudgetOriginToday {
        origin: String,
    },
    BudgetSession {
        id: String,
    },
    BudgetOther {
        scope: String,
        key: String,
    },
    /// The dimension a budget ran out of.
    Exhausted {
        dimension: String,
    },
    /// The title over the rows: by provider, model, session or day.
    RowsTitle {
        by: String,
    },
    /// The rows' header, tab-separated; the first column follows `by`.
    RowsHeader {
        by: String,
    },
    /// The totals row's name.
    Total,
    /// No requests in the window.
    NoRows,
    /// When the budgets reset.
    Resets {
        list: String,
    },
    /// `harness describe`'s header, tab-separated.
    HarnessHeader,
    /// `--component` names one the generation does not have.
    NoComponent {
        name: String,
        known: String,
    },
    /// The generation described.
    Generation {
        generation: u64,
    },
}

/// The lines of `andromeda approvals` (T10 §4.6.3, F04). Every text that
/// came from the daemon or the harness is sanitized by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ApprovalsMsg {
    BadId,
    NoSuchItem,
    Ambiguous {
        count: usize,
    },
    NoneListed {
        state: String,
    },
    ListHeader,
    Yes,
    No,
    ListFooter {
        pending: u64,
    },
    WatchHeader {
        at: String,
    },
    Title {
        id: String,
        state: String,
        left: Option<String>,
    },
    Facts {
        kind: String,
        risk: String,
        session: Option<String>,
        origin: Option<String>,
        generation: Option<u64>,
    },
    Tainted {
        sources: Vec<String>,
        /// Sources past T03's cap that are not listed (`taint_dropped`).
        dropped: u64,
    },
    /// The tool the call is for.
    Tool {
        name: String,
    },
    /// The grants `--scope session` would add (`offered_grants`).
    SessionGrants {
        grants: Vec<String>,
    },
    /// What approving also confirms for the rest of the session (F04 §3.3,
    /// `details.confirms_for_session`, #254): the title, then one line per
    /// key as andromedad words it.
    ConfirmsForSession,
    ConfirmsForSessionKey {
        key: String,
    },
    /// The answer does not say (unknown, never "nothing").
    ConfirmsForSessionUnknown,
    /// The rest of what the digest binds, canonical JSON.
    Binds {
        text: String,
    },
    Untrusted {
        text: String,
    },
    OperationsTitle,
    ActionsTitle,
    Reasons {
        reasons: Vec<String>,
    },
    Scopes {
        scopes: Vec<String>,
    },
    Digest {
        short: String,
    },
    AskStats {
        asked: u64,
        denied: u64,
        minutes: u64,
    },
    NotPending {
        state: String,
    },
    NotThisDigest,
    DigestDiffers,
    /// An item whose digest kind this CLI cannot check: never approved.
    CannotVerify {
        kind: String,
    },
    /// andromedad's record of a change, or its preview, does not agree
    /// with the item (release item 35): `what` names which part.
    ChangeDiffers {
        what: String,
    },
    /// The preview does not show these files of the change to their end
    /// (T08 §4.11 cuts a file's diff at 64 KiB): never approved.
    ChangeCut {
        files: Vec<String>,
    },
    /// The change the item is for is no longer awaiting approval.
    ChangeNotAwaiting {
        state: String,
    },
    Approved {
        scope: String,
        seq: Option<u64>,
    },
    Denied {
        seq: Option<u64>,
    },
    /// `cancel`: the item withdrawn without a decision (T10 §4.6.3).
    Withdrawn {
        id: String,
    },
    Replaced,
    AgentSurface {
        evidence: String,
    },
    /// The refusal is `no_new_privs` (F04 §6.2.2 check 4(a)): this shell has
    /// the flag the agent's processes have.
    AgentSurfaceNoNewPrivs {
        evidence: String,
    },
    NeedsDigest,
    HarnessContext,
    ScopeNotOffered {
        offered: Vec<String>,
    },
    CodePrompt {
        code: String,
        tainted: bool,
    },
    Cancelled,
    ReasonTooLong,
    DenyPrompt,
}

/// The notes of `andromeda audit tail|query`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AuditMsg {
    /// The query matched nothing.
    NoRecords,
    /// More records match than were shown: ascending pages go on with
    /// `--after-seq`, a newest-first page has older records behind it.
    More {
        after_seq: Option<u64>,
        before_seq: Option<u64>,
    },
    /// The daemon stopped scanning at its limit (F06 §3.4).
    ScanLimitHit,
    /// `tail -f`: andromedad did not answer; the next try is after this.
    Reconnecting { seconds: u64 },
    /// `audit verify`: how many records were checked, from which to which
    /// sequence number, and whether the chain starts at a pruning anchor.
    VerifyRecords {
        records: u64,
        first_seq: Option<u64>,
        last_seq: Option<u64>,
        anchored: bool,
        /// The `audit.pruned` record that confirms the anchor.
        confirmed_by: Option<u64>,
    },
    /// The F06 §3.5 checks; `None` when not run (over the whole export).
    VerifyChecks {
        seq_continuous: Option<bool>,
        chain_intact: Option<bool>,
        tail: Option<bool>,
    },
    /// One problem; hashes already shortened by the caller.
    VerifyProblem {
        problem: ChainProblem,
        seq: Option<u64>,
        line: Option<u64>,
        expected: Option<String>,
        actual: Option<String>,
    },
    /// Problems found beyond those listed.
    VerifyMore { count: u64 },
    /// Warning: records earlier than the one before them.
    TimeWentBack { count: u64 },
    /// Warning: records of kinds this CLI does not know.
    UnknownKinds { count: u64 },
    /// The chain's tail, to keep off the machine (F06 §3.5).
    VerifyTail { seq: u64, hash: String },
    /// The chain verified.
    VerifyPassed,
    /// No problem, but no record either: nothing was checked.
    VerifyNothing,
    /// An export across a quarantine: how to verify each side.
    QuarantineHint {
        after_seq: Option<u64>,
        resume_seq: Option<u64>,
        /// `--from-seq` for the first side: its first record, when the
        /// chain starts after pruned ones (its anchor's `audit.pruned`
        /// record lies past the skip).
        first_from: Option<u64>,
    },
    /// andromedad's tail kept moving: not compared.
    TailMoving,
    /// The exit-8 error: the chain did not verify.
    VerifyFailed { problems: u64 },
    /// andromedad's health has no audit tail: not compared.
    TailUnknown,
    /// `--from-seq` after `--to-seq`.
    FromAfterTo,
    /// `--file` could not be read.
    FileUnreadable { error: String },
    /// `audit export` (NDJSON) is written.
    ExportedRecords {
        records: u64,
        first_seq: Option<u64>,
        last_seq: Option<u64>,
        path: String,
    },
    /// `audit export --format csv` is written.
    ExportedBytes { bytes: u64, path: String },
    /// `audit export --kind`: a selection, whose chain cannot be checked.
    ExportSelection,
    /// `audit export`: the target exists already.
    ExportExists { path: String },
    /// `audit export`: writing failed.
    ExportWriteFailed { error: String },
    /// `audit export`: what andromedad sent is incomplete or altered.
    ExportIncomplete { problem: ChainProblem },
    /// After a failed export: the partial file is gone.
    PartialRemoved,
    /// `audit export -` with stdout on a terminal.
    ExportToTerminal,
}

/// What `audit verify` can find wrong (F06 §3.5, plus what an export can
/// get wrong). The code is the `--json` `problems[].code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ChainProblem {
    /// The first line is not an export header of version 1.
    BadHeader,
    /// The export is a selection (`kinds`): its chain cannot be checked.
    NotVerifiable,
    /// The header names another first record than the one that follows.
    HeaderMismatch,
    /// A line is not an `AuditRecord` v1.
    ParseError,
    SeqDuplicate,
    SeqGap,
    ChainBroken,
    /// The end line never came.
    Incomplete,
    /// The end line disagrees with what was read.
    EndMismatch,
    /// Lines after the end line.
    TrailingData,
    /// The chain's end is not andromedad's tail (online only).
    TailMismatch,
    /// A start past seq 1 that no `audit.pruned` record confirms (online,
    /// the whole log; F06 §3.5).
    AnchorUnconfirmed,
    /// The export crosses a quarantine: its sequence skips, and the chain
    /// past the skip is not checked.
    QuarantineCrossed,
}

impl ChainProblem {
    /// A problem of the export rather than of the chain in it: what is
    /// read is not a whole, verifiable export.
    pub(crate) fn of_export(self) -> bool {
        matches!(
            self,
            Self::BadHeader
                | Self::NotVerifiable
                | Self::Incomplete
                | Self::EndMismatch
                | Self::TrailingData
        )
    }

    #[cfg(test)]
    pub(crate) const ALL: [Self; 13] = [
        Self::BadHeader,
        Self::NotVerifiable,
        Self::HeaderMismatch,
        Self::ParseError,
        Self::SeqDuplicate,
        Self::SeqGap,
        Self::ChainBroken,
        Self::Incomplete,
        Self::EndMismatch,
        Self::TrailingData,
        Self::TailMismatch,
        Self::AnchorUnconfirmed,
        Self::QuarantineCrossed,
    ];
}

/// `48239` as `48,239`.
pub(crate) fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// The lines of `andromeda chat` and `chat pipe` (T10 §4.6.12). The command
/// to run on the container's host is not among them: it is the same in
/// every language. Every text that came from the daemon is sanitized by the
/// caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChatMsg {
    /// LISA is up, and where it listens (inside the machine only).
    Ready {
        address: String,
    },
    /// Before the command that forwards a port of the container's host.
    Forward,
    /// After it: what to open.
    Browse,
    /// Who else can use the forwarded port.
    Exposure,
    /// Approvals are given elsewhere.
    Approvals,
    /// `chat pipe` with a terminal on standard input or output.
    PipeTerminal,
    /// andromedad does not report the `lisa` service as ready.
    NotReady {
        state: String,
        detail: Option<String>,
    },
    /// The port's listening socket is not shown to be LISA's.
    NotLisa {
        address: String,
    },
    ConnectFailed {
        address: String,
        error: String,
    },
    /// The connection to LISA broke under way.
    Broken {
        error: String,
    },
}

/// The lines of `andromeda services`, `stop` and `resume`. Every text that
/// came from the daemon is sanitized by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OpsMsg {
    /// The `services list` header, tab-separated.
    ServicesHeader,
    /// After the table: how many, and the internal components.
    ServicesFooter { count: usize, components: String },
    /// `services restart` accepted.
    Restarting { service: String, state: String },
    /// Emergency stop is on, since when and by whom when known.
    StopOn {
        since: Option<String>,
        by: Option<String>,
    },
    /// What the stop did and how to undo it.
    StopEffects,
    /// The stop went through without its reason: too long, or refused.
    ReasonDropped { too_long: bool },
    /// `resume` when nothing is stopped.
    NotStopped,
    /// The confirmation code prompt (no newline: the answer follows).
    ResumePrompt { code: String },
    /// A wrong or empty answer.
    ResumeCancelled,
    /// No terminal to ask on and no `--yes`.
    ResumeNeedsYes,
    /// The stop is lifted.
    Resumed,
    /// The stop is on, but steps failed (#249's `failures`).
    StopIncomplete {
        since: Option<String>,
        by: Option<String>,
        failures: Vec<String>,
        detail: Option<String>,
    },
    /// The daemon says the stop is not on.
    StopNotOn { detail: Option<String> },
    /// `resume` left the stop on.
    StillStopped {
        since: Option<String>,
        by: Option<String>,
        detail: Option<String>,
    },
    /// The stop is lifted, but not every step finished.
    ResumeIncomplete { detail: String },
    /// `services restart` with no name, `.` or `..`.
    BadService,
}

/// The console's tab row: the active one in brackets (T10 §4.7).
pub(crate) fn tab_row(names: &[String], active: usize) -> String {
    names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            if i + 1 == active {
                format!("[{name}]")
            } else {
                name.clone()
            }
        })
        .collect::<Vec<_>>()
        .join("  ")
}

/// What the console's top bar says about andromedad.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsoleState {
    Running,
    Stopped,
    /// The connection dropped; retrying.
    Lost,
}

/// The lines of `andromeda console` (T10 §4.7). Text from andromedad is
/// sanitized by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConsoleMsg {
    NotOperator {
        principal: String,
    },
    NotTerminal,
    DumbTerminal,
    AgentEnvironment {
        evidence: String,
    },
    TopBar {
        operator: String,
        generation: Option<u64>,
        posture: Option<String>,
        state: ConsoleState,
        time: String,
    },
    Tabs {
        pending: Option<usize>,
        active: usize,
    },
    ListHeader,
    ListRow {
        id: String,
        kind: String,
        risk: String,
        tainted: bool,
        left: Option<String>,
        session: String,
        summary: String,
    },
    ListEmpty,
    ListNotServed,
    ListFilter {
        filter: String,
        shown: usize,
        total: usize,
    },
    ListKeys,
    HandledTitle,
    HandledRow {
        id: String,
        kind: String,
        risk: String,
        state: String,
        session: String,
        summary: String,
    },
    HandledNone,
    FileHeader {
        name: String,
        op: String,
        mode: String,
    },
    FileBinary {
        size: Option<u64>,
        sha256: String,
    },
    FileTruncated,
    DetailEnd,
    DetailMore {
        from: usize,
        to: usize,
        total: usize,
    },
    DetailKeys {
        can_approve: bool,
        files: bool,
        session: bool,
    },
    ChangeBase {
        proposer: String,
        base_generation: String,
    },
    ChangeClassification {
        text: String,
    },
    ChangeEffects {
        text: String,
    },
    ChangeWarning {
        text: String,
    },
    /// Before a change's files: the diffs are andromedad's; the digest
    /// binds each file's content.
    DiffsByDaemon,
    PasteCancelled,
    NoCode,
    MesgFailed {
        error: String,
    },
    ApprovePrompt {
        scope: String,
        code: String,
        typed: String,
        tainted: bool,
    },
    DenyPrompt,
    DenyMarkedPrompt {
        count: usize,
    },
    FilterPrompt {
        typed: String,
    },
    Approved {
        scope: String,
        seq: Option<u64>,
    },
    Denied {
        seq: Option<u64>,
    },
    BatchDenied {
        denied: usize,
        refused: usize,
    },
    NothingMarked,
    ReadToTheEnd,
    ScopeNotOffered {
        scope: String,
    },
    Refused {
        reason: String,
    },
    Help,
    NotServedRoute {
        route: String,
    },
    Loading,
    RefreshKeys,
    TasksHeader,
    TaskRow {
        id: String,
        state: String,
        revision: String,
        actions: String,
        events: String,
        updated: String,
        intent: String,
    },
    TasksEmpty,
    TasksKeys,
    AuditHeader {
        follow: bool,
        filter: Option<String>,
    },
    AuditRow {
        seq: String,
        ts: String,
        principal: String,
        kind: String,
        session: String,
        summary: String,
    },
    AuditEmpty,
    AuditKeys,
    BudgetHeader,
    BudgetScope {
        scope: String,
        key: String,
    },
    BudgetRow {
        scope: String,
        requests: String,
        tokens_in: String,
        tokens_out: String,
        cost: String,
        exhausted: Option<String>,
    },
    BudgetProviders {
        text: String,
    },
    BudgetNone,
    GenerationsHeader,
    GenerationRow {
        generation: String,
        current: bool,
        good: bool,
        pinned: bool,
        review: bool,
        time: String,
        source: String,
        title: String,
    },
    GenerationsEmpty,
    GenerationsKeys,
    ServicesHeader,
    ServiceRow {
        name: String,
        account: String,
        state: String,
        pid: String,
        uptime: String,
        restarts: String,
        memory: String,
    },
    ServicesInternal {
        text: String,
    },
    ServicesEmpty,
    ServicesKeys,
    StopState {
        stopped: bool,
        since: Option<String>,
        by: Option<String>,
    },
    StopWill,
    StopWont,
    StopKeys {
        stopped: bool,
    },
    OverlayKeys,
    DiffNone,
    CancelPrompt {
        id: String,
        to: String,
    },
    CannotCancel {
        state: String,
    },
    RollbackPrompt {
        generation: u64,
        code: String,
        typed: String,
    },
    PinPrompt {
        generation: u64,
        pin: bool,
    },
    MarkGoodPrompt {
        generation: u64,
    },
    RestartPrompt {
        service: String,
        code: String,
        typed: String,
    },
    StopPrompt,
    ResumePrompt {
        code: String,
        typed: String,
    },
    AuditFilterPrompt {
        typed: String,
    },
    TaskMoved {
        id: String,
        to: String,
    },
    RolledBack {
        generation: u64,
    },
    PinDone {
        generation: u64,
        pin: bool,
    },
    MarkedGood {
        generation: u64,
    },
    Restarting {
        service: String,
    },
    StoppedNow,
    ResumedNow,
    AlreadyStopped,
    NotStopped,
    LogsLater,
    StopUnknown,
    ScreenRefused {
        status: u16,
        code: String,
    },
    TasksUnreadable {
        count: usize,
    },
    NotConfirmed,
}

/// The lines of `andromeda keys`. Every text that came from the daemon or
/// the user is sanitized by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeysMsg {
    /// A key typed as an argument: refused, and never repeated.
    OnCommandLine,
    /// No terminal to type the key on, and neither `--stdin` nor
    /// `--from-file`.
    NeedsInput,
    /// The prompt for the key (no newline).
    /// `None`: the provider is not confirmed (it may be a key typed in the
    /// wrong place), so it is not shown.
    Prompt {
        provider: Option<String>,
    },
    Empty,
    TooLong,
    /// A byte outside `0x21..=0x7E`, by its 1-based position only.
    BadByte {
        position: usize,
    },
    /// `--from-file` names a file its group or others can read. Values the
    /// user gave as arguments are never repeated: they could be a key in
    /// the wrong place (#235 review).
    FileExposed,
    FileUnreadable {
        error: String,
    },
    /// After `--from-file`: delete the file.
    DeleteFile,
    BadProvider,
    BadName,
    /// andromedad lists no providers, the argument is not a shipped one and
    /// no `--name` was given.
    ProviderUnverified,
    /// `--stdin` on a terminal would show the key.
    StdinIsTerminal,
    ProviderNotRegistered {
        registered: Vec<String>,
    },
    /// andromedad does not list providers (yet): nothing was checked.
    ProvidersUnchecked {
        provider: Option<String>,
    },
    ProviderDisabled {
        provider: String,
    },
    /// `--name` differs from the name the provider references.
    NameNotReferenced {
        provider: String,
        referenced: String,
    },
    /// The probe would test the provider's own key, not the one stored.
    ProbeSkipped {
        provider: Option<String>,
    },
    /// Replace an existing key? (no newline)
    ReplacePrompt {
        name: String,
        set_at: Option<String>,
    },
    ExistsNeedsYes {
        name: String,
    },
    Cancelled,
    /// `name` is `None` for a `--name` andromedad did not already know.
    Stored {
        name: Option<String>,
        created: bool,
    },
    ProbePassed {
        provider: String,
        status: Option<u16>,
        latency_ms: Option<u64>,
    },
    /// T05 §4.11.3's failure kinds; `message` is the daemon's.
    ProbeFailed {
        provider: String,
        kind: String,
        status: Option<u16>,
        message: String,
    },
    /// andromedad does not probe (yet): the key was stored, not checked.
    ProbeUnavailable {
        provider: String,
    },
    /// `keys test`: the key works; the routed model, when there is one,
    /// and whether the provider lists it (a check failure when it does
    /// not).
    KeyWorks {
        provider: String,
        status: Option<u16>,
        latency_ms: Option<u64>,
        model: Option<String>,
        listed: Option<bool>,
    },
    /// `keys test` without a provider, and no stored key serves one.
    NothingToTest,
    /// andromedad does not probe (yet): nothing was tested.
    TestUnavailable,
    /// `keys test` of every provider: andromedad refused this one's probe.
    ProbeRefused {
        provider: String,
        detail: String,
    },
    /// `keys test` of every provider: this one is not enabled, so it was
    /// not tested (not a failure).
    NotEnabled {
        provider: String,
    },
    /// `keys test`: `failed` of `total` providers did not pass.
    TestFailed {
        failed: usize,
        total: usize,
    },
    /// `keys list` column titles, separated by tabs.
    Header,
    CellPassed,
    CellFailed {
        status: Option<u16>,
        kind: String,
    },
    CellNotProbed,
    CellUnreferenced,
    Footer {
        count: usize,
    },
    /// No key has the name given (not repeated); the stored names.
    NotFound {
        stored: Vec<String>,
    },
    RemoveImpact {
        name: String,
        providers: Vec<String>,
    },
    /// Delete it? (no newline)
    RemovePrompt,
    RemoveNeedsYes {
        name: String,
    },
    Removed {
        name: String,
    },
    /// `setup --key-file` names a file another user owns (F01 §3.4).
    FileNotOwned,
    /// `setup --non-interactive` without `--provider` and `--key-file`.
    SetupNeedsFlags,
    /// The emergency stop is in force: nothing is written (F01-A15).
    SetupStopped,
    /// andromedad does not serve what setup needs: `what` names it.
    SetupNotServed {
        what: String,
        /// The key was stored already.
        stored: bool,
    },
    SetupNotEnabled {
        provider: String,
    },
    /// No `--model`, no routes yet, and the registry suggests none.
    SetupNeedsModel {
        provider: String,
    },
    /// LISA could not route this model to the provider (T05 §4.5.3).
    SetupUnroutable {
        provider: String,
        prefix: String,
    },
    SetupModelNotListed {
        provider: String,
        model: String,
    },
    /// Routes exist and no `--model`: only the key was stored.
    SetupRoutesKept,
    SetupActivated {
        generation: Option<u64>,
        provider: String,
        model: String,
        change: String,
    },
    SetupNeedsApproval {
        change: String,
        reasons: String,
        /// The approval to approve, when andromedad named it.
        approval: Option<String>,
        /// An equivalent change was already waiting; this run's copy was
        /// withdrawn.
        again: bool,
        /// A key was stored by this command.
        stored: bool,
        /// The provider the change enables too, when it does.
        enabling: Option<String>,
    },
    SetupRefused {
        change: String,
        reasons: String,
        stored: bool,
    },
    SetupRolledBack {
        change: String,
        reason: String,
        stored: bool,
    },
    SetupProvidersNotFactory {
        change: String,
        withdrawn: bool,
        stored: bool,
    },
    SetupSuperseded {
        change: String,
    },
    SetupUnverified {
        generation: Option<u64>,
        change: String,
        code: String,
    },
    SetupUnknown {
        change: String,
        why: String,
    },
    SetupUnclear {
        field: String,
        change: Option<String>,
        /// The key was stored already.
        stored: bool,
    },
    SetupNeedsTerminal,
    WizardTitle {
        version: String,
        first: bool,
    },
    WizardIdentity {
        principal: String,
        uid: Option<u64>,
    },
    WizardPostureNote {
        /// andromedad's configuration file, as the install layout puts it.
        config: String,
    },
    WizardState {
        keys: usize,
        routed: bool,
    },
    WizardStep {
        step: usize,
        total: usize,
    },
    WizardProviderRow {
        index: usize,
        display: String,
        id: String,
        enabled: bool,
        /// Listed by the menu's `1`, which has no step 4.
        menu: bool,
    },
    WizardEnableNeedsApproval {
        separation: String,
    },
    WizardKeepsKey {
        name: String,
    },
    WizardKeyNotDeleted {
        name: String,
    },
    WizardChooseProviders,
    WizardBadChoice,
    WizardNoKeyNeeded {
        provider: String,
    },
    WizardRetryOptions {
        provider: String,
    },
    WizardRetryPrompt,
    WizardNoKeyedProvider,
    WizardDefaultProvider {
        names: Vec<String>,
    },
    WizardDefaultPrompt,
    WizardModelListTitle {
        provider: String,
        count: usize,
        page: usize,
        pages: usize,
    },
    WizardModelRow {
        index: usize,
        model: String,
        recommended: bool,
    },
    WizardModelHint,
    WizardModelListUnavailable {
        provider: String,
    },
    WizardStrongPrompt {
        default: Option<usize>,
    },
    WizardSmallPrompt,
    WizardManualPrompt,
    WizardUnroutable {
        provider: String,
        prefix: String,
    },
    WizardNotListed {
        provider: String,
        model: String,
    },
    WizardPlanTitle,
    WizardPlanStrong {
        provider: String,
        model: String,
    },
    WizardPlanSmall {
        provider: String,
        model: String,
    },
    WizardPlanEnable {
        provider: String,
    },
    WizardPlanRestart,
    WizardConfirm,
    WizardActivated {
        generation: Option<u64>,
        change: String,
    },
    WizardDone,
    WizardEnded {
        stored: Vec<String>,
    },
    WizardCannotEnable {
        provider: String,
    },
    WizardCannotEnablePriced {
        provider: String,
    },
    WizardViewsDiffer {
        providers: u64,
        routes: u64,
    },
    WizardMenu,
    WizardMenuPrompt,
    WizardCurrentProvider {
        id: String,
        key: bool,
        enabled: bool,
    },
    WizardCurrentRoute {
        purpose: String,
        provider: String,
        model: String,
    },
}

/// The messages of `andromeda exec` (T10 §4.6.7). Text from the daemon
/// (paths, codes, messages, signal names) arrives sanitized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExecMsg {
    /// Appended to a failure before the executor accepted the command.
    NotRun,
    /// The command failed a local check and was not sent (`detail` is the
    /// shared action validator's own description).
    Invalid { detail: String },
    /// The first Ctrl-C (or TERM, HUP) was forwarded as this signal.
    Forwarded { signal: &'static str },
    /// The second one sent KILL.
    KillSent,
    /// Forwarding a signal failed.
    SignalFailed {
        signal: &'static str,
        detail: String,
    },
    /// Output past the response limit went to the spill files.
    Truncated {
        streamed_bytes: Option<u64>,
        stdout: Option<String>,
        stderr: Option<String>,
    },
    /// Spilled output past the spill limit was dropped.
    SpillDropped { bytes: u64 },
    /// The executor could not start the command.
    SpawnFailed {
        code: String,
        step: String,
        message: String,
    },
    /// The command ended other than by exiting; `signal` without `SIG`.
    Ended {
        end: ExecEnd,
        signal: Option<String>,
    },
    /// The stream broke off: the outcome is unknown.
    Interrupted {
        exec: Option<String>,
        detail: String,
    },
    /// The stream ended without its `exit` event.
    NoExit { exec: Option<String> },
    /// A chunk of output that could not be decoded: a protocol error.
    Undecodable { exec: Option<String> },
}

/// `exit.reason` other than `exited` and `spawn_failed` (T06 §4.12.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExecEnd {
    Signaled,
    Timeout,
    CpuLimit,
    Oom,
    Killed,
    Stopped,
    PostureChanged,
    ClientDisconnected,
    HelperLost,
    /// A reason this CLI does not know, sanitized.
    Other(String),
}

impl ExecEnd {
    pub(crate) fn from_wire(reason: &str) -> Self {
        match reason {
            "signaled" => Self::Signaled,
            "timeout" => Self::Timeout,
            "cpu_limit" => Self::CpuLimit,
            "oom" => Self::Oom,
            "killed" => Self::Killed,
            "stopped" => Self::Stopped,
            "posture_changed" => Self::PostureChanged,
            "client_disconnected" => Self::ClientDisconnected,
            "helper_lost" => Self::HelperLost,
            other => Self::Other(crate::output::sanitize_line(other)),
        }
    }
}

/// One boundary signal the posture rests on (T07 §4.3.1), for the
/// posture block. Daemon text, sanitized by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BasisSignal {
    pub(crate) id: String,
    pub(crate) observed: String,
    /// `high`, `medium` or `low`.
    pub(crate) reliability: String,
}

/// The lines and check messages of `andromeda doctor`. Daemon text is
/// sanitized by the caller.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum DoctorMsg {
    /// The posture block (T07 §4.10), six lines: the posture itself. In
    /// every line, `None` is a value the body did not carry, or carried in
    /// a shape that cannot be read, and is shown as unknown, never as none
    /// (ADR 0007).
    PostureLine {
        kind: Option<String>,
        boundary: Option<String>,
        separation: Option<String>,
        egress: Option<String>,
    },
    /// The signals the boundary rests on (at most three), and the
    /// overrides applied.
    PostureBasis {
        signals: Option<Vec<BasisSignal>>,
        overrides: Option<Vec<String>>,
    },
    /// The sandbox backend and its features (`landlock(abi 6)`).
    PostureSandbox {
        backend: Option<String>,
        features: Option<Vec<String>>,
    },
    /// The limits, with their sources and the host's `MemTotal` when the
    /// report shows them (operator, host). A source the report gives as
    /// `unknown` is shown as such; `None` is one the principal cannot see.
    PostureLimits {
        cpu_millis: Option<u64>,
        cpu_source: Option<String>,
        memory_bytes: Option<u64>,
        memory_source: Option<String>,
        host_memory_bytes: Option<u64>,
    },
    /// The personal mounts, and whether they are hidden from tools
    /// (`None`: the sandbox features are unknown).
    PosturePersonal {
        mounts: Option<Vec<String>>,
        hidden: Option<bool>,
    },
    /// The degraded reasons' codes.
    PostureDegraded {
        codes: Option<Vec<String>>,
    },
    /// In place of the block when the body has no posture (not served,
    /// refused, malformed, or no answer at all): the checks below say why,
    /// `posture` among them only when the daemon answered (#296 re-review).
    PostureUnknown,
    Header {
        cli: String,
        daemon: Option<String>,
        schema: Option<u64>,
        profile: Option<String>,
    },
    HeaderOffline {
        cli: String,
    },
    DaemonAnswers {
        version: Option<String>,
        uptime_seconds: Option<u64>,
    },
    DaemonFailed {
        detail: String,
    },
    DaemonUnreachable {
        detail: String,
    },
    ApiVersion {
        version: String,
    },
    ApiVersionMismatch {
        found: Option<String>,
    },
    /// This andromedad does not serve the endpoint yet (404).
    NotServed,
    /// Not for this principal (401, 403).
    NotVisible {
        principal: String,
    },
    RequestFailed {
        detail: String,
    },
    /// andromedad answered, without this field.
    NotReported,
    Identity {
        principal: String,
        uid: Option<u64>,
    },
    /// `GET /v2/posture` answered without a posture.
    PostureMissing,
    Boundary {
        boundary: String,
        kind: String,
    },
    Separation {
        value: String,
    },
    NoSandbox,
    Sandbox {
        backend: String,
        features: Vec<String>,
    },
    Egress {
        value: String,
    },
    LimitsDelegated,
    LimitsNotDelegated,
    Resources {
        cpu_millis: Option<u64>,
        memory_bytes: Option<u64>,
    },
    PersonalDataHidden,
    PersonalDataUnhidden,
    /// Hidden, but these mounts are only assumed to be personal: binds
    /// whose origin could not be shown (T07 §4.3.5, M6). No command can
    /// run in them, which surprises when one is the workspace.
    PersonalDataUnknownBinds {
        mounts: Vec<String>,
    },
    HarnessSandboxed,
    HarnessUnsandboxed,
    HarnessUnknown,
    /// T11 §4.11: tools can reach LISA's loopback-trusting web server.
    LisaWebReachable,
    /// Nothing says whether tools can reach it (an andromedad before Q3's
    /// `explain.owner_isolation`, or no mechanism named).
    LisaWebNotReported,
    /// LISA's owner port is closed: to the tool account by the packet filter
    /// (`nft`), or to the tools the executor starts by Landlock's connect
    /// rule (`landlock_port`) (Q3).
    LisaWebClosed {
        mechanism: String,
    },
    /// The posture has no `degraded` list: what it would say is unknown.
    DegradedMissing,
    /// #187/#188: "integrity unknown" or "integrity", and where to clear it.
    ChannelWithdrawn {
        integrity_unknown: bool,
        path: String,
    },
    ChannelDetectionOnly,
    ChannelReported,
    ChannelUnknown,
    /// `GET /v2/services` lists no service (LISA is a built-in one).
    ServicesUnlisted,
    /// `/v2/health` answered 401: the catalog's explanation of who the
    /// caller is (T10 §4.3).
    NotRecognized {
        explanation: String,
    },
    OfflineIdentity {
        uid: u32,
        user: Option<String>,
        /// `member`, `needs_relogin` or `not_member`.
        operator_group: &'static str,
    },
    SandboxReady {
        backend: Option<String>,
    },
    SandboxUnavailable {
        state: String,
    },
    ServicesReady {
        count: usize,
    },
    ServicesNotReady {
        services: Vec<String>,
    },
    ServicesFailed {
        services: Vec<String>,
    },
    SafeMode {
        service: Option<String>,
    },
    /// Safe mode's rollback waits for a person (`safe_mode.needs_person`).
    SafeModeNeedsPerson {
        service: Option<String>,
        from: Option<u64>,
        to: Option<u64>,
        why: Option<String>,
    },
    ProvidersOk {
        providers: Vec<String>,
    },
    ProvidersFailed {
        failed: Vec<String>,
    },
    ProvidersNotProbed {
        providers: Vec<String>,
    },
    ProvidersNoKey,
    Generation {
        current: u64,
        good: Option<u64>,
        tainted: bool,
    },
    /// `mcp_servers`: no third-party MCP server is configured for LISA.
    McpServersNone,
    /// Third-party MCP servers (`name` or `name (plugin p)`) and the
    /// configurations whose servers are not named, by path: not sandboxed
    /// by the executor in v0.2.0 (T11-15, `mcp wrap`, is v0.2.x).
    McpServersUnsandboxed {
        servers: Vec<String>,
        unnamed: Vec<String>,
        /// Plugins the answer does not say about.
        unreported: Vec<String>,
    },
    /// Plugins andromedad does not say about, and nothing else to warn of.
    McpServersUnreported {
        plugins: Vec<String>,
    },
    /// `factory_update` (release item 30): the latest image update kept
    /// the overlay's content in `count` files it also changed.
    FactoryPinned {
        generation: Option<u64>,
        count: u64,
        paths: Vec<String>,
        unlisted: u64,
        /// The current generation, when it is a later one than the update's.
        since: Option<u64>,
        /// `false` when the update had no earlier factory list (#410).
        exact: bool,
    },
    /// The same counted, for a principal not shown the paths (a viewer).
    FactoryCounted {
        generation: Option<u64>,
        count: u64,
        since: Option<u64>,
        exact: bool,
    },
    /// The image update dropped the overlay: it did not pass the check on
    /// the new factory layer, so every overlay file is the factory's.
    FactoryOverlayDropped {
        generation: Option<u64>,
        previous: Option<u64>,
        /// The operator's only.
        reason: Option<String>,
    },
    /// The latest factory layer activated kept no overlay over a file it
    /// changed.
    FactoryKept {
        generation: Option<u64>,
    },
    FactoryNoUpdate,
    /// No image update and no first start in what the log still holds.
    FactoryPruned,
    /// Not among the latest `looked` generation activations.
    FactoryNotRecent {
        looked: u64,
    },
    /// The image update's record does not say what it kept (an
    /// andromedad before release item 30).
    FactoryNotRecorded,
    /// `current_verified: false`, from any source (a change or rollback
    /// generation whose verification failed, a failed factory update, or
    /// drift adopted on top of one): a person must act.
    GenerationUnverified {
        current: u64,
    },
    /// `current_verified` not reported, or neither a boolean nor null.
    GenerationUnreported {
        current: u64,
    },
    /// `health.drift.escalated` with `unreverted > 0`: protected content
    /// that could not be put back (a fail); `from`, where the audit lookup
    /// and the command start; `recorded`, the most recent failures the audit
    /// holds from there (paths, or a scan's code), newest first; `more`, when
    /// that answer was cut short.
    DriftUnreverted {
        since: Option<String>,
        from: Option<String>,
        count: u64,
        recorded: Vec<String>,
        more: bool,
    },
    /// `health.drift.escalated` with nothing unreverted, or not said (T08
    /// §4.9); a count is `None` when andromedad does not report it.
    DriftEscalated {
        since: Option<String>,
        unreverted: Option<u64>,
        truncated: Option<u64>,
    },
    /// `checked_at: null`: no drift scan has completed since the start.
    DriftNotVerified,
    /// `checked_at` not reported, or not a time this CLI reads.
    DriftUnreadable,
    /// `interval_seconds` not reported: the last scan's age cannot be judged.
    DriftPeriodUnknown {
        at: String,
    },
    /// The last scan is older than two scan periods.
    DriftStale {
        since: String,
        interval_seconds: u64,
    },
    DriftChecked {
        at: String,
    },
    /// `health.executor.tool_home` null with the executor open.
    ToolHomeReady,
    /// The tool account's home is `missing`, `not_a_directory` or
    /// `unreadable` (release item 57): every executor run is refused.
    ToolHomeUnusable {
        reason: String,
    },
    /// The tool account's home is owned by another account.
    ToolHomeWrongOwner,
    /// The tool account's home is group- or other-writable (#495 review).
    ToolHomeInsecureMode,
    /// A `tool_home` this CLI does not know, shown as given.
    ToolHomeUnknown {
        code: String,
    },
    /// `executor.open: false`: no executor run can start, and the home was
    /// not checked.
    ToolHomeExecutorClosed,
    /// No `executor.tool_home` (or a strange `open`): an andromedad older
    /// than release item 57.
    ToolHomeNotReported,
    Approvals {
        pending: u64,
        oldest_seconds: Option<u64>,
    },
    NotStopped,
    Stopped {
        since: Option<String>,
        by: Option<String>,
    },
    AuditWritable,
    AuditUnwritable,
    Disk {
        free_bytes: u64,
    },
    /// `drift.adoption` (release item 37, T04 §4.6): skill-text drift is not
    /// held from adoption.
    AdoptionNotHeld,
    /// Held while the start verifies the generation in force, for less than
    /// doctor's threshold (`verify_pending`).
    AdoptionVerifying {
        since: String,
    },
    /// `verify_pending` past the threshold (or since an unknown time): the
    /// verification will not come on its own (T04 §4.6's stuck case).
    AdoptionStuck {
        since: Option<String>,
    },
    /// `current_unverified`: a generation whose verification failed is in
    /// force.
    AdoptionFailedInForce,
    /// A hold code this CLI does not know (a newer andromedad).
    AdoptionUnknown {
        code: String,
    },
    CliPath {
        path: String,
    },
    CliPathOther {
        path: String,
        expected: String,
    },
    CliPathMissing,
    ProcReadable,
    ProcHidden,
    NoProc,
    NoNewPrivsClear,
    NoNewPrivsSet,
    NoNewPrivsUnknown,
    TerminalPrivate,
    TerminalGroupWritable,
    NoTerminal,
    Summary {
        total: usize,
        passed: usize,
        warned: usize,
        failed: usize,
        skipped: usize,
    },
    /// The error line of exit 3.
    Unreachable,
    /// The error line of exit 8.
    ChecksFailed,
    OfflineSocket {
        path: String,
        exists: bool,
    },
    OfflineVolume {
        version: Option<String>,
        error: Option<String>,
    },
    OfflineStartupFailure {
        step: Option<u64>,
        code: String,
        message: String,
        fix: Option<String>,
    },
    OfflineCheck {
        exit_code: Option<i64>,
        output: String,
    },
    ProbeUnreachable {
        detail: String,
    },
    ProbeNotServed,
    ProbeHidden {
        principal: String,
    },
    ProbeNotCollected,
    /// `--footprint` (F06 §3.10): sampling for this long (a note).
    FootprintSampling {
        seconds: u64,
    },
    /// The footprint section's first line.
    FootprintHeader {
        profile: String,
        form: String,
        cpus: f64,
        /// The budgets' `[limits]` memory.
        memory: String,
        /// The machine's own memory limit, when andromedad tells it.
        machine: Option<String>,
        /// `None`: could not be told.
        idle: Option<bool>,
        window_seconds: u64,
        calibrated: bool,
    },
    /// The footprint table's column names, tab-separated.
    FootprintColumns,
    /// An item's name in the table.
    FootprintItemName {
        item: FootprintItem,
    },
    /// Why a result is what it is, after its mark.
    FootprintNoteText {
        note: FootprintNote,
    },
    /// The check of an item over its budget (`footprint.<name>`).
    FootprintOver {
        item: FootprintItem,
        measured: String,
        budget: String,
    },
    /// The budgets could not be read: nothing was measured.
    FootprintBudgets {
        error: String,
    },
    /// An item not judged, and why (a skip `--strict` counts).
    FootprintSkipped {
        item: FootprintItem,
        note: Option<FootprintNote>,
    },
}

// `cpus` is a budget read from a file: never NaN.
impl Eq for DoctorMsg {}

/// What `doctor --footprint` judges (F06 §3.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FootprintItem {
    /// A group's PSS: `kernel`, `harness`, `base`, `tool`.
    Pss(String),
    WorkingSet,
    IdleCpu,
    AuthorizeP99,
    Startup,
}

impl FootprintItem {
    /// The name in `--json` and in `footprint.<name>` checks.
    pub(crate) fn name(&self) -> String {
        match self {
            Self::Pss(group) => format!("{group}_pss"),
            Self::WorkingSet => "working_set".to_owned(),
            Self::IdleCpu => "idle_cpu".to_owned(),
            Self::AuthorizeP99 => "authorize_p99".to_owned(),
            Self::Startup => "startup".to_owned(),
        }
    }

    pub(crate) fn unit(&self) -> &'static str {
        match self {
            Self::Pss(_) | Self::WorkingSet => "bytes",
            Self::IdleCpu => "percent",
            Self::AuthorizeP99 => "ms",
            Self::Startup => "seconds",
        }
    }
}

/// Why a footprint item is skipped, or what to know about its result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FootprintNote {
    /// PSS of other accounts needs root.
    NeedsRoot,
    /// The VM form's PSS is not measured yet.
    VmNotMeasured,
    /// A tool process or a recent model request.
    NotIdle,
    /// Up for less than the settle time.
    Settling,
    /// andromedad does not report it.
    NotReported,
    /// `budgets.toml` has no budget for it.
    NoBudget,
    /// Too few authorizations for a p99.
    FewSamples { count: u64 },
    /// How many authorizations the p99 is of.
    Samples { count: u64 },
    /// Memory limit minus working set.
    Headroom { bytes: u64 },
    /// Startup does not count the container runtime.
    ExcludesRuntime,
    /// Whether the machine is idle could not be told.
    IdleUnknown,
    /// lisa restarted: its first ready time is gone.
    Restarted,
    /// The cgroup sample failed.
    Unreadable { error: String },
}

impl FootprintNote {
    /// The note's code in `--json`.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::NeedsRoot => "needs_root",
            Self::VmNotMeasured => "vm_not_measured",
            Self::NotIdle => "not_idle",
            Self::Settling => "settling",
            Self::NotReported => "not_reported",
            Self::NoBudget => "no_budget",
            Self::FewSamples { .. } => "few_samples",
            Self::Samples { .. } => "samples",
            Self::Headroom { .. } => "headroom",
            Self::ExcludesRuntime => "excludes_runtime",
            Self::IdleUnknown => "idle_unknown",
            Self::Restarted => "restarted",
            Self::Unreadable { .. } => "unreadable",
        }
    }
}

/// A broken session log's stable code as `--json` writes it (T03 §4.3.5).
/// Exhaustive, so a new code does not compile until it is named here and
/// explained in both languages (#457 review).
pub(crate) fn broken_log_code(code: andromeda_runtime::sessions::BrokenLogCode) -> &'static str {
    use andromeda_runtime::sessions::BrokenLogCode as C;
    match code {
        C::ChainBreak => "chain_break",
        C::SeqGap => "seq_gap",
        C::InvalidRecord => "invalid_record",
        C::UnreadableLine => "unreadable_line",
        C::FoldError => "fold_error",
        C::MissingLog => "missing_log",
        C::SetAside => "set_aside",
        C::Unreadable => "unreadable",
        C::SignatureInvalid => "signature_invalid",
    }
}

/// `41.2 GiB`, `512.0 MiB`: one decimal, binary units.
#[allow(clippy::cast_precision_loss)] // A display value.
pub(crate) fn bytes(value: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut amount = value as f64;
    let mut unit = 0;
    while amount >= 1024.0 && unit + 1 < units.len() {
        amount /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{value} B")
    } else {
        format!("{amount:.1} {}", units[unit])
    }
}

/// `2h 13m`, `5m 3s`, `42s`, `3d 4h`.
pub(crate) fn duration(seconds: u64) -> String {
    let (days, hours, minutes, secs) = (
        seconds / 86_400,
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60,
    );
    match (days, hours, minutes) {
        (0, 0, 0) => format!("{secs}s"),
        (0, 0, _) => format!("{minutes}m {secs}s"),
        (0, _, _) => format!("{hours}h {minutes}m"),
        _ => format!("{days}d {hours}h"),
    }
}

impl Msg {
    pub(crate) fn render(&self, lang: Lang) -> String {
        match lang {
            Lang::En => en::render(self),
            Lang::Zh => zh::render(self),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    use std::path::Path;

    use super::*;

    /// The variant's name. Exhaustive on purpose: a new variant does not
    /// compile until it is named here, and the coverage test then asks for
    /// a sample of it.
    #[allow(clippy::too_many_lines, reason = "one arm per catalog variant")]
    fn variant(message: &Msg) -> &'static str {
        match message {
            Msg::PrincipalUnknown { .. } => "PrincipalUnknown",
            Msg::NeedsOperatorTool { .. } => "NeedsOperatorTool",
            Msg::NeedsOperatorHarness { .. } => "NeedsOperatorHarness",
            Msg::OperatorNotAllowed => "OperatorNotAllowed",
            Msg::Refused { .. } => "Refused",
            Msg::NeedsOperatorOther { .. } => "NeedsOperatorOther",
            Msg::Ring0Immutable => "Ring0Immutable",
            Msg::Stopped { .. } => "Stopped",
            Msg::DaemonSaid { .. } => "DaemonSaid",
            Msg::WhoamiLine { .. } => "WhoamiLine",
            Msg::VersionCli { .. } => "VersionCli",
            Msg::VersionDaemon { .. } => "VersionDaemon",
            Msg::VersionDaemonUnreachable => "VersionDaemonUnreachable",
            Msg::VersionDaemonMismatch { .. } => "VersionDaemonMismatch",
            Msg::VersionDaemonRefused { .. } => "VersionDaemonRefused",
            Msg::VersionDaemonFailed => "VersionDaemonFailed",
            Msg::ApplyUnavailable { .. } => "ApplyUnavailable",
            Msg::Code { .. } => "Code",
            Msg::HttpFailed { .. } => "HttpFailed",
            Msg::SocketMissing { .. } => "SocketMissing",
            Msg::NotListening { .. } => "NotListening",
            Msg::ConnectFailed { .. } => "ConnectFailed",
            Msg::TimedOut { .. } => "TimedOut",
            Msg::TransportFailed { .. } => "TransportFailed",
            Msg::ClosedWithoutAnswer { .. } => "ClosedWithoutAnswer",
            Msg::StreamInterrupted { .. } => "StreamInterrupted",
            Msg::ApiVersionMismatch { .. } => "ApiVersionMismatch",
            Msg::UnreadableResponse { .. } => "UnreadableResponse",
            Msg::InvalidRequest { .. } => "InvalidRequest",
            Msg::Keys(keys) => keys_variant(keys),
            Msg::Session(message) => match message {
                SessionMsg::Head { .. } => "Session::Head",
                SessionMsg::Times { .. } => "Session::Times",
                SessionMsg::Lineage { .. } => "Session::Lineage",
                SessionMsg::Envelope { .. } => "Session::Envelope",
                SessionMsg::Taint { .. } => "Session::Taint",
                SessionMsg::Usage { .. } => "Session::Usage",
                SessionMsg::Closed { .. } => "Session::Closed",
                SessionMsg::Calls { .. } => "Session::Calls",
                SessionMsg::Call { .. } => "Session::Call",
                SessionMsg::ClosedNow { .. } => "Session::ClosedNow",
                SessionMsg::MessageTooLong => "Session::MessageTooLong",
                SessionMsg::NoSession => "Session::NoSession",
                SessionMsg::ListHeader => "Session::ListHeader",
                SessionMsg::NoneOpen => "Session::NoneOpen",
                SessionMsg::NoSessionList => "Session::NoSessionList",
                SessionMsg::TaintCell { .. } => "Session::TaintCell",
            },
            Msg::Change(message) => match message {
                ChangeMsg::ListColumns => "Change::ListColumns",
                ChangeMsg::NoChanges => "Change::NoChanges",
                ChangeMsg::Head { .. } => "Change::Head",
                ChangeMsg::Facts { .. } => "Change::Facts",
                ChangeMsg::Rationale { .. } => "Change::Rationale",
                ChangeMsg::Classification { .. } => "Change::Classification",
                ChangeMsg::NoClassification => "Change::NoClassification",
                ChangeMsg::Finding { .. } => "Change::Finding",
                ChangeMsg::Decision { .. } => "Change::Decision",
                ChangeMsg::Operation { .. } => "Change::Operation",
                ChangeMsg::Digest { .. } => "Change::Digest",
                ChangeMsg::Outcome { .. } => "Change::Outcome",
                ChangeMsg::Effects { .. } => "Change::Effects",
                ChangeMsg::Confirmation { .. } => "Change::Confirmation",
                ChangeMsg::ApplyTitle => "Change::ApplyTitle",
                ChangeMsg::ApplyNeedsYes => "Change::ApplyNeedsYes",
                ChangeMsg::ProposePlan { .. } => "Change::ProposePlan",
                ChangeMsg::ProposeNeedsYes => "Change::ProposeNeedsYes",
                ChangeMsg::BadEntry => "Change::BadEntry",
                ChangeMsg::BadRationale => "Change::BadRationale",
                ChangeMsg::Withdrawn { .. } => "Change::Withdrawn",
                ChangeMsg::Applied { .. } => "Change::Applied",
                ChangeMsg::NoDigest => "Change::NoDigest",
                ChangeMsg::NoCurrent => "Change::NoCurrent",
                ChangeMsg::NoDomain => "Change::NoDomain",
                ChangeMsg::NothingChanged => "Change::NothingChanged",
                ChangeMsg::TooManyOperations { .. } => "Change::TooManyOperations",
                ChangeMsg::TooLarge { .. } => "Change::TooLarge",
                ChangeMsg::FileTooLarge { .. } => "Change::FileTooLarge",
                ChangeMsg::NotAFile { .. } => "Change::NotAFile",
                ChangeMsg::BadPath { .. } => "Change::BadPath",
                ChangeMsg::BadTitle => "Change::BadTitle",
                ChangeMsg::Unreadable { .. } => "Change::Unreadable",
            },
            Msg::Gen(message) => match message {
                GenMsg::ListColumns => "Gen::ListColumns",
                GenMsg::Source(_) => "Gen::Source",
                GenMsg::Verified { .. } => "Gen::Verified",
                GenMsg::Marks { .. } => "Gen::Marks",
                GenMsg::NoGenerations => "Gen::NoGenerations",
                GenMsg::Unreadable { .. } => "Gen::Unreadable",
                GenMsg::ShowTitle { .. } => "Gen::ShowTitle",
                GenMsg::ShowFacts { .. } => "Gen::ShowFacts",
                GenMsg::Classification { .. } => "Gen::Classification",
                GenMsg::FactoryConflicts { .. } => "Gen::FactoryConflicts",
                GenMsg::Check { .. } => "Gen::Check",
                GenMsg::EntryColumns => "Gen::EntryColumns",
                GenMsg::File { .. } => "Gen::File",
                GenMsg::DiffCut => "Gen::DiffCut",
                GenMsg::Binary { .. } => "Gen::Binary",
                GenMsg::BinaryDeleted => "Gen::BinaryDeleted",
                GenMsg::NoDifference { .. } => "Gen::NoDifference",
                GenMsg::NoCurrent => "Gen::NoCurrent",
                GenMsg::NoPrevious => "Gen::NoPrevious",
                GenMsg::NoGood => "Gen::NoGood",
                GenMsg::AlreadyCurrent { .. } => "Gen::AlreadyCurrent",
                GenMsg::RollbackPlan { .. } => "Gen::RollbackPlan",
                GenMsg::PlanFile { .. } => "Gen::PlanFile",
                GenMsg::RollbackPackages => "Gen::RollbackPackages",
                GenMsg::RollbackTarget { .. } => "Gen::RollbackTarget",
                GenMsg::RollbackUnassessed { .. } => "Gen::RollbackUnassessed",
                GenMsg::CurrentMoved { .. } => "Gen::CurrentMoved",
                GenMsg::Prompt => "Gen::Prompt",
                GenMsg::RollbackNeedsYes => "Gen::RollbackNeedsYes",
                GenMsg::Cancelled => "Gen::Cancelled",
                GenMsg::RolledBack { .. } => "Gen::RolledBack",
                GenMsg::Pinned { .. } => "Gen::Pinned",
                GenMsg::Unpinned { .. } => "Gen::Unpinned",
                GenMsg::MarkGoodTarget { .. } => "Gen::MarkGoodTarget",
                GenMsg::MarkGoodNeedsYes => "Gen::MarkGoodNeedsYes",
                GenMsg::MarkedGood { .. } => "Gen::MarkedGood",
            },
            Msg::Console(console) => console_variant(console),
            Msg::Ops(ops) => match ops {
                OpsMsg::ServicesHeader => "Ops::ServicesHeader",
                OpsMsg::ServicesFooter { .. } => "Ops::ServicesFooter",
                OpsMsg::Restarting { .. } => "Ops::Restarting",
                OpsMsg::StopOn { .. } => "Ops::StopOn",
                OpsMsg::StopEffects => "Ops::StopEffects",
                OpsMsg::ReasonDropped { .. } => "Ops::ReasonDropped",
                OpsMsg::NotStopped => "Ops::NotStopped",
                OpsMsg::ResumePrompt { .. } => "Ops::ResumePrompt",
                OpsMsg::ResumeCancelled => "Ops::ResumeCancelled",
                OpsMsg::ResumeNeedsYes => "Ops::ResumeNeedsYes",
                OpsMsg::Resumed => "Ops::Resumed",
                OpsMsg::StopIncomplete { .. } => "Ops::StopIncomplete",
                OpsMsg::StopNotOn { .. } => "Ops::StopNotOn",
                OpsMsg::StillStopped { .. } => "Ops::StillStopped",
                OpsMsg::ResumeIncomplete { .. } => "Ops::ResumeIncomplete",
                OpsMsg::BadService => "Ops::BadService",
            },
            Msg::View(view) => match view {
                ViewMsg::UsageHeader { .. } => "View::UsageHeader",
                ViewMsg::UsagePerSessionUnrecorded => "View::UsagePerSessionUnrecorded",
                ViewMsg::CostUnknown { .. } => "View::CostUnknown",
                ViewMsg::CostAtLeast { .. } => "View::CostAtLeast",
                ViewMsg::BudgetsHeader => "View::BudgetsHeader",
                ViewMsg::BudgetToday => "View::BudgetToday",
                ViewMsg::BudgetMonth => "View::BudgetMonth",
                ViewMsg::BudgetUnattributedToday => "View::BudgetUnattributedToday",
                ViewMsg::BudgetOriginToday { .. } => "View::BudgetOriginToday",
                ViewMsg::BudgetSession { .. } => "View::BudgetSession",
                ViewMsg::BudgetOther { .. } => "View::BudgetOther",
                ViewMsg::Exhausted { .. } => "View::Exhausted",
                ViewMsg::RowsTitle { .. } => "View::RowsTitle",
                ViewMsg::RowsHeader { .. } => "View::RowsHeader",
                ViewMsg::Total => "View::Total",
                ViewMsg::NoRows => "View::NoRows",
                ViewMsg::Resets { .. } => "View::Resets",
                ViewMsg::HarnessHeader => "View::HarnessHeader",
                ViewMsg::NoComponent { .. } => "View::NoComponent",
                ViewMsg::Generation { .. } => "View::Generation",
            },
            Msg::Approvals(approvals) => match approvals {
                ApprovalsMsg::BadId => "Approvals::BadId",
                ApprovalsMsg::NoSuchItem => "Approvals::NoSuchItem",
                ApprovalsMsg::Ambiguous { .. } => "Approvals::Ambiguous",
                ApprovalsMsg::NoneListed { .. } => "Approvals::NoneListed",
                ApprovalsMsg::ListHeader => "Approvals::ListHeader",
                ApprovalsMsg::Yes => "Approvals::Yes",
                ApprovalsMsg::No => "Approvals::No",
                ApprovalsMsg::ListFooter { .. } => "Approvals::ListFooter",
                ApprovalsMsg::WatchHeader { .. } => "Approvals::WatchHeader",
                ApprovalsMsg::Title { .. } => "Approvals::Title",
                ApprovalsMsg::Facts { .. } => "Approvals::Facts",
                ApprovalsMsg::Tainted { .. } => "Approvals::Tainted",
                ApprovalsMsg::Untrusted { .. } => "Approvals::Untrusted",
                ApprovalsMsg::OperationsTitle => "Approvals::OperationsTitle",
                ApprovalsMsg::ActionsTitle => "Approvals::ActionsTitle",
                ApprovalsMsg::Reasons { .. } => "Approvals::Reasons",
                ApprovalsMsg::Scopes { .. } => "Approvals::Scopes",
                ApprovalsMsg::Tool { .. } => "Approvals::Tool",
                ApprovalsMsg::SessionGrants { .. } => "Approvals::SessionGrants",
                ApprovalsMsg::ConfirmsForSession => "Approvals::ConfirmsForSession",
                ApprovalsMsg::ConfirmsForSessionKey { .. } => "Approvals::ConfirmsForSessionKey",
                ApprovalsMsg::ConfirmsForSessionUnknown => "Approvals::ConfirmsForSessionUnknown",
                ApprovalsMsg::Binds { .. } => "Approvals::Binds",
                ApprovalsMsg::Digest { .. } => "Approvals::Digest",
                ApprovalsMsg::AskStats { .. } => "Approvals::AskStats",
                ApprovalsMsg::NotPending { .. } => "Approvals::NotPending",
                ApprovalsMsg::NotThisDigest => "Approvals::NotThisDigest",
                ApprovalsMsg::DigestDiffers => "Approvals::DigestDiffers",
                ApprovalsMsg::CannotVerify { .. } => "Approvals::CannotVerify",
                ApprovalsMsg::ChangeDiffers { .. } => "Approvals::ChangeDiffers",
                ApprovalsMsg::ChangeCut { .. } => "Approvals::ChangeCut",
                ApprovalsMsg::ChangeNotAwaiting { .. } => "Approvals::ChangeNotAwaiting",
                ApprovalsMsg::Approved { .. } => "Approvals::Approved",
                ApprovalsMsg::Denied { .. } => "Approvals::Denied",
                ApprovalsMsg::Withdrawn { .. } => "Approvals::Withdrawn",
                ApprovalsMsg::Replaced => "Approvals::Replaced",
                ApprovalsMsg::AgentSurface { .. } => "Approvals::AgentSurface",
                ApprovalsMsg::AgentSurfaceNoNewPrivs { .. } => "Approvals::AgentSurfaceNoNewPrivs",
                ApprovalsMsg::NeedsDigest => "Approvals::NeedsDigest",
                ApprovalsMsg::HarnessContext => "Approvals::HarnessContext",
                ApprovalsMsg::ScopeNotOffered { .. } => "Approvals::ScopeNotOffered",
                ApprovalsMsg::CodePrompt { .. } => "Approvals::CodePrompt",
                ApprovalsMsg::Cancelled => "Approvals::Cancelled",
                ApprovalsMsg::ReasonTooLong => "Approvals::ReasonTooLong",
                ApprovalsMsg::DenyPrompt => "Approvals::DenyPrompt",
            },
            Msg::Audit(audit) => match audit {
                AuditMsg::NoRecords => "Audit::NoRecords",
                AuditMsg::More { .. } => "Audit::More",
                AuditMsg::ScanLimitHit => "Audit::ScanLimitHit",
                AuditMsg::Reconnecting { .. } => "Audit::Reconnecting",
                AuditMsg::VerifyRecords { .. } => "Audit::VerifyRecords",
                AuditMsg::VerifyChecks { .. } => "Audit::VerifyChecks",
                AuditMsg::VerifyProblem { .. } => "Audit::VerifyProblem",
                AuditMsg::VerifyMore { .. } => "Audit::VerifyMore",
                AuditMsg::TimeWentBack { .. } => "Audit::TimeWentBack",
                AuditMsg::UnknownKinds { .. } => "Audit::UnknownKinds",
                AuditMsg::VerifyTail { .. } => "Audit::VerifyTail",
                AuditMsg::VerifyPassed => "Audit::VerifyPassed",
                AuditMsg::VerifyNothing => "Audit::VerifyNothing",
                AuditMsg::QuarantineHint { .. } => "Audit::QuarantineHint",
                AuditMsg::TailMoving => "Audit::TailMoving",
                AuditMsg::VerifyFailed { .. } => "Audit::VerifyFailed",
                AuditMsg::TailUnknown => "Audit::TailUnknown",
                AuditMsg::FromAfterTo => "Audit::FromAfterTo",
                AuditMsg::FileUnreadable { .. } => "Audit::FileUnreadable",
                AuditMsg::ExportedRecords { .. } => "Audit::ExportedRecords",
                AuditMsg::ExportedBytes { .. } => "Audit::ExportedBytes",
                AuditMsg::ExportSelection => "Audit::ExportSelection",
                AuditMsg::ExportExists { .. } => "Audit::ExportExists",
                AuditMsg::ExportWriteFailed { .. } => "Audit::ExportWriteFailed",
                AuditMsg::ExportIncomplete { .. } => "Audit::ExportIncomplete",
                AuditMsg::PartialRemoved => "Audit::PartialRemoved",
                AuditMsg::ExportToTerminal => "Audit::ExportToTerminal",
            },
            Msg::Chat(chat) => match chat {
                ChatMsg::Ready { .. } => "Chat::Ready",
                ChatMsg::Forward => "Chat::Forward",
                ChatMsg::Browse => "Chat::Browse",
                ChatMsg::Exposure => "Chat::Exposure",
                ChatMsg::Approvals => "Chat::Approvals",
                ChatMsg::PipeTerminal => "Chat::PipeTerminal",
                ChatMsg::NotReady { .. } => "Chat::NotReady",
                ChatMsg::NotLisa { .. } => "Chat::NotLisa",
                ChatMsg::ConnectFailed { .. } => "Chat::ConnectFailed",
                ChatMsg::Broken { .. } => "Chat::Broken",
            },
            Msg::Exec(_) => "Exec",
            Msg::Doctor(_) => "Doctor",
            Msg::Rescue(_) => "Rescue",
            Msg::State(_) => "State",
        }
    }

    fn console_variant(message: &ConsoleMsg) -> &'static str {
        match message {
            ConsoleMsg::NotOperator { .. } => "Console::NotOperator",
            ConsoleMsg::NotTerminal => "Console::NotTerminal",
            ConsoleMsg::DumbTerminal => "Console::DumbTerminal",
            ConsoleMsg::AgentEnvironment { .. } => "Console::AgentEnvironment",
            ConsoleMsg::TopBar { .. } => "Console::TopBar",
            ConsoleMsg::Tabs { .. } => "Console::Tabs",
            ConsoleMsg::ListHeader => "Console::ListHeader",
            ConsoleMsg::ListRow { .. } => "Console::ListRow",
            ConsoleMsg::ListEmpty => "Console::ListEmpty",
            ConsoleMsg::ListNotServed => "Console::ListNotServed",
            ConsoleMsg::ListFilter { .. } => "Console::ListFilter",
            ConsoleMsg::ListKeys => "Console::ListKeys",
            ConsoleMsg::HandledTitle => "Console::HandledTitle",
            ConsoleMsg::HandledRow { .. } => "Console::HandledRow",
            ConsoleMsg::HandledNone => "Console::HandledNone",
            ConsoleMsg::FileHeader { .. } => "Console::FileHeader",
            ConsoleMsg::FileBinary { .. } => "Console::FileBinary",
            ConsoleMsg::FileTruncated => "Console::FileTruncated",
            ConsoleMsg::DetailEnd => "Console::DetailEnd",
            ConsoleMsg::DetailMore { .. } => "Console::DetailMore",
            ConsoleMsg::DetailKeys { .. } => "Console::DetailKeys",
            ConsoleMsg::ChangeBase { .. } => "Console::ChangeBase",
            ConsoleMsg::ChangeClassification { .. } => "Console::ChangeClassification",
            ConsoleMsg::ChangeEffects { .. } => "Console::ChangeEffects",
            ConsoleMsg::ChangeWarning { .. } => "Console::ChangeWarning",
            ConsoleMsg::DiffsByDaemon => "Console::DiffsByDaemon",
            ConsoleMsg::PasteCancelled => "Console::PasteCancelled",
            ConsoleMsg::NoCode => "Console::NoCode",
            ConsoleMsg::MesgFailed { .. } => "Console::MesgFailed",
            ConsoleMsg::ApprovePrompt { .. } => "Console::ApprovePrompt",
            ConsoleMsg::DenyPrompt => "Console::DenyPrompt",
            ConsoleMsg::DenyMarkedPrompt { .. } => "Console::DenyMarkedPrompt",
            ConsoleMsg::FilterPrompt { .. } => "Console::FilterPrompt",
            ConsoleMsg::Approved { .. } => "Console::Approved",
            ConsoleMsg::Denied { .. } => "Console::Denied",
            ConsoleMsg::BatchDenied { .. } => "Console::BatchDenied",
            ConsoleMsg::NothingMarked => "Console::NothingMarked",
            ConsoleMsg::ReadToTheEnd => "Console::ReadToTheEnd",
            ConsoleMsg::ScopeNotOffered { .. } => "Console::ScopeNotOffered",
            ConsoleMsg::Refused { .. } => "Console::Refused",
            ConsoleMsg::Help => "Console::Help",
            ConsoleMsg::NotServedRoute { .. } => "Console::NotServedRoute",
            ConsoleMsg::Loading => "Console::Loading",
            ConsoleMsg::RefreshKeys => "Console::RefreshKeys",
            ConsoleMsg::TasksHeader => "Console::TasksHeader",
            ConsoleMsg::TaskRow { .. } => "Console::TaskRow",
            ConsoleMsg::TasksEmpty => "Console::TasksEmpty",
            ConsoleMsg::TasksKeys => "Console::TasksKeys",
            ConsoleMsg::AuditHeader { .. } => "Console::AuditHeader",
            ConsoleMsg::AuditRow { .. } => "Console::AuditRow",
            ConsoleMsg::AuditEmpty => "Console::AuditEmpty",
            ConsoleMsg::AuditKeys => "Console::AuditKeys",
            ConsoleMsg::BudgetHeader => "Console::BudgetHeader",
            ConsoleMsg::BudgetScope { .. } => "Console::BudgetScope",
            ConsoleMsg::BudgetRow { .. } => "Console::BudgetRow",
            ConsoleMsg::BudgetProviders { .. } => "Console::BudgetProviders",
            ConsoleMsg::BudgetNone => "Console::BudgetNone",
            ConsoleMsg::GenerationsHeader => "Console::GenerationsHeader",
            ConsoleMsg::GenerationRow { .. } => "Console::GenerationRow",
            ConsoleMsg::GenerationsEmpty => "Console::GenerationsEmpty",
            ConsoleMsg::GenerationsKeys => "Console::GenerationsKeys",
            ConsoleMsg::ServicesHeader => "Console::ServicesHeader",
            ConsoleMsg::ServiceRow { .. } => "Console::ServiceRow",
            ConsoleMsg::ServicesInternal { .. } => "Console::ServicesInternal",
            ConsoleMsg::ServicesEmpty => "Console::ServicesEmpty",
            ConsoleMsg::ServicesKeys => "Console::ServicesKeys",
            ConsoleMsg::StopState { .. } => "Console::StopState",
            ConsoleMsg::StopWill => "Console::StopWill",
            ConsoleMsg::StopWont => "Console::StopWont",
            ConsoleMsg::StopKeys { .. } => "Console::StopKeys",
            ConsoleMsg::OverlayKeys => "Console::OverlayKeys",
            ConsoleMsg::DiffNone => "Console::DiffNone",
            ConsoleMsg::CancelPrompt { .. } => "Console::CancelPrompt",
            ConsoleMsg::CannotCancel { .. } => "Console::CannotCancel",
            ConsoleMsg::RollbackPrompt { .. } => "Console::RollbackPrompt",
            ConsoleMsg::PinPrompt { .. } => "Console::PinPrompt",
            ConsoleMsg::MarkGoodPrompt { .. } => "Console::MarkGoodPrompt",
            ConsoleMsg::RestartPrompt { .. } => "Console::RestartPrompt",
            ConsoleMsg::StopPrompt => "Console::StopPrompt",
            ConsoleMsg::ResumePrompt { .. } => "Console::ResumePrompt",
            ConsoleMsg::AuditFilterPrompt { .. } => "Console::AuditFilterPrompt",
            ConsoleMsg::TaskMoved { .. } => "Console::TaskMoved",
            ConsoleMsg::RolledBack { .. } => "Console::RolledBack",
            ConsoleMsg::PinDone { .. } => "Console::PinDone",
            ConsoleMsg::MarkedGood { .. } => "Console::MarkedGood",
            ConsoleMsg::Restarting { .. } => "Console::Restarting",
            ConsoleMsg::StoppedNow => "Console::StoppedNow",
            ConsoleMsg::ResumedNow => "Console::ResumedNow",
            ConsoleMsg::AlreadyStopped => "Console::AlreadyStopped",
            ConsoleMsg::NotStopped => "Console::NotStopped",
            ConsoleMsg::LogsLater => "Console::LogsLater",
            ConsoleMsg::StopUnknown => "Console::StopUnknown",
            ConsoleMsg::ScreenRefused { .. } => "Console::ScreenRefused",
            ConsoleMsg::TasksUnreadable { .. } => "Console::TasksUnreadable",
            ConsoleMsg::NotConfirmed => "Console::NotConfirmed",
        }
    }

    fn keys_variant(message: &KeysMsg) -> &'static str {
        if let Some(name) = setup_variant(message) {
            return name;
        }
        match message {
            KeysMsg::OnCommandLine => "Keys::OnCommandLine",
            KeysMsg::NeedsInput => "Keys::NeedsInput",
            KeysMsg::Prompt { .. } => "Keys::Prompt",
            KeysMsg::Empty => "Keys::Empty",
            KeysMsg::TooLong => "Keys::TooLong",
            KeysMsg::BadByte { .. } => "Keys::BadByte",
            KeysMsg::FileExposed => "Keys::FileExposed",
            KeysMsg::FileUnreadable { .. } => "Keys::FileUnreadable",
            KeysMsg::DeleteFile => "Keys::DeleteFile",
            KeysMsg::BadProvider => "Keys::BadProvider",
            KeysMsg::BadName => "Keys::BadName",
            KeysMsg::ProviderUnverified => "Keys::ProviderUnverified",
            KeysMsg::StdinIsTerminal => "Keys::StdinIsTerminal",
            KeysMsg::ProbeSkipped { .. } => "Keys::ProbeSkipped",
            KeysMsg::ProviderNotRegistered { .. } => "Keys::ProviderNotRegistered",
            KeysMsg::ProvidersUnchecked { .. } => "Keys::ProvidersUnchecked",
            KeysMsg::ProviderDisabled { .. } => "Keys::ProviderDisabled",
            KeysMsg::NameNotReferenced { .. } => "Keys::NameNotReferenced",
            KeysMsg::ReplacePrompt { .. } => "Keys::ReplacePrompt",
            KeysMsg::ExistsNeedsYes { .. } => "Keys::ExistsNeedsYes",
            KeysMsg::Cancelled => "Keys::Cancelled",
            KeysMsg::Stored { .. } => "Keys::Stored",
            KeysMsg::ProbePassed { .. } => "Keys::ProbePassed",
            KeysMsg::ProbeFailed { .. } => "Keys::ProbeFailed",
            KeysMsg::ProbeUnavailable { .. } => "Keys::ProbeUnavailable",
            KeysMsg::KeyWorks { .. } => "Keys::KeyWorks",
            KeysMsg::NothingToTest => "Keys::NothingToTest",
            KeysMsg::TestUnavailable => "Keys::TestUnavailable",
            KeysMsg::TestFailed { .. } => "Keys::TestFailed",
            KeysMsg::ProbeRefused { .. } => "Keys::ProbeRefused",
            KeysMsg::NotEnabled { .. } => "Keys::NotEnabled",
            KeysMsg::Header => "Keys::Header",
            KeysMsg::CellPassed => "Keys::CellPassed",
            KeysMsg::CellFailed { .. } => "Keys::CellFailed",
            KeysMsg::CellNotProbed => "Keys::CellNotProbed",
            KeysMsg::CellUnreferenced => "Keys::CellUnreferenced",
            KeysMsg::Footer { .. } => "Keys::Footer",
            KeysMsg::NotFound { .. } => "Keys::NotFound",
            KeysMsg::RemoveImpact { .. } => "Keys::RemoveImpact",
            KeysMsg::RemovePrompt => "Keys::RemovePrompt",
            KeysMsg::RemoveNeedsYes { .. } => "Keys::RemoveNeedsYes",
            KeysMsg::Removed { .. } => "Keys::Removed",
            KeysMsg::FileNotOwned => "Keys::FileNotOwned",
            _ => unreachable!("a setup message is named by setup_variant"),
        }
    }

    /// `setup` and its wizard's messages (T10-5), apart so neither list
    /// grows past a screen.
    fn setup_variant(message: &KeysMsg) -> Option<&'static str> {
        Some(match message {
            KeysMsg::SetupNeedsFlags => "Keys::SetupNeedsFlags",
            KeysMsg::SetupStopped => "Keys::SetupStopped",
            KeysMsg::SetupNotServed { .. } => "Keys::SetupNotServed",
            KeysMsg::SetupNotEnabled { .. } => "Keys::SetupNotEnabled",
            KeysMsg::SetupNeedsModel { .. } => "Keys::SetupNeedsModel",
            KeysMsg::SetupUnroutable { .. } => "Keys::SetupUnroutable",
            KeysMsg::SetupModelNotListed { .. } => "Keys::SetupModelNotListed",
            KeysMsg::SetupRoutesKept => "Keys::SetupRoutesKept",
            KeysMsg::SetupActivated { .. } => "Keys::SetupActivated",
            KeysMsg::SetupNeedsApproval { .. } => "Keys::SetupNeedsApproval",
            KeysMsg::SetupRefused { .. } => "Keys::SetupRefused",
            KeysMsg::SetupRolledBack { .. } => "Keys::SetupRolledBack",
            KeysMsg::SetupProvidersNotFactory { .. } => "Keys::SetupProvidersNotFactory",
            KeysMsg::SetupSuperseded { .. } => "Keys::SetupSuperseded",
            KeysMsg::SetupUnverified { .. } => "Keys::SetupUnverified",
            KeysMsg::SetupUnknown { .. } => "Keys::SetupUnknown",
            KeysMsg::SetupUnclear { .. } => "Keys::SetupUnclear",
            KeysMsg::SetupNeedsTerminal => "Keys::SetupNeedsTerminal",
            KeysMsg::WizardTitle { .. } => "Keys::WizardTitle",
            KeysMsg::WizardIdentity { .. } => "Keys::WizardIdentity",
            KeysMsg::WizardPostureNote { .. } => "Keys::WizardPostureNote",
            KeysMsg::WizardState { .. } => "Keys::WizardState",
            KeysMsg::WizardStep { .. } => "Keys::WizardStep",
            KeysMsg::WizardProviderRow { .. } => "Keys::WizardProviderRow",
            KeysMsg::WizardEnableNeedsApproval { .. } => "Keys::WizardEnableNeedsApproval",
            KeysMsg::WizardKeepsKey { .. } => "Keys::WizardKeepsKey",
            KeysMsg::WizardKeyNotDeleted { .. } => "Keys::WizardKeyNotDeleted",
            KeysMsg::WizardChooseProviders => "Keys::WizardChooseProviders",
            KeysMsg::WizardBadChoice => "Keys::WizardBadChoice",
            KeysMsg::WizardNoKeyNeeded { .. } => "Keys::WizardNoKeyNeeded",
            KeysMsg::WizardRetryOptions { .. } => "Keys::WizardRetryOptions",
            KeysMsg::WizardRetryPrompt => "Keys::WizardRetryPrompt",
            KeysMsg::WizardNoKeyedProvider => "Keys::WizardNoKeyedProvider",
            KeysMsg::WizardDefaultProvider { .. } => "Keys::WizardDefaultProvider",
            KeysMsg::WizardDefaultPrompt => "Keys::WizardDefaultPrompt",
            KeysMsg::WizardModelListTitle { .. } => "Keys::WizardModelListTitle",
            KeysMsg::WizardModelRow { .. } => "Keys::WizardModelRow",
            KeysMsg::WizardModelHint => "Keys::WizardModelHint",
            KeysMsg::WizardModelListUnavailable { .. } => "Keys::WizardModelListUnavailable",
            KeysMsg::WizardStrongPrompt { .. } => "Keys::WizardStrongPrompt",
            KeysMsg::WizardSmallPrompt => "Keys::WizardSmallPrompt",
            KeysMsg::WizardManualPrompt => "Keys::WizardManualPrompt",
            KeysMsg::WizardUnroutable { .. } => "Keys::WizardUnroutable",
            KeysMsg::WizardNotListed { .. } => "Keys::WizardNotListed",
            KeysMsg::WizardPlanTitle => "Keys::WizardPlanTitle",
            KeysMsg::WizardPlanStrong { .. } => "Keys::WizardPlanStrong",
            KeysMsg::WizardPlanSmall { .. } => "Keys::WizardPlanSmall",
            KeysMsg::WizardPlanEnable { .. } => "Keys::WizardPlanEnable",
            KeysMsg::WizardPlanRestart => "Keys::WizardPlanRestart",
            KeysMsg::WizardConfirm => "Keys::WizardConfirm",
            KeysMsg::WizardActivated { .. } => "Keys::WizardActivated",
            KeysMsg::WizardDone => "Keys::WizardDone",
            KeysMsg::WizardEnded { .. } => "Keys::WizardEnded",
            KeysMsg::WizardCannotEnable { .. } => "Keys::WizardCannotEnable",
            KeysMsg::WizardCannotEnablePriced { .. } => "Keys::WizardCannotEnablePriced",
            KeysMsg::WizardViewsDiffer { .. } => "Keys::WizardViewsDiffer",
            KeysMsg::WizardMenu => "Keys::WizardMenu",
            KeysMsg::WizardMenuPrompt => "Keys::WizardMenuPrompt",
            KeysMsg::WizardCurrentProvider { .. } => "Keys::WizardCurrentProvider",
            KeysMsg::WizardCurrentRoute { .. } => "Keys::WizardCurrentRoute",
            _ => return None,
        })
    }

    /// The `exec` variant's name, for the coverage test.
    fn exec_variant(message: &ExecMsg) -> &'static str {
        match message {
            ExecMsg::NotRun => "NotRun",
            ExecMsg::Invalid { .. } => "Invalid",
            ExecMsg::Forwarded { .. } => "Forwarded",
            ExecMsg::KillSent => "KillSent",
            ExecMsg::SignalFailed { .. } => "SignalFailed",
            ExecMsg::Truncated { .. } => "Truncated",
            ExecMsg::SpillDropped { .. } => "SpillDropped",
            ExecMsg::SpawnFailed { .. } => "SpawnFailed",
            ExecMsg::Ended { .. } => "Ended",
            ExecMsg::Interrupted { .. } => "Interrupted",
            ExecMsg::NoExit { .. } => "NoExit",
            ExecMsg::Undecodable { .. } => "Undecodable",
        }
    }

    /// Every `exec` message's name, sorted, so a missing sample is
    /// reported by name (and two branches adding names rarely touch
    /// the same line).
    const EXEC_NAMES: &[&str] = &[
        "Ended",
        "Forwarded",
        "Interrupted",
        "Invalid",
        "KillSent",
        "NoExit",
        "NotRun",
        "SignalFailed",
        "SpawnFailed",
        "SpillDropped",
        "Truncated",
        "Undecodable",
    ];

    /// One sample of every `exec` message and every branch inside one:
    /// each end reason, with and without the optional fields.
    fn exec_samples() -> Vec<ExecMsg> {
        let exec = || Some("3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10".to_owned());
        let mut samples = vec![
            ExecMsg::NotRun,
            ExecMsg::Invalid {
                detail: "invalid or reserved environment variable name or value".into(),
            },
            ExecMsg::Forwarded { signal: "INT" },
            ExecMsg::KillSent,
            ExecMsg::SignalFailed {
                signal: "KILL",
                detail: "connection refused".into(),
            },
            ExecMsg::Truncated {
                streamed_bytes: Some(1_048_576),
                stdout: Some("/state/cache/exec/3f0c9a1e/stdout".into()),
                stderr: Some("/state/cache/exec/3f0c9a1e/stderr".into()),
            },
            ExecMsg::Truncated {
                streamed_bytes: None,
                stdout: None,
                stderr: None,
            },
            ExecMsg::SpillDropped { bytes: 4096 },
            ExecMsg::SpawnFailed {
                code: "not_found".into(),
                step: "execve".into(),
                message: "no such program: carg".into(),
            },
            ExecMsg::Interrupted {
                exec: exec(),
                detail: "no data for 120 s".into(),
            },
            ExecMsg::Interrupted {
                exec: None,
                detail: "connection reset by peer".into(),
            },
            ExecMsg::NoExit { exec: exec() },
            ExecMsg::NoExit { exec: None },
            ExecMsg::Undecodable { exec: exec() },
        ];
        for end in [
            ExecEnd::Signaled,
            ExecEnd::Timeout,
            ExecEnd::CpuLimit,
            ExecEnd::Oom,
            ExecEnd::Killed,
            ExecEnd::Stopped,
            ExecEnd::PostureChanged,
            ExecEnd::ClientDisconnected,
            ExecEnd::HelperLost,
            ExecEnd::Other("rebooted".into()),
        ] {
            let signal = match end {
                ExecEnd::HelperLost => None,
                ExecEnd::Oom | ExecEnd::Killed => Some("KILL".to_owned()),
                ExecEnd::Signaled => Some("SEGV".to_owned()),
                _ => Some("TERM".to_owned()),
            };
            samples.push(ExecMsg::Ended { end, signal });
        }
        samples.push(ExecMsg::Ended {
            end: ExecEnd::Signaled,
            signal: None,
        });
        samples
    }

    /// Every variant name, sorted, so a missing sample is reported by name
    /// (and two branches adding names rarely touch the same line).
    const VARIANTS: &[&str] = &[
        "ApiVersionMismatch",
        "ApplyUnavailable",
        "Approvals::ActionsTitle",
        "Approvals::AgentSurface",
        "Approvals::AgentSurfaceNoNewPrivs",
        "Approvals::Ambiguous",
        "Approvals::Approved",
        "Approvals::AskStats",
        "Approvals::BadId",
        "Approvals::Binds",
        "Approvals::Cancelled",
        "Approvals::CannotVerify",
        "Approvals::ChangeCut",
        "Approvals::ChangeDiffers",
        "Approvals::ChangeNotAwaiting",
        "Approvals::CodePrompt",
        "Approvals::ConfirmsForSession",
        "Approvals::ConfirmsForSessionKey",
        "Approvals::ConfirmsForSessionUnknown",
        "Approvals::Denied",
        "Approvals::DenyPrompt",
        "Approvals::Digest",
        "Approvals::DigestDiffers",
        "Approvals::Facts",
        "Approvals::HarnessContext",
        "Approvals::ListFooter",
        "Approvals::ListHeader",
        "Approvals::NeedsDigest",
        "Approvals::No",
        "Approvals::NoSuchItem",
        "Approvals::NoneListed",
        "Approvals::NotPending",
        "Approvals::NotThisDigest",
        "Approvals::OperationsTitle",
        "Approvals::ReasonTooLong",
        "Approvals::Reasons",
        "Approvals::Replaced",
        "Approvals::ScopeNotOffered",
        "Approvals::Scopes",
        "Approvals::SessionGrants",
        "Approvals::Tainted",
        "Approvals::Title",
        "Approvals::Tool",
        "Approvals::Untrusted",
        "Approvals::WatchHeader",
        "Approvals::Withdrawn",
        "Approvals::Yes",
        "Audit::ExportExists",
        "Audit::ExportIncomplete",
        "Audit::ExportSelection",
        "Audit::ExportToTerminal",
        "Audit::ExportWriteFailed",
        "Audit::ExportedBytes",
        "Audit::ExportedRecords",
        "Audit::FileUnreadable",
        "Audit::FromAfterTo",
        "Audit::More",
        "Audit::NoRecords",
        "Audit::PartialRemoved",
        "Audit::QuarantineHint",
        "Audit::Reconnecting",
        "Audit::ScanLimitHit",
        "Audit::TailMoving",
        "Audit::TailUnknown",
        "Audit::TimeWentBack",
        "Audit::UnknownKinds",
        "Audit::VerifyChecks",
        "Audit::VerifyFailed",
        "Audit::VerifyMore",
        "Audit::VerifyNothing",
        "Audit::VerifyPassed",
        "Audit::VerifyProblem",
        "Audit::VerifyRecords",
        "Audit::VerifyTail",
        "Change::Applied",
        "Change::ApplyNeedsYes",
        "Change::ApplyTitle",
        "Change::BadEntry",
        "Change::BadPath",
        "Change::BadRationale",
        "Change::BadTitle",
        "Change::Classification",
        "Change::Confirmation",
        "Change::Decision",
        "Change::Digest",
        "Change::Effects",
        "Change::Facts",
        "Change::FileTooLarge",
        "Change::Finding",
        "Change::Head",
        "Change::ListColumns",
        "Change::NoChanges",
        "Change::NoClassification",
        "Change::NoCurrent",
        "Change::NoDigest",
        "Change::NoDomain",
        "Change::NotAFile",
        "Change::NothingChanged",
        "Change::Operation",
        "Change::Outcome",
        "Change::ProposeNeedsYes",
        "Change::ProposePlan",
        "Change::Rationale",
        "Change::TooLarge",
        "Change::TooManyOperations",
        "Change::Unreadable",
        "Change::Withdrawn",
        "Chat::Approvals",
        "Chat::Broken",
        "Chat::Browse",
        "Chat::ConnectFailed",
        "Chat::Exposure",
        "Chat::Forward",
        "Chat::NotLisa",
        "Chat::NotReady",
        "Chat::PipeTerminal",
        "Chat::Ready",
        "ClosedWithoutAnswer",
        "Code",
        "ConnectFailed",
        "Console::AgentEnvironment",
        "Console::AlreadyStopped",
        "Console::ApprovePrompt",
        "Console::Approved",
        "Console::AuditEmpty",
        "Console::AuditFilterPrompt",
        "Console::AuditHeader",
        "Console::AuditKeys",
        "Console::AuditRow",
        "Console::BatchDenied",
        "Console::BudgetHeader",
        "Console::BudgetNone",
        "Console::BudgetProviders",
        "Console::BudgetRow",
        "Console::BudgetScope",
        "Console::CancelPrompt",
        "Console::CannotCancel",
        "Console::ChangeBase",
        "Console::ChangeClassification",
        "Console::ChangeEffects",
        "Console::ChangeWarning",
        "Console::Denied",
        "Console::DenyMarkedPrompt",
        "Console::DenyPrompt",
        "Console::DetailEnd",
        "Console::DetailKeys",
        "Console::DetailMore",
        "Console::DiffNone",
        "Console::DiffsByDaemon",
        "Console::DumbTerminal",
        "Console::FileBinary",
        "Console::FileHeader",
        "Console::FileTruncated",
        "Console::FilterPrompt",
        "Console::GenerationRow",
        "Console::GenerationsEmpty",
        "Console::GenerationsHeader",
        "Console::GenerationsKeys",
        "Console::HandledNone",
        "Console::HandledRow",
        "Console::HandledTitle",
        "Console::Help",
        "Console::ListEmpty",
        "Console::ListFilter",
        "Console::ListHeader",
        "Console::ListKeys",
        "Console::ListNotServed",
        "Console::ListRow",
        "Console::Loading",
        "Console::LogsLater",
        "Console::MarkGoodPrompt",
        "Console::MarkedGood",
        "Console::MesgFailed",
        "Console::NoCode",
        "Console::NotConfirmed",
        "Console::NotOperator",
        "Console::NotServedRoute",
        "Console::NotStopped",
        "Console::NotTerminal",
        "Console::NothingMarked",
        "Console::OverlayKeys",
        "Console::PasteCancelled",
        "Console::PinDone",
        "Console::PinPrompt",
        "Console::ReadToTheEnd",
        "Console::RefreshKeys",
        "Console::Refused",
        "Console::RestartPrompt",
        "Console::Restarting",
        "Console::ResumePrompt",
        "Console::ResumedNow",
        "Console::RollbackPrompt",
        "Console::RolledBack",
        "Console::ScopeNotOffered",
        "Console::ScreenRefused",
        "Console::ServiceRow",
        "Console::ServicesEmpty",
        "Console::ServicesHeader",
        "Console::ServicesInternal",
        "Console::ServicesKeys",
        "Console::StopKeys",
        "Console::StopPrompt",
        "Console::StopState",
        "Console::StopUnknown",
        "Console::StopWill",
        "Console::StopWont",
        "Console::StoppedNow",
        "Console::Tabs",
        "Console::TaskMoved",
        "Console::TaskRow",
        "Console::TasksEmpty",
        "Console::TasksHeader",
        "Console::TasksKeys",
        "Console::TasksUnreadable",
        "Console::TopBar",
        "DaemonSaid",
        "Doctor",
        "Exec",
        "Gen::AlreadyCurrent",
        "Gen::Binary",
        "Gen::BinaryDeleted",
        "Gen::Cancelled",
        "Gen::Check",
        "Gen::Classification",
        "Gen::CurrentMoved",
        "Gen::DiffCut",
        "Gen::EntryColumns",
        "Gen::FactoryConflicts",
        "Gen::File",
        "Gen::ListColumns",
        "Gen::MarkGoodNeedsYes",
        "Gen::MarkGoodTarget",
        "Gen::MarkedGood",
        "Gen::Marks",
        "Gen::NoCurrent",
        "Gen::NoDifference",
        "Gen::NoGenerations",
        "Gen::NoGood",
        "Gen::NoPrevious",
        "Gen::Pinned",
        "Gen::PlanFile",
        "Gen::Prompt",
        "Gen::RollbackNeedsYes",
        "Gen::RollbackPackages",
        "Gen::RollbackPlan",
        "Gen::RollbackTarget",
        "Gen::RollbackUnassessed",
        "Gen::RolledBack",
        "Gen::ShowFacts",
        "Gen::ShowTitle",
        "Gen::Source",
        "Gen::Unpinned",
        "Gen::Unreadable",
        "Gen::Verified",
        "HttpFailed",
        "InvalidRequest",
        "Keys::BadByte",
        "Keys::BadName",
        "Keys::BadProvider",
        "Keys::Cancelled",
        "Keys::CellFailed",
        "Keys::CellNotProbed",
        "Keys::CellPassed",
        "Keys::CellUnreferenced",
        "Keys::DeleteFile",
        "Keys::Empty",
        "Keys::ExistsNeedsYes",
        "Keys::FileExposed",
        "Keys::FileNotOwned",
        "Keys::FileUnreadable",
        "Keys::Footer",
        "Keys::Header",
        "Keys::KeyWorks",
        "Keys::NameNotReferenced",
        "Keys::NeedsInput",
        "Keys::NotEnabled",
        "Keys::NotFound",
        "Keys::NothingToTest",
        "Keys::OnCommandLine",
        "Keys::ProbeFailed",
        "Keys::ProbePassed",
        "Keys::ProbeRefused",
        "Keys::ProbeSkipped",
        "Keys::ProbeUnavailable",
        "Keys::Prompt",
        "Keys::ProviderDisabled",
        "Keys::ProviderNotRegistered",
        "Keys::ProviderUnverified",
        "Keys::ProvidersUnchecked",
        "Keys::RemoveImpact",
        "Keys::RemoveNeedsYes",
        "Keys::RemovePrompt",
        "Keys::Removed",
        "Keys::ReplacePrompt",
        "Keys::SetupActivated",
        "Keys::SetupModelNotListed",
        "Keys::SetupNeedsApproval",
        "Keys::SetupNeedsFlags",
        "Keys::SetupNeedsModel",
        "Keys::SetupNeedsTerminal",
        "Keys::SetupNotEnabled",
        "Keys::SetupNotServed",
        "Keys::SetupProvidersNotFactory",
        "Keys::SetupRefused",
        "Keys::SetupRolledBack",
        "Keys::SetupRoutesKept",
        "Keys::SetupStopped",
        "Keys::SetupSuperseded",
        "Keys::SetupUnclear",
        "Keys::SetupUnknown",
        "Keys::SetupUnroutable",
        "Keys::SetupUnverified",
        "Keys::StdinIsTerminal",
        "Keys::Stored",
        "Keys::TestFailed",
        "Keys::TestUnavailable",
        "Keys::TooLong",
        "Keys::WizardActivated",
        "Keys::WizardBadChoice",
        "Keys::WizardCannotEnable",
        "Keys::WizardCannotEnablePriced",
        "Keys::WizardChooseProviders",
        "Keys::WizardConfirm",
        "Keys::WizardCurrentProvider",
        "Keys::WizardCurrentRoute",
        "Keys::WizardDefaultPrompt",
        "Keys::WizardDefaultProvider",
        "Keys::WizardDone",
        "Keys::WizardEnableNeedsApproval",
        "Keys::WizardEnded",
        "Keys::WizardIdentity",
        "Keys::WizardKeepsKey",
        "Keys::WizardKeyNotDeleted",
        "Keys::WizardManualPrompt",
        "Keys::WizardMenu",
        "Keys::WizardMenuPrompt",
        "Keys::WizardModelHint",
        "Keys::WizardModelListTitle",
        "Keys::WizardModelListUnavailable",
        "Keys::WizardModelRow",
        "Keys::WizardNoKeyNeeded",
        "Keys::WizardNoKeyedProvider",
        "Keys::WizardNotListed",
        "Keys::WizardPlanEnable",
        "Keys::WizardPlanRestart",
        "Keys::WizardPlanSmall",
        "Keys::WizardPlanStrong",
        "Keys::WizardPlanTitle",
        "Keys::WizardPostureNote",
        "Keys::WizardProviderRow",
        "Keys::WizardRetryOptions",
        "Keys::WizardRetryPrompt",
        "Keys::WizardSmallPrompt",
        "Keys::WizardState",
        "Keys::WizardStep",
        "Keys::WizardStrongPrompt",
        "Keys::WizardTitle",
        "Keys::WizardUnroutable",
        "Keys::WizardViewsDiffer",
        "NeedsOperatorHarness",
        "NeedsOperatorOther",
        "NeedsOperatorTool",
        "NotListening",
        "OperatorNotAllowed",
        "Ops::BadService",
        "Ops::NotStopped",
        "Ops::ReasonDropped",
        "Ops::Restarting",
        "Ops::ResumeCancelled",
        "Ops::ResumeIncomplete",
        "Ops::ResumeNeedsYes",
        "Ops::ResumePrompt",
        "Ops::Resumed",
        "Ops::ServicesFooter",
        "Ops::ServicesHeader",
        "Ops::StillStopped",
        "Ops::StopEffects",
        "Ops::StopIncomplete",
        "Ops::StopNotOn",
        "Ops::StopOn",
        "PrincipalUnknown",
        "Refused",
        "Rescue",
        "Ring0Immutable",
        "Session::Call",
        "Session::Calls",
        "Session::Closed",
        "Session::ClosedNow",
        "Session::Envelope",
        "Session::Head",
        "Session::Lineage",
        "Session::ListHeader",
        "Session::MessageTooLong",
        "Session::NoSession",
        "Session::NoSessionList",
        "Session::NoneOpen",
        "Session::Taint",
        "Session::TaintCell",
        "Session::Times",
        "Session::Usage",
        "SocketMissing",
        "State",
        "Stopped",
        "StreamInterrupted",
        "TimedOut",
        "TransportFailed",
        "UnreadableResponse",
        "VersionCli",
        "VersionDaemon",
        "VersionDaemonFailed",
        "VersionDaemonMismatch",
        "VersionDaemonRefused",
        "VersionDaemonUnreachable",
        "View::BudgetMonth",
        "View::BudgetOriginToday",
        "View::BudgetOther",
        "View::BudgetSession",
        "View::BudgetToday",
        "View::BudgetUnattributedToday",
        "View::BudgetsHeader",
        "View::CostAtLeast",
        "View::CostUnknown",
        "View::Exhausted",
        "View::Generation",
        "View::HarnessHeader",
        "View::NoComponent",
        "View::NoRows",
        "View::Resets",
        "View::RowsHeader",
        "View::RowsTitle",
        "View::Total",
        "View::UsageHeader",
        "View::UsagePerSessionUnrecorded",
        "WhoamiLine",
    ];

    /// One sample of every variant and every branch inside one: each
    /// membership, each `Step`, each `Code`, with and without optional
    /// fields.
    #[allow(clippy::too_many_lines)] // One literal per sample.
    fn samples() -> Vec<Msg> {
        let user = || Who {
            uid: Some(1000),
            user: Some("ada".into()),
        };
        let nobody = || Who {
            uid: Some(70001),
            user: None,
        };
        let target = || "/tmp/t/andromedad.sock".to_owned();
        let mut samples = vec![
            Msg::PrincipalUnknown {
                who: user(),
                membership: Membership::NotMember,
            },
            Msg::PrincipalUnknown {
                who: nobody(),
                membership: Membership::NotMember,
            },
            Msg::PrincipalUnknown {
                who: user(),
                membership: Membership::NeedsRelogin,
            },
            Msg::PrincipalUnknown {
                who: user(),
                membership: Membership::Active,
            },
            Msg::NeedsOperatorTool { who: user() },
            Msg::NeedsOperatorHarness {
                who: Who {
                    uid: None,
                    user: None,
                },
            },
            Msg::OperatorNotAllowed,
            Msg::Refused {
                reason: "agent_surface".into(),
                evidence: Some("pty /dev/pts/3 belongs to uid 1000".into()),
            },
            Msg::Refused {
                reason: "quota".into(),
                evidence: None,
            },
            Msg::Refused {
                reason: "agent_surface".into(),
                evidence: None,
            },
            Msg::ApplyUnavailable {
                reason: Some("not_wired".into()),
                part: None,
            },
            Msg::ApplyUnavailable {
                reason: Some("not_wired".into()),
                part: Some("packages".into()),
            },
            Msg::ApplyUnavailable {
                reason: Some("components_not_ready".into()),
                part: None,
            },
            Msg::ApplyUnavailable {
                reason: Some("components_not_ready".into()),
                part: Some("packages".into()),
            },
            Msg::ApplyUnavailable {
                reason: Some("something_else".into()),
                part: None,
            },
            Msg::ApplyUnavailable {
                reason: None,
                part: None,
            },
            Msg::NeedsOperatorOther {
                principal: "host_app".into(),
                who: user(),
            },
            Msg::Ring0Immutable,
            Msg::Stopped {
                since: Some("2026-12-04T10:00:00Z".into()),
                by: Some("operator".into()),
            },
            Msg::Stopped {
                since: None,
                by: None,
            },
            Msg::Stopped {
                since: Some("2026-12-04T10:00:00Z".into()),
                by: None,
            },
            Msg::Stopped {
                since: None,
                by: Some("host".into()),
            },
            Msg::DaemonSaid {
                message: "the call is gone".into(),
            },
            Msg::WhoamiLine {
                principal: "operator".into(),
                uid: Some(0),
                listener: Some("unix".into()),
            },
            Msg::WhoamiLine {
                principal: "tool".into(),
                uid: None,
                listener: None,
            },
            Msg::WhoamiLine {
                principal: "harness".into(),
                uid: Some(951),
                listener: None,
            },
            Msg::WhoamiLine {
                principal: "viewer".into(),
                uid: None,
                listener: Some("viewer".into()),
            },
            Msg::VersionCli {
                // Never the package's version, which the catalog writes as
                // `<version>`.
                version: "9.9.9",
                commit: "abc1234",
                target: "aarch64-apple-darwin",
            },
            Msg::VersionDaemon {
                version: "9.9.9".into(),
            },
            Msg::VersionDaemonUnreachable,
            Msg::VersionDaemonMismatch { found: None },
            Msg::VersionDaemonMismatch {
                found: Some("1".into()),
            },
            Msg::VersionDaemonRefused { status: 403 },
            Msg::VersionDaemonFailed,
            Msg::HttpFailed {
                request: "POST /v2/exec".into(),
                status: 418,
                code: Some("teapot".into()),
            },
            Msg::HttpFailed {
                request: "GET /v2/usage".into(),
                status: 502,
                code: None,
            },
            Msg::SocketMissing { path: target() },
            Msg::NotListening { path: target() },
            Msg::ConnectFailed {
                target: target(),
                error: "Permission denied (os error 13)".into(),
            },
            Msg::ClosedWithoutAnswer { target: target() },
            Msg::StreamInterrupted {
                target: target(),
                reason: "connection reset".into(),
            },
            Msg::ApiVersionMismatch {
                target: target(),
                found: Some("1".into()),
            },
            Msg::ApiVersionMismatch {
                target: target(),
                found: None,
            },
            Msg::UnreadableResponse {
                detail: "andromedad answered with something that is not JSON".into(),
            },
            Msg::InvalidRequest {
                detail: "the path must start with /v2/".into(),
            },
        ];
        for step in [
            Step::Connect,
            Step::Configure,
            Step::Send,
            Step::Read,
            Step::ReceiveWhole,
            Step::Resolve,
            Step::Other("tunnel to"),
        ] {
            samples.push(Msg::TimedOut {
                target: target(),
                step,
            });
            samples.push(Msg::TransportFailed {
                target: target(),
                step,
                error: "Broken pipe (os error 32)".into(),
            });
        }
        samples.extend(Code::ALL.into_iter().map(|code| Msg::Code { code }));
        samples.extend(keys_samples().into_iter().map(Msg::Keys));
        samples.extend(gen_samples().into_iter().map(Msg::Gen));
        samples.extend(change_samples().into_iter().map(Msg::Change));
        samples.extend(
            [
                SessionMsg::Head {
                    id: "7c3e0000-0000-4000-8000-000000000000".into(),
                    state: "open".into(),
                    created_by: Some("harness".into()),
                    origin: Some("interactive".into()),
                    mode: Some("auto".into()),
                },
                SessionMsg::Head {
                    id: "7c3e0000".into(),
                    state: "corrupt".into(),
                    created_by: None,
                    origin: None,
                    mode: None,
                },
                SessionMsg::Times {
                    created: "2026-12-03T15:04:05Z".into(),
                    expires: Some("2026-12-04T03:04:05Z".into()),
                    client_ref: Some("lisa:sess_8f2a".into()),
                },
                SessionMsg::Times {
                    created: "2026-12-03T15:04:05Z".into(),
                    expires: None,
                    client_ref: None,
                },
                SessionMsg::Lineage {
                    parent: Some("7c3e0000".into()),
                    children: Some("9d210000, 9d220000".into()),
                    predecessor: Some(String::new()),
                    successor: None,
                },
                SessionMsg::Lineage {
                    parent: Some(String::new()),
                    children: Some(String::new()),
                    predecessor: Some(String::new()),
                    successor: Some(String::new()),
                },
                SessionMsg::Envelope {
                    current: Some(true),
                },
                SessionMsg::Envelope {
                    current: Some(false),
                },
                SessionMsg::Envelope { current: None },
                SessionMsg::Taint {
                    sources: Some("web https://example.com".into()),
                    dropped: Some(0),
                },
                SessionMsg::Taint {
                    sources: Some("web https://example.com".into()),
                    dropped: Some(3),
                },
                SessionMsg::Taint {
                    sources: Some(String::new()),
                    dropped: Some(0),
                },
                SessionMsg::Taint {
                    sources: None,
                    dropped: None,
                },
                SessionMsg::Usage {
                    line: "uses 3/20000 · requests 12/5000".into(),
                },
                SessionMsg::Closed {
                    at: "2026-12-03T16:00:00Z".into(),
                    by: "operator".into(),
                    reason: "operator".into(),
                    message: Some("done".into()),
                },
                SessionMsg::Closed {
                    at: "2026-12-03T16:00:00Z".into(),
                    by: "harness".into(),
                    reason: "harness".into(),
                    message: None,
                },
                SessionMsg::Calls {
                    shown: 2,
                    total: Some(14),
                },
                SessionMsg::Calls {
                    shown: 1,
                    total: None,
                },
                SessionMsg::Call {
                    at: "2026-12-03T15:21:07Z".into(),
                    tool: "bash".into(),
                    effect: "allow".into(),
                    outcome: Some("succeeded".into()),
                    call: "7979a783".into(),
                    risk: Some("high".into()),
                    approval: Some("ap_01J".into()),
                },
                SessionMsg::Call {
                    at: "2026-12-03T15:21:07Z".into(),
                    tool: "web_fetch".into(),
                    effect: "ask".into(),
                    outcome: None,
                    call: "8a8b0000".into(),
                    risk: None,
                    approval: None,
                },
                SessionMsg::ClosedNow {
                    id: "7c3e0000".into(),
                    cascade: 2,
                    again: Some(false),
                    at: None,
                    by: None,
                    reason: None,
                },
                SessionMsg::ClosedNow {
                    id: "7c3e0000".into(),
                    cascade: 1,
                    again: Some(false),
                    at: None,
                    by: None,
                    reason: None,
                },
                SessionMsg::ClosedNow {
                    id: "7c3e0000".into(),
                    cascade: 0,
                    again: Some(true),
                    at: Some("2026-12-03T16:00:00Z".into()),
                    by: Some("operator".into()),
                    reason: Some("operator".into()),
                },
                SessionMsg::ClosedNow {
                    id: "7c3e0000".into(),
                    cascade: 0,
                    again: None,
                    at: None,
                    by: None,
                    reason: None,
                },
                SessionMsg::MessageTooLong,
                SessionMsg::NoSession,
                SessionMsg::ListHeader,
                SessionMsg::NoneOpen,
                SessionMsg::NoSessionList,
                SessionMsg::TaintCell {
                    tainted: Some(true),
                },
                SessionMsg::TaintCell {
                    tainted: Some(false),
                },
                SessionMsg::TaintCell { tainted: None },
            ]
            .into_iter()
            .map(Msg::Session),
        );
        samples.extend(
            [
                OpsMsg::ServicesHeader,
                OpsMsg::ServicesFooter {
                    count: 1,
                    components: "gateway ready · spawner ready · scheduler ready".into(),
                },
                OpsMsg::Restarting {
                    service: "lisa".into(),
                    state: "starting".into(),
                },
                OpsMsg::StopOn {
                    since: Some("2026-12-03 15:04 UTC".into()),
                    by: Some("operator".into()),
                },
                OpsMsg::StopOn {
                    since: None,
                    by: None,
                },
                OpsMsg::StopEffects,
                OpsMsg::ReasonDropped { too_long: true },
                OpsMsg::ReasonDropped { too_long: false },
                OpsMsg::NotStopped,
                OpsMsg::ResumePrompt {
                    code: "K7Q2".into(),
                },
                OpsMsg::ResumeCancelled,
                OpsMsg::ResumeNeedsYes,
                OpsMsg::Resumed,
                OpsMsg::StopIncomplete {
                    since: Some("2026-12-03 15:02 UTC".into()),
                    by: Some("operator".into()),
                    failures: vec!["kill_agents: 2 processes did not end".into()],
                    detail: Some("the stop is on, but not every step finished".into()),
                },
                OpsMsg::StopIncomplete {
                    since: None,
                    by: None,
                    failures: Vec::new(),
                    detail: None,
                },
                OpsMsg::StopNotOn {
                    detail: Some("the state volume cannot be written".into()),
                },
                OpsMsg::StopNotOn { detail: None },
                OpsMsg::StillStopped {
                    since: Some("2026-12-03 15:02 UTC".into()),
                    by: Some("operator".into()),
                    detail: Some("the state volume cannot be written".into()),
                },
                OpsMsg::StillStopped {
                    since: None,
                    by: None,
                    detail: None,
                },
                OpsMsg::ResumeIncomplete {
                    detail: "the lisa service did not start within 30 s".into(),
                },
                OpsMsg::BadService,
            ]
            .into_iter()
            .map(Msg::Ops),
        );
        samples.extend(
            [
                ApprovalsMsg::BadId,
                ApprovalsMsg::NoSuchItem,
                ApprovalsMsg::Ambiguous { count: 2 },
                ApprovalsMsg::NoneListed {
                    state: "pending".into(),
                },
                ApprovalsMsg::ListHeader,
                ApprovalsMsg::Yes,
                ApprovalsMsg::No,
                ApprovalsMsg::ListFooter { pending: 2 },
                ApprovalsMsg::ListFooter { pending: 0 },
                ApprovalsMsg::WatchHeader {
                    at: "15:13:30 UTC".into(),
                },
                ApprovalsMsg::Title {
                    id: "0b6f2c1e-8d0a-4c57-9d1b-0f4f6a3c2e11".into(),
                    state: "pending".into(),
                    left: Some("08:41".into()),
                },
                ApprovalsMsg::Title {
                    id: "0b6f2c1e-8d0a-4c57-9d1b-0f4f6a3c2e11".into(),
                    state: "approved".into(),
                    left: None,
                },
                ApprovalsMsg::Facts {
                    kind: "call".into(),
                    risk: "L3".into(),
                    session: Some("7979a783".into()),
                    origin: Some("interactive".into()),
                    generation: Some(17),
                },
                ApprovalsMsg::Facts {
                    kind: "change".into(),
                    risk: "L2".into(),
                    session: None,
                    origin: None,
                    generation: None,
                },
                ApprovalsMsg::Tainted {
                    sources: vec!["web https://example.com/post (15:01:12Z)".into()],
                    dropped: 0,
                },
                ApprovalsMsg::Tainted {
                    sources: vec![],
                    dropped: 0,
                },
                ApprovalsMsg::Tainted {
                    sources: vec!["web https://example.com/post (15:01:12Z)".into()],
                    dropped: 3,
                },
                ApprovalsMsg::Untrusted {
                    text: "git push origin main".into(),
                },
                ApprovalsMsg::OperationsTitle,
                ApprovalsMsg::ActionsTitle,
                ApprovalsMsg::Reasons {
                    reasons: vec![
                        "needs_confirmation: github.com:443 is not on the allowlist".into(),
                    ],
                },
                ApprovalsMsg::Scopes {
                    scopes: vec!["once".into(), "session".into()],
                },
                ApprovalsMsg::Tool {
                    name: "bash".into(),
                },
                ApprovalsMsg::SessionGrants {
                    grants: vec![
                        "{\"host\":{\"host\":\"github.com\",\"match\":\"exact\"},\"port\":443,\"type\":\"network\"}"
                            .into(),
                    ],
                },
                ApprovalsMsg::ConfirmsForSession,
                ApprovalsMsg::ConfirmsForSessionKey {
                    key: "program /usr/bin/git (rule mode_ask_mutating)".into(),
                },
                ApprovalsMsg::ConfirmsForSessionUnknown,
                ApprovalsMsg::Binds {
                    text: "{\"call\":\"7979a783-3202-4c37-81e0-5504bb5f6051\",\"generation\":17}".into(),
                },
                ApprovalsMsg::Digest {
                    short: "9f2c41d7a0e35b1c…b7e1".into(),
                },
                ApprovalsMsg::AskStats {
                    asked: 3,
                    denied: 1,
                    minutes: 60,
                },
                ApprovalsMsg::NotPending {
                    state: "expired".into(),
                },
                ApprovalsMsg::NotThisDigest,
                ApprovalsMsg::DigestDiffers,
                ApprovalsMsg::CannotVerify {
                    kind: "some_future_kind".into(),
                },
                ApprovalsMsg::ChangeDiffers {
                    what: "preview.files: andromeda:tools/repo_digest/tool.toml".into(),
                },
                ApprovalsMsg::ChangeCut {
                    files: vec![
                        "andromeda:tools/repo_digest/repo-digest".into(),
                        "lisa:skills/digest/SKILL.md".into(),
                    ],
                },
                ApprovalsMsg::ChangeNotAwaiting {
                    state: "withdrawn".into(),
                },
                ApprovalsMsg::Approved {
                    scope: "once".into(),
                    seq: Some(48231),
                },
                ApprovalsMsg::Approved {
                    scope: "session".into(),
                    seq: None,
                },
                ApprovalsMsg::Denied { seq: Some(48232) },
                ApprovalsMsg::Denied { seq: None },
                ApprovalsMsg::Withdrawn {
                    id: "a1b2c3d4".into(),
                },
                ApprovalsMsg::Replaced,
                ApprovalsMsg::AgentSurface {
                    evidence: "controlling tty /dev/pts/3 owned by agent".into(),
                },
                ApprovalsMsg::AgentSurfaceNoNewPrivs {
                    evidence: "process 4242 runs with no_new_privs, as every spawn of the \
                               privileged helper does"
                        .into(),
                },
                ApprovalsMsg::NeedsDigest,
                ApprovalsMsg::HarnessContext,
                ApprovalsMsg::ScopeNotOffered {
                    offered: vec!["once".into()],
                },
                ApprovalsMsg::CodePrompt {
                    code: "K7Q2".into(),
                    tainted: true,
                },
                ApprovalsMsg::CodePrompt {
                    code: "K7Q2".into(),
                    tainted: false,
                },
                ApprovalsMsg::Cancelled,
                ApprovalsMsg::ReasonTooLong,
                ApprovalsMsg::DenyPrompt,
            ]
            .into_iter()
            .map(Msg::Approvals),
        );
        samples.extend(
            [
                AuditMsg::NoRecords,
                AuditMsg::More {
                    after_seq: Some(48236),
                    before_seq: None,
                },
                AuditMsg::More {
                    after_seq: None,
                    before_seq: Some(48_236),
                },
                AuditMsg::More {
                    after_seq: None,
                    before_seq: None,
                },
                AuditMsg::ScanLimitHit,
                AuditMsg::Reconnecting { seconds: 5 },
                AuditMsg::VerifyRecords {
                    records: 48_239,
                    first_seq: Some(1),
                    last_seq: Some(48_239),
                    anchored: false,
                    confirmed_by: None,
                },
                AuditMsg::VerifyRecords {
                    records: 3,
                    first_seq: Some(1001),
                    last_seq: Some(1003),
                    anchored: true,
                    confirmed_by: Some(1002),
                },
                AuditMsg::VerifyRecords {
                    records: 3,
                    first_seq: Some(1001),
                    last_seq: Some(1003),
                    anchored: true,
                    confirmed_by: None,
                },
                AuditMsg::VerifyRecords {
                    records: 0,
                    first_seq: None,
                    last_seq: None,
                    anchored: false,
                    confirmed_by: None,
                },
                AuditMsg::VerifyChecks {
                    seq_continuous: Some(true),
                    chain_intact: Some(true),
                    tail: Some(true),
                },
                AuditMsg::VerifyChecks {
                    seq_continuous: Some(false),
                    chain_intact: Some(false),
                    tail: None,
                },
                AuditMsg::VerifyChecks {
                    seq_continuous: Some(true),
                    chain_intact: Some(true),
                    tail: Some(false),
                },
                AuditMsg::VerifyChecks {
                    seq_continuous: None,
                    chain_intact: None,
                    tail: None,
                },
                AuditMsg::VerifyProblem {
                    problem: ChainProblem::Incomplete,
                    seq: None,
                    line: None,
                    expected: None,
                    actual: None,
                },
                AuditMsg::VerifyMore { count: 12 },
                AuditMsg::TimeWentBack { count: 2 },
                AuditMsg::UnknownKinds { count: 1 },
                AuditMsg::VerifyTail {
                    seq: 48_239,
                    hash: "4e0a5c2e9b1d7f3a8c6e0b2d4f6a8c0e2b4d6f8a0c2e4b6d8f0a2c4e6b8d0f2a".into(),
                },
                AuditMsg::VerifyPassed,
                AuditMsg::VerifyNothing,
                AuditMsg::QuarantineHint {
                    after_seq: Some(40_000),
                    resume_seq: Some(40_100),
                    first_from: None,
                },
                AuditMsg::QuarantineHint {
                    after_seq: Some(40_000),
                    resume_seq: Some(40_100),
                    first_from: Some(1_002),
                },
                AuditMsg::QuarantineHint {
                    after_seq: None,
                    resume_seq: None,
                    first_from: None,
                },
                AuditMsg::TailMoving,
                AuditMsg::VerifyFailed { problems: 1 },
                AuditMsg::TailUnknown,
                AuditMsg::FromAfterTo,
                AuditMsg::FileUnreadable {
                    error: "No such file or directory (os error 2)".into(),
                },
                AuditMsg::ExportedRecords {
                    records: 48_239,
                    first_seq: Some(1),
                    last_seq: Some(48_239),
                    path: "/safe/place.ndjson".into(),
                },
                AuditMsg::ExportedRecords {
                    records: 0,
                    first_seq: None,
                    last_seq: None,
                    path: "/safe/place.ndjson".into(),
                },
                AuditMsg::ExportedBytes {
                    bytes: 1_048_576,
                    path: "/safe/place.csv".into(),
                },
                AuditMsg::ExportSelection,
                AuditMsg::ExportExists {
                    path: "/safe/place.ndjson".into(),
                },
                AuditMsg::ExportWriteFailed {
                    error: "No space left on device (os error 28)".into(),
                },
                AuditMsg::ExportIncomplete {
                    problem: ChainProblem::EndMismatch,
                },
                AuditMsg::PartialRemoved,
                AuditMsg::ExportToTerminal,
            ]
            .into_iter()
            .map(Msg::Audit),
        );
        samples.extend(ChainProblem::ALL.into_iter().map(|problem| {
            Msg::Audit(AuditMsg::VerifyProblem {
                problem,
                seq: Some(31_877),
                line: Some(31_878),
                expected: Some("4e0a5c2e9b1d…".into()),
                actual: Some("77c2d1f0a3b5…".into()),
            })
        }));
        let mut views = vec![
            ViewMsg::UsagePerSessionUnrecorded,
            ViewMsg::CostUnknown { unpriced: 14 },
            ViewMsg::CostAtLeast {
                cost: "$3.12".into(),
                unpriced: Some(14),
            },
            ViewMsg::CostAtLeast {
                cost: "$3.12".into(),
                unpriced: None,
            },
            ViewMsg::UsageHeader {
                since: "2026-12-03 00:00 UTC".into(),
                attribution: "unattributed".into(),
                pricing: false,
            },
            ViewMsg::UsageHeader {
                since: "2026-12-03 00:00 UTC".into(),
                attribution: "session".into(),
                pricing: true,
            },
            ViewMsg::UsageHeader {
                since: "2026-12-03 00:00 UTC".into(),
                attribution: "per_hook".into(),
                pricing: false,
            },
            ViewMsg::BudgetsHeader,
            ViewMsg::BudgetToday,
            ViewMsg::BudgetMonth,
            ViewMsg::BudgetUnattributedToday,
            ViewMsg::BudgetOriginToday {
                origin: "heartbeat".into(),
            },
            ViewMsg::BudgetSession {
                id: "7979a783".into(),
            },
            ViewMsg::BudgetOther {
                scope: "run".into(),
                key: "r1".into(),
            },
            ViewMsg::Exhausted {
                dimension: "tokens_out".into(),
            },
            ViewMsg::Total,
            ViewMsg::NoRows,
            ViewMsg::Resets {
                list: "today 2026-12-04 00:00 UTC".into(),
            },
            ViewMsg::HarnessHeader,
            ViewMsg::NoComponent {
                name: "tool".into(),
                known: "tools, skills".into(),
            },
            ViewMsg::Generation { generation: 17 },
        ];
        for by in ["provider", "model", "session", "day", "week"] {
            views.push(ViewMsg::RowsTitle { by: by.into() });
            views.push(ViewMsg::RowsHeader { by: by.into() });
        }
        samples.extend(views.into_iter().map(Msg::View));
        samples.extend(
            vec![
                ChatMsg::Ready {
                    address: "127.0.0.1:5757".into(),
                },
                ChatMsg::Forward,
                ChatMsg::Browse,
                ChatMsg::Exposure,
                ChatMsg::Approvals,
                ChatMsg::PipeTerminal,
                ChatMsg::NotReady {
                    state: "backoff".into(),
                    detail: Some("exited with 1; next start in 4 s".into()),
                },
                ChatMsg::NotReady {
                    state: "starting".into(),
                    detail: None,
                },
                ChatMsg::NotLisa {
                    address: "127.0.0.1:5757".into(),
                },
                ChatMsg::ConnectFailed {
                    address: "127.0.0.1:5757".into(),
                    error: "Connection refused (os error 111)".into(),
                },
                ChatMsg::Broken {
                    error: "Connection reset by peer (os error 104)".into(),
                },
            ]
            .into_iter()
            .map(Msg::Chat),
        );
        samples.extend(exec_samples().into_iter().map(Msg::Exec));
        samples.extend(doctor_samples().into_iter().map(Msg::Doctor));
        samples.extend(
            vec![
                ConsoleMsg::NotOperator {
                    principal: "viewer".into(),
                },
                ConsoleMsg::NotTerminal,
                ConsoleMsg::DumbTerminal,
                ConsoleMsg::AgentEnvironment {
                    evidence: "ANDROMEDA_SESSION is set".into(),
                },
                ConsoleMsg::TopBar {
                    operator: "alice".into(),
                    generation: Some(17),
                    posture: Some("disposable/full/enforced".into()),
                    state: ConsoleState::Running,
                    time: "15:21:44Z".into(),
                },
                ConsoleMsg::TopBar {
                    operator: "alice".into(),
                    generation: None,
                    posture: None,
                    state: ConsoleState::Stopped,
                    time: "15:21:44Z".into(),
                },
                ConsoleMsg::TopBar {
                    operator: "alice".into(),
                    generation: None,
                    posture: None,
                    state: ConsoleState::Lost,
                    time: "15:21:44Z".into(),
                },
                ConsoleMsg::Tabs {
                    pending: Some(2),
                    active: 1,
                },
                ConsoleMsg::Tabs {
                    pending: None,
                    active: 3,
                },
                ConsoleMsg::ListHeader,
                ConsoleMsg::ListRow {
                    id: "0b6f2c1e".into(),
                    kind: "call".into(),
                    risk: "L3".into(),
                    tainted: true,
                    left: Some("08:41".into()),
                    session: "7979a783".into(),
                    summary: "git push origin main".into(),
                },
                ConsoleMsg::ListRow {
                    id: "5d21aa07".into(),
                    kind: "change".into(),
                    risk: "L3".into(),
                    tainted: false,
                    left: None,
                    session: "-".into(),
                    summary: "repo_digest".into(),
                },
                ConsoleMsg::ListEmpty,
                ConsoleMsg::ListNotServed,
                ConsoleMsg::ListFilter {
                    filter: "git".into(),
                    shown: 1,
                    total: 2,
                },
                ConsoleMsg::ListKeys,
                ConsoleMsg::HandledTitle,
                ConsoleMsg::HandledRow {
                    id: "a41c9f03".into(),
                    kind: "call".into(),
                    risk: "L3".into(),
                    state: "denied".into(),
                    session: "7979a783".into(),
                    summary: "curl -X POST https://hooks.example.net/".into(),
                },
                ConsoleMsg::HandledRow {
                    id: "c0ffee00".into(),
                    kind: "change".into(),
                    risk: "L2".into(),
                    state: "expired".into(),
                    session: "-".into(),
                    summary: "repo_digest".into(),
                },
                ConsoleMsg::HandledNone,
                ConsoleMsg::FileHeader {
                    name: "andromeda:tools/repo_digest/tool.toml".into(),
                    op: "put".into(),
                    mode: "0644".into(),
                },
                ConsoleMsg::FileBinary {
                    size: Some(20480),
                    sha256: "77ab".into(),
                },
                ConsoleMsg::FileBinary {
                    size: None,
                    sha256: String::new(),
                },
                ConsoleMsg::FileTruncated,
                ConsoleMsg::DetailEnd,
                ConsoleMsg::DetailMore {
                    from: 1,
                    to: 9,
                    total: 31,
                },
                ConsoleMsg::DetailKeys {
                    can_approve: true,
                    files: false,
                    session: true,
                },
                ConsoleMsg::DetailKeys {
                    can_approve: false,
                    files: true,
                    session: false,
                },
                ConsoleMsg::ApprovePrompt {
                    scope: "once".into(),
                    code: "KQTW".into(),
                    typed: "KQ".into(),
                    tainted: true,
                },
                ConsoleMsg::DenyPrompt,
                ConsoleMsg::ChangeBase {
                    proposer: "\"harness\"".into(),
                    base_generation: "17".into(),
                },
                ConsoleMsg::ChangeClassification {
                    text: r#"{"direction":"neutral","executable":true,"ring":"ring2"}"#.into(),
                },
                ConsoleMsg::ChangeEffects {
                    text: r#"{"restarts":["lisa"]}"#.into(),
                },
                ConsoleMsg::ChangeWarning {
                    text: r#"{"code":"secret_missing","severity":"warning"}"#.into(),
                },
                ConsoleMsg::DiffsByDaemon,
                ConsoleMsg::PasteCancelled,
                ConsoleMsg::NoCode,
                ConsoleMsg::MesgFailed {
                    error: "Operation not permitted (os error 1)".into(),
                },
                ConsoleMsg::DenyMarkedPrompt { count: 3 },
                ConsoleMsg::FilterPrompt {
                    typed: "git".into(),
                },
                ConsoleMsg::Approved {
                    scope: "session".into(),
                    seq: Some(48231),
                },
                ConsoleMsg::Denied { seq: None },
                ConsoleMsg::BatchDenied {
                    denied: 2,
                    refused: 1,
                },
                ConsoleMsg::NothingMarked,
                ConsoleMsg::ReadToTheEnd,
                ConsoleMsg::ScopeNotOffered {
                    scope: "session".into(),
                },
                ConsoleMsg::Refused {
                    reason: "the item is no longer pending (approved)".into(),
                },
                ConsoleMsg::Help,
                ConsoleMsg::NotServedRoute {
                    route: "/v2/usage".into(),
                },
                ConsoleMsg::Loading,
                ConsoleMsg::RefreshKeys,
                ConsoleMsg::TasksHeader,
                ConsoleMsg::TaskRow {
                    id: "4c1d9e20".into(),
                    state: "running".into(),
                    revision: "7".into(),
                    actions: "3".into(),
                    events: "12".into(),
                    updated: "15:20Z".into(),
                    intent: "Inspect /workspace/repo".into(),
                },
                ConsoleMsg::TasksEmpty,
                ConsoleMsg::TasksKeys,
                ConsoleMsg::AuditHeader {
                    follow: true,
                    filter: Some("call.".into()),
                },
                ConsoleMsg::AuditHeader {
                    follow: false,
                    filter: None,
                },
                ConsoleMsg::AuditRow {
                    seq: "48236".into(),
                    ts: "15:21:07Z".into(),
                    principal: "harness".into(),
                    kind: "call.authorized".into(),
                    session: "7979a783".into(),
                    summary: "execute: cargo test → allow".into(),
                },
                ConsoleMsg::AuditEmpty,
                ConsoleMsg::AuditKeys,
                ConsoleMsg::BudgetHeader,
                ConsoleMsg::BudgetScope {
                    scope: "day".into(),
                    key: "2026-12-03".into(),
                },
                ConsoleMsg::BudgetScope {
                    scope: "month".into(),
                    key: "2026-12".into(),
                },
                ConsoleMsg::BudgetScope {
                    scope: "session".into(),
                    key: "7979a783".into(),
                },
                ConsoleMsg::BudgetScope {
                    scope: "source".into(),
                    key: "heartbeat".into(),
                },
                ConsoleMsg::BudgetRow {
                    scope: "Today".into(),
                    requests: "212/2k".into(),
                    tokens_in: "1.84M/10M ██░░░░░░".into(),
                    tokens_out: "96k/1M █░░░░░░░".into(),
                    cost: "$3.12".into(),
                    exhausted: None,
                },
                ConsoleMsg::BudgetRow {
                    scope: "Session 7979a783".into(),
                    requests: "200/200".into(),
                    tokens_in: "402k".into(),
                    tokens_out: "18k".into(),
                    cost: "—".into(),
                    exhausted: Some("requests".into()),
                },
                ConsoleMsg::BudgetProviders {
                    text: "anthropic 198 · openrouter 14 (failed 14)".into(),
                },
                ConsoleMsg::BudgetNone,
                ConsoleMsg::GenerationsHeader,
                ConsoleMsg::GenerationRow {
                    generation: "17".into(),
                    current: true,
                    good: false,
                    pinned: false,
                    review: true,
                    time: "12-03 15:20".into(),
                    source: "change 5d21aa07 (harness)".into(),
                    title: "repo_digest".into(),
                },
                ConsoleMsg::GenerationRow {
                    generation: "16".into(),
                    current: false,
                    good: true,
                    pinned: true,
                    review: false,
                    time: "12-03 11:02".into(),
                    source: "change 91c04e2b (operator)".into(),
                    title: "routes".into(),
                },
                ConsoleMsg::GenerationsEmpty,
                ConsoleMsg::GenerationsKeys,
                ConsoleMsg::ServicesHeader,
                ConsoleMsg::ServiceRow {
                    name: "lisa".into(),
                    account: "harness".into(),
                    state: "ready".into(),
                    pid: "412".into(),
                    uptime: "2h13m".into(),
                    restarts: "0".into(),
                    memory: "212 MiB".into(),
                },
                ConsoleMsg::ServicesInternal {
                    text: "gateway ready · spawner ready".into(),
                },
                ConsoleMsg::ServicesEmpty,
                ConsoleMsg::ServicesKeys,
                ConsoleMsg::StopState {
                    stopped: false,
                    since: None,
                    by: None,
                },
                ConsoleMsg::StopState {
                    stopped: true,
                    since: Some("15:02Z".into()),
                    by: Some("operator".into()),
                },
                ConsoleMsg::StopWill,
                ConsoleMsg::StopWont,
                ConsoleMsg::StopKeys { stopped: false },
                ConsoleMsg::StopKeys { stopped: true },
                ConsoleMsg::OverlayKeys,
                ConsoleMsg::DiffNone,
                ConsoleMsg::CancelPrompt {
                    id: "4c1d9e20".into(),
                    to: "cancelling".into(),
                },
                ConsoleMsg::CannotCancel {
                    state: "succeeded".into(),
                },
                ConsoleMsg::RollbackPrompt {
                    generation: 15,
                    code: "KQTW".into(),
                    typed: "K".into(),
                },
                ConsoleMsg::PinPrompt {
                    generation: 16,
                    pin: true,
                },
                ConsoleMsg::PinPrompt {
                    generation: 16,
                    pin: false,
                },
                ConsoleMsg::MarkGoodPrompt { generation: 17 },
                ConsoleMsg::RestartPrompt {
                    service: "lisa".into(),
                    code: "KQTW".into(),
                    typed: String::new(),
                },
                ConsoleMsg::StopPrompt,
                ConsoleMsg::ResumePrompt {
                    code: "KQTW".into(),
                    typed: "KQT".into(),
                },
                ConsoleMsg::AuditFilterPrompt {
                    typed: "approval.".into(),
                },
                ConsoleMsg::TaskMoved {
                    id: "4c1d9e20".into(),
                    to: "cancelling".into(),
                },
                ConsoleMsg::RolledBack { generation: 15 },
                ConsoleMsg::PinDone {
                    generation: 16,
                    pin: true,
                },
                ConsoleMsg::PinDone {
                    generation: 16,
                    pin: false,
                },
                ConsoleMsg::MarkedGood { generation: 17 },
                ConsoleMsg::Restarting {
                    service: "lisa".into(),
                },
                ConsoleMsg::StoppedNow,
                ConsoleMsg::ResumedNow,
                ConsoleMsg::AlreadyStopped,
                ConsoleMsg::NotStopped,
                ConsoleMsg::LogsLater,
                ConsoleMsg::StopUnknown,
                ConsoleMsg::ScreenRefused {
                    status: 503,
                    code: "storage_unavailable".into(),
                },
                ConsoleMsg::TasksUnreadable { count: 2 },
                ConsoleMsg::NotConfirmed,
            ]
            .into_iter()
            .map(Msg::Console),
        );
        samples.extend(rescue_samples().into_iter().map(Msg::Rescue));
        samples.extend(state_samples().into_iter().map(Msg::State));
        samples
    }

    /// The state variant's name, for the coverage test.
    fn state_variant(message: &StateMsg) -> &'static str {
        match message {
            StateMsg::NeedsRoot => "NeedsRoot",
            StateMsg::Held { .. } => "Held",
            StateMsg::NeverStarted { .. } => "NeverStarted",
            StateMsg::Locked { .. } => "Locked",
            StateMsg::OutputExists { .. } => "OutputExists",
            StateMsg::OutputInVolume { .. } => "OutputInVolume",
            StateMsg::StdoutJson => "StdoutJson",
            StateMsg::StdoutTerminal => "StdoutTerminal",
            StateMsg::ArchiveMissing { .. } => "ArchiveMissing",
            StateMsg::Exported { .. } => "Exported",
            StateMsg::LeftOut { .. } => "LeftOut",
            StateMsg::Excluded { .. } => "Excluded",
            StateMsg::Written { .. } => "Written",
            StateMsg::WrittenStdout { .. } => "WrittenStdout",
            StateMsg::Posture { .. } => "Posture",
            StateMsg::WorkspaceNotice => "WorkspaceNotice",
            StateMsg::Unaudited { .. } => "Unaudited",
            StateMsg::AuditRefused { .. } => "AuditRefused",
            StateMsg::Refused { .. } => "Refused",
            StateMsg::Unfinished { .. } => "Unfinished",
            StateMsg::Verify { .. } => "Verify",
            StateMsg::Version { .. } => "Version",
            StateMsg::Target { .. } => "Target",
            StateMsg::Pending { .. } => "Pending",
            StateMsg::Io { .. } => "Io",
            StateMsg::Resumed { .. } => "Resumed",
            StateMsg::Verified { .. } => "Verified",
            StateMsg::Replaces { .. } => "Replaces",
            StateMsg::Prompt => "Prompt",
            StateMsg::NeedsYes => "NeedsYes",
            StateMsg::NeedsYesStdin => "NeedsYesStdin",
            StateMsg::Cancelled => "Cancelled",
            StateMsg::Imported { .. } => "Imported",
            StateMsg::AuditArchive { .. } => "AuditArchive",
            StateMsg::ReenterKeys { .. } => "ReenterKeys",
            StateMsg::NewSigningKey => "NewSigningKey",
            StateMsg::LisaInUse { .. } => "LisaInUse",
            StateMsg::UnknownGroup { .. } => "UnknownGroup",
            StateMsg::CallTtl { .. } => "CallTtl",
            StateMsg::NothingToResume => "NothingToResume",
            StateMsg::FinishedEarlier { .. } => "FinishedEarlier",
            StateMsg::ResumeFirst { .. } => "ResumeFirst",
        }
    }

    const STATE_NAMES: &[&str] = &[
        "NeedsRoot",
        "Held",
        "NeverStarted",
        "Locked",
        "OutputExists",
        "OutputInVolume",
        "StdoutJson",
        "StdoutTerminal",
        "ArchiveMissing",
        "Exported",
        "LeftOut",
        "Excluded",
        "Written",
        "WrittenStdout",
        "Posture",
        "WorkspaceNotice",
        "Unaudited",
        "AuditRefused",
        "Refused",
        "Unfinished",
        "Verify",
        "Version",
        "Target",
        "Pending",
        "Io",
        "Resumed",
        "Verified",
        "Replaces",
        "Prompt",
        "NeedsYes",
        "NeedsYesStdin",
        "Cancelled",
        "Imported",
        "AuditArchive",
        "ReenterKeys",
        "NewSigningKey",
        "LisaInUse",
        "UnknownGroup",
        "CallTtl",
        "NothingToResume",
        "FinishedEarlier",
        "ResumeFirst",
    ];

    #[allow(clippy::too_many_lines, reason = "one sample per variant and branch")]
    fn state_samples() -> Vec<StateMsg> {
        let text = |s: &str| s.to_owned();
        vec![
            StateMsg::NeedsRoot,
            StateMsg::Held {
                pid: text("pid 812"),
            },
            StateMsg::NeverStarted {
                home: text("/tmp/t/home"),
            },
            StateMsg::Locked {
                home: text("/tmp/t/home"),
                created: false,
            },
            StateMsg::Locked {
                home: text("/tmp/t/home"),
                created: true,
            },
            StateMsg::OutputExists {
                path: text("/backup/a.tar"),
            },
            StateMsg::OutputInVolume {
                path: text("/tmp/t/home/a.tar"),
            },
            StateMsg::StdoutJson,
            StateMsg::StdoutTerminal,
            StateMsg::ArchiveMissing {
                path: text("/backup/a.tar"),
            },
            StateMsg::Exported {
                generations: 17,
                current: Some(17),
                audit: Some(48_240),
                sessions: false,
                workspace: false,
            },
            StateMsg::Exported {
                generations: 2,
                current: None,
                audit: None,
                sessions: true,
                workspace: true,
            },
            StateMsg::LeftOut { workspace: false },
            StateMsg::LeftOut { workspace: true },
            StateMsg::Excluded {
                counts: vec![
                    (text("lisa_secret_store"), 12),
                    (text("lisa_sessions"), 2),
                    (text("scratch"), 1),
                    (text("link"), 3),
                ],
            },
            StateMsg::Written {
                path: text("/backup/a.tar"),
                bytes: 88_213_504,
                sha256: text("4be19c"),
            },
            StateMsg::WrittenStdout {
                bytes: 1024,
                sha256: text("4be19c"),
            },
            StateMsg::Posture {
                posture: Some(text("disposable")),
            },
            StateMsg::Posture { posture: None },
            StateMsg::WorkspaceNotice,
            StateMsg::Unaudited {
                error: text("disk full"),
            },
            StateMsg::AuditRefused {
                error: text("disk full"),
            },
            StateMsg::Refused {
                error: text("lisa/x is a Symlink"),
            },
            StateMsg::Unfinished {
                error: text(
                    "the import is in place, but its leftovers in /tmp/t/home/.import-5e0c.done \
                     could not be removed (busy); clear the cause, then run `sudo andromeda state \
                     import --resume`",
                ),
            },
            StateMsg::Verify {
                error: text("the tree digest is 1; EXPORT.json says 2"),
            },
            StateMsg::Version {
                error: text("export format 2 (this release reads 1)"),
            },
            StateMsg::Target {
                error: text("the target volume has usage records"),
            },
            StateMsg::Pending {
                error: text("a volume migration is in progress"),
            },
            StateMsg::Io {
                error: text("No space left on device"),
            },
            StateMsg::Resumed {
                what: StateResumed::RolledBack,
                staging: text(".import-5e0c"),
            },
            StateMsg::Resumed {
                what: StateResumed::Finished,
                staging: text(".import-5e0c"),
            },
            StateMsg::Resumed {
                what: StateResumed::Cleaned,
                staging: text(".import-5e0c.done"),
            },
            StateMsg::Verified {
                export_id: text("5e0c"),
                created_at: text("2026-12-03T16:00:00Z"),
                // Below the workspace version, so never the crate's own:
                // the golden's version mask leaves it alone.
                version: text("0.1.9"),
                generations: 17,
                current: Some(17),
                audit: Some(48_240),
            },
            StateMsg::Replaces {
                never_started: false,
            },
            StateMsg::Replaces {
                never_started: true,
            },
            StateMsg::Prompt,
            StateMsg::NeedsYes,
            StateMsg::NeedsYesStdin,
            StateMsg::Cancelled,
            StateMsg::Imported { current: Some(17) },
            StateMsg::AuditArchive {
                path: text("kernel/audit/imported/5e0c"),
            },
            StateMsg::ReenterKeys {
                names: text("anthropic_api_key, openrouter_api_key"),
            },
            StateMsg::NewSigningKey,
            StateMsg::LisaInUse {
                classes: vec![
                    (text("devices"), 1),
                    (text("warden_store"), 4),
                    (text("warden_rules"), 1),
                    (text("memory"), 12),
                    (text("settings"), 1),
                    (text("plugins"), 2),
                ],
            },
            StateMsg::UnknownGroup {
                group: text("andromeda-ws"),
            },
            StateMsg::CallTtl {
                error: text("approvals.call_ttl_seconds must be within 60–3600, not 30"),
            },
            StateMsg::NothingToResume,
            StateMsg::FinishedEarlier {
                staging: text(".import-5e0c"),
            },
            StateMsg::ResumeFirst {
                staging: text("/tmp/t/home/.import-5e0c"),
            },
        ]
    }

    #[test]
    fn every_state_variant_has_a_sample() {
        let sampled: BTreeSet<&str> = state_samples().iter().map(state_variant).collect();
        assert_eq!(sampled, name_set(STATE_NAMES));
    }

    #[allow(clippy::too_many_lines)] // One literal per sample.
    fn change_samples() -> Vec<ChangeMsg> {
        vec![
            ChangeMsg::ListColumns,
            ChangeMsg::NoChanges,
            ChangeMsg::Head {
                id: "5d21aa07-0000-4000-8000-000000000000".into(),
                state: "awaiting_approval".into(),
                title: Some("新增 repo_digest 工具".into()),
            },
            ChangeMsg::Head {
                id: "5d21aa07".into(),
                state: "applied".into(),
                title: None,
            },
            ChangeMsg::Facts {
                base: Some(17),
                proposer: Some("harness".into()),
                tainted: Some(true),
                session: Some("ses_01J".into()),
            },
            ChangeMsg::Facts {
                base: None,
                proposer: None,
                tainted: Some(false),
                session: None,
            },
            ChangeMsg::Facts {
                base: Some(17),
                proposer: Some("operator".into()),
                tainted: None,
                session: None,
            },
            ChangeMsg::Rationale {
                text: "用户要求能快速了解陌生仓库".into(),
            },
            ChangeMsg::Classification {
                ring: "ring2".into(),
                direction: "neutral".into(),
                kinds: Some("tool".into()),
                executable: Some(true),
                egress: Some("api.github.com".into()),
                secrets: Some("github_token".into()),
                packages: Some("apt:ripgrep".into()),
            },
            ChangeMsg::Classification {
                ring: "ring1".into(),
                direction: "loosen".into(),
                kinds: Some("policy_rule".into()),
                executable: Some(false),
                egress: Some(String::new()),
                secrets: Some(String::new()),
                packages: Some(String::new()),
            },
            ChangeMsg::Classification {
                ring: "ring1".into(),
                direction: "tighten".into(),
                kinds: None,
                executable: None,
                egress: None,
                secrets: None,
                packages: None,
            },
            ChangeMsg::Classification {
                ring: "?".into(),
                direction: "sideways".into(),
                kinds: Some("policy_rule".into()),
                executable: Some(false),
                egress: Some(String::new()),
                secrets: Some(String::new()),
                packages: Some(String::new()),
            },
            ChangeMsg::NoClassification,
            ChangeMsg::Finding {
                severity: "warning".into(),
                code: "secret_missing".into(),
                path: Some("tools/x/tool.toml".into()),
                message: Some("the secret github_token is not stored yet".into()),
            },
            ChangeMsg::Finding {
                severity: "error".into(),
                code: "invalid_change".into(),
                path: None,
                message: None,
            },
            ChangeMsg::Decision {
                effect: "ask".into(),
                reasons: "executable_content: the change has executable content".into(),
            },
            ChangeMsg::Decision {
                effect: "allow".into(),
                reasons: String::new(),
            },
            ChangeMsg::Operation {
                op: "put".into(),
                domain: "andromeda".into(),
                path: "tools/repo_digest/repo-digest".into(),
                mode: Some("0755".into()),
            },
            ChangeMsg::Operation {
                op: "delete".into(),
                domain: "lisa".into(),
                path: "skills/old/SKILL.md".into(),
                mode: None,
            },
            ChangeMsg::Digest {
                digest: "0ca8cf69b131cb3fca8d8bd9b7a5aaa48da969e6ee5e752db2262e17c28bd27e".into(),
            },
            ChangeMsg::Outcome {
                generation: Some(18),
                failure: None,
            },
            ChangeMsg::Outcome {
                generation: None,
                failure: Some("verify_failed: lisa.health".into()),
            },
            ChangeMsg::Outcome {
                generation: None,
                failure: None,
            },
            ChangeMsg::Effects {
                restarts: Some("lisa".into()),
                egress: Some("api.github.com".into()),
                secrets: Some("github_token".into()),
                install: Some("ripgrep".into()),
                remove: Some(String::new()),
            },
            ChangeMsg::Effects {
                restarts: Some(String::new()),
                egress: Some(String::new()),
                secrets: Some(String::new()),
                install: Some(String::new()),
                remove: Some(String::new()),
            },
            ChangeMsg::Effects {
                restarts: None,
                egress: None,
                secrets: None,
                install: None,
                remove: None,
            },
            ChangeMsg::Confirmation {
                needed: Some(true),
                why: "executable_content: the change has executable content".into(),
            },
            ChangeMsg::Confirmation {
                needed: Some(false),
                why: String::new(),
            },
            ChangeMsg::Confirmation {
                needed: None,
                why: String::new(),
            },
            ChangeMsg::ApplyTitle,
            ChangeMsg::ApplyNeedsYes,
            ChangeMsg::ProposePlan {
                generation: 17,
                count: 3,
            },
            ChangeMsg::ProposePlan {
                generation: 17,
                count: 1,
            },
            ChangeMsg::ProposeNeedsYes,
            ChangeMsg::BadEntry,
            ChangeMsg::BadRationale,
            ChangeMsg::Withdrawn {
                id: "5d21aa07".into(),
            },
            ChangeMsg::Applied {
                id: "5d21aa07".into(),
                state: Some("applied".into()),
                generation: Some(18),
            },
            ChangeMsg::Applied {
                id: "5d21aa07".into(),
                state: None,
                generation: None,
            },
            ChangeMsg::NoDigest,
            ChangeMsg::NoCurrent,
            ChangeMsg::NoDomain,
            ChangeMsg::NothingChanged,
            ChangeMsg::TooManyOperations { count: 300 },
            ChangeMsg::TooLarge { bytes: 9_000_000 },
            ChangeMsg::FileTooLarge {
                path: "/tmp/new/andromeda/tools/x/big".into(),
            },
            ChangeMsg::NotAFile {
                path: "/tmp/new/lisa/skills/x/link".into(),
            },
            ChangeMsg::BadPath {
                path: "/tmp/new/andromeda/x".into(),
            },
            ChangeMsg::BadTitle,
            ChangeMsg::Unreadable {
                path: "/tmp/new/andromeda".into(),
                error: "Permission denied (os error 13)".into(),
            },
        ]
    }

    #[allow(clippy::too_many_lines)] // One literal per sample.
    fn gen_samples() -> Vec<GenMsg> {
        let mut samples = vec![
            GenMsg::ListColumns,
            GenMsg::Verified { ok: Some(true) },
            GenMsg::Verified { ok: Some(false) },
            GenMsg::Verified { ok: None },
            GenMsg::Marks {
                tainted: Some(true),
                pinned: true,
                good: true,
            },
            GenMsg::Marks {
                tainted: Some(false),
                pinned: false,
                good: false,
            },
            GenMsg::Marks {
                tainted: None,
                pinned: false,
                good: true,
            },
            GenMsg::NoGenerations,
            GenMsg::Unreadable { key: "files" },
            GenMsg::ShowTitle {
                generation: 17,
                title: Some("新增 repo_digest 工具".into()),
            },
            GenMsg::ShowTitle {
                generation: 1,
                title: None,
            },
            GenMsg::ShowFacts {
                parent: Some(16),
                created: "2026-12-03 15:20 UTC".into(),
                source: "change 5d21aa07 (harness)".into(),
                tainted: Some(true),
                good_since: None,
            },
            GenMsg::ShowFacts {
                parent: None,
                created: "2026-12-01 09:00 UTC".into(),
                source: "factory".into(),
                tainted: Some(false),
                good_since: Some("2026-12-01 09:05 UTC".into()),
            },
            GenMsg::ShowFacts {
                parent: Some(16),
                created: "2026-12-03 15:20 UTC".into(),
                source: "drift".into(),
                tainted: None,
                good_since: None,
            },
            GenMsg::Classification {
                ring: "ring2".into(),
                kinds: "tool".into(),
                executable: true,
                egress: "api.github.com".into(),
            },
            GenMsg::Classification {
                ring: "ring2".into(),
                kinds: String::new(),
                executable: false,
                egress: String::new(),
            },
            GenMsg::FactoryConflicts {
                paths: "policy/base.toml".into(),
            },
            GenMsg::Check {
                name: "lisa.health".into(),
                ok: true,
                ms: Some(212),
            },
            GenMsg::Check {
                name: "reload.policy".into(),
                ok: false,
                ms: None,
            },
            GenMsg::EntryColumns,
            GenMsg::File {
                domain: "andromeda".into(),
                path: "tools/repo_digest/tool.toml".into(),
                op: "put".into(),
            },
            GenMsg::DiffCut,
            GenMsg::Binary {
                size: Some(20480),
                sha256: Some("9f2c41d7a0e3".into()),
            },
            GenMsg::Binary {
                size: None,
                sha256: None,
            },
            GenMsg::BinaryDeleted,
            GenMsg::NoDifference { from: 15, to: 18 },
            GenMsg::NoCurrent,
            GenMsg::NoPrevious,
            GenMsg::NoGood,
            GenMsg::AlreadyCurrent { generation: 17 },
            GenMsg::RollbackPlan {
                from: 17,
                to: 15,
                files: 2,
            },
            GenMsg::RollbackPlan {
                from: 17,
                to: 15,
                files: 1,
            },
            GenMsg::RollbackPlan {
                from: 17,
                to: 15,
                files: 0,
            },
            GenMsg::PlanFile {
                domain: "andromeda".into(),
                path: "policy/base.toml".into(),
                op: "delete".into(),
            },
            GenMsg::RollbackPackages,
            GenMsg::RollbackTarget {
                generation: 15,
                tainted: Some(true),
                verified: Some(false),
            },
            GenMsg::RollbackTarget {
                generation: 15,
                tainted: Some(false),
                verified: Some(true),
            },
            GenMsg::RollbackTarget {
                generation: 15,
                tainted: None,
                verified: None,
            },
            GenMsg::RollbackUnassessed { from: 17, to: 15 },
            GenMsg::CurrentMoved { was: 17, now: 18 },
            GenMsg::Prompt,
            GenMsg::RollbackNeedsYes,
            GenMsg::Cancelled,
            GenMsg::RolledBack {
                generation: Some(18),
                to: 15,
                verified: Some(true),
            },
            GenMsg::RolledBack {
                generation: None,
                to: 15,
                verified: None,
            },
            GenMsg::RolledBack {
                generation: Some(18),
                to: 15,
                verified: Some(false),
            },
            GenMsg::Pinned { generation: 9 },
            GenMsg::Unpinned { generation: 9 },
            GenMsg::MarkGoodTarget {
                generation: 17,
                tainted: Some(true),
            },
            GenMsg::MarkGoodTarget {
                generation: 17,
                tainted: Some(false),
            },
            GenMsg::MarkGoodTarget {
                generation: 17,
                tainted: None,
            },
            GenMsg::MarkGoodNeedsYes,
            GenMsg::MarkedGood {
                generation: 17,
                good: None,
            },
            GenMsg::MarkedGood {
                generation: 12,
                good: Some(17),
            },
        ];
        samples.extend(
            [
                GenSource::Change {
                    change: "5d21aa07".into(),
                    proposer: Some("harness".into()),
                },
                GenSource::Change {
                    change: "91c04e2b".into(),
                    proposer: None,
                },
                GenSource::Rollback { to: Some(12) },
                GenSource::Rollback { to: None },
                GenSource::Factory,
                GenSource::Drift,
                GenSource::FactoryUpdate,
                GenSource::Other {
                    kind: Some("imported".into()),
                },
                GenSource::Other { kind: None },
            ]
            .map(GenMsg::Source),
        );
        samples
    }

    #[allow(clippy::too_many_lines)] // One literal per sample.
    fn keys_samples() -> Vec<KeysMsg> {
        let mut samples = vec![
            KeysMsg::OnCommandLine,
            KeysMsg::NeedsInput,
            KeysMsg::Prompt {
                provider: Some("Anthropic".into()),
            },
            KeysMsg::Prompt { provider: None },
            KeysMsg::Empty,
            KeysMsg::TooLong,
            KeysMsg::BadByte { position: 41 },
            KeysMsg::FileExposed,
            KeysMsg::FileUnreadable {
                error: "No such file or directory (os error 2)".into(),
            },
            KeysMsg::DeleteFile,
            KeysMsg::BadProvider,
            KeysMsg::BadName,
            KeysMsg::ProviderUnverified,
            KeysMsg::StdinIsTerminal,
            KeysMsg::ProviderNotRegistered {
                registered: vec!["anthropic".into(), "openai".into()],
            },
            KeysMsg::ProviderNotRegistered {
                registered: Vec::new(),
            },
            KeysMsg::ProvidersUnchecked {
                provider: Some("anthropic".into()),
            },
            KeysMsg::ProvidersUnchecked { provider: None },
            KeysMsg::ProviderDisabled {
                provider: "local".into(),
            },
            KeysMsg::NameNotReferenced {
                provider: "anthropic".into(),
                referenced: "anthropic_api_key".into(),
            },
            KeysMsg::ProbeSkipped {
                provider: Some("anthropic".into()),
            },
            KeysMsg::ProbeSkipped { provider: None },
            KeysMsg::ReplacePrompt {
                name: "anthropic_api_key".into(),
                set_at: Some("2026-12-03 15:02 UTC".into()),
            },
            KeysMsg::ReplacePrompt {
                name: "anthropic_api_key".into(),
                set_at: None,
            },
            KeysMsg::ExistsNeedsYes {
                name: "anthropic_api_key".into(),
            },
            KeysMsg::Cancelled,
            KeysMsg::Stored {
                name: Some("anthropic_api_key".into()),
                created: true,
            },
            KeysMsg::Stored {
                name: Some("anthropic_api_key".into()),
                created: false,
            },
            KeysMsg::Stored {
                name: None,
                created: true,
            },
            KeysMsg::Stored {
                name: None,
                created: false,
            },
            KeysMsg::ProbePassed {
                provider: "anthropic".into(),
                status: Some(200),
                latency_ms: Some(212),
            },
            KeysMsg::ProbePassed {
                provider: "anthropic".into(),
                status: None,
                latency_ms: None,
            },
            KeysMsg::ProbeUnavailable {
                provider: "anthropic".into(),
            },
            KeysMsg::KeyWorks {
                provider: "anthropic".into(),
                status: Some(200),
                latency_ms: Some(201),
                model: Some("claude-sonnet-4-5".into()),
                listed: Some(true),
            },
            KeysMsg::KeyWorks {
                provider: "openrouter".into(),
                status: Some(200),
                latency_ms: Some(388),
                model: Some("vendor/retired-model".into()),
                listed: Some(false),
            },
            KeysMsg::KeyWorks {
                provider: "deepseek".into(),
                status: None,
                latency_ms: None,
                model: None,
                listed: None,
            },
            KeysMsg::NothingToTest,
            KeysMsg::TestUnavailable,
            KeysMsg::TestFailed {
                failed: 1,
                total: 2,
            },
            KeysMsg::ProbeRefused {
                provider: "openrouter".into(),
                detail: "andromedad failed: internal_error".into(),
            },
            KeysMsg::NotEnabled {
                provider: "local".into(),
            },
            KeysMsg::Header,
            KeysMsg::CellPassed,
            KeysMsg::CellFailed {
                status: Some(401),
                kind: "auth_failed".into(),
            },
            KeysMsg::CellFailed {
                status: None,
                kind: "network".into(),
            },
            KeysMsg::CellNotProbed,
            KeysMsg::CellUnreferenced,
            KeysMsg::Footer { count: 2 },
            KeysMsg::NotFound {
                stored: vec!["anthropic_api_key".into(), "old_api_key".into()],
            },
            KeysMsg::NotFound { stored: vec![] },
            KeysMsg::RemoveImpact {
                name: "anthropic_api_key".into(),
                providers: vec!["anthropic".into()],
            },
            KeysMsg::RemoveImpact {
                name: "old_api_key".into(),
                providers: Vec::new(),
            },
            KeysMsg::RemovePrompt,
            KeysMsg::RemoveNeedsYes {
                name: "anthropic_api_key".into(),
            },
            KeysMsg::Removed {
                name: "anthropic_api_key".into(),
            },
            KeysMsg::FileNotOwned,
            KeysMsg::SetupNeedsFlags,
            KeysMsg::SetupStopped,
            KeysMsg::SetupNotServed {
                what: "GET /v2/models/routes".into(),
                stored: false,
            },
            KeysMsg::SetupNotServed {
                what: "POST /v2/changes".into(),
                stored: true,
            },
            KeysMsg::SetupNotEnabled {
                provider: "local".into(),
            },
            KeysMsg::SetupNeedsModel {
                provider: "anthropic".into(),
            },
            KeysMsg::SetupUnroutable {
                provider: "anthropic".into(),
                prefix: "claude-".into(),
            },
            KeysMsg::SetupModelNotListed {
                provider: "anthropic".into(),
                model: "claude-mock-x".into(),
            },
            KeysMsg::SetupRoutesKept,
            KeysMsg::SetupActivated {
                generation: Some(2),
                provider: "anthropic".into(),
                model: "claude-mock-x".into(),
                change: "0b6f2c1e".into(),
            },
            KeysMsg::SetupNeedsApproval {
                change: "0b6f2c1e".into(),
                reasons: "adds_egress".into(),
                approval: Some("7d1e".into()),
                again: false,
                stored: true,
                enabling: None,
            },
            KeysMsg::SetupNeedsApproval {
                change: "0b6f2c1e".into(),
                reasons: "adds_egress".into(),
                approval: None,
                again: true,
                stored: true,
                enabling: None,
            },
            KeysMsg::SetupNeedsApproval {
                change: "0b6f2c1e".into(),
                reasons: "ring1_loosen".into(),
                approval: Some("7d1e".into()),
                again: false,
                stored: false,
                enabling: Some("local".into()),
            },
            KeysMsg::SetupRefused {
                change: "0b6f2c1e".into(),
                reasons: "manifest_invalid".into(),
                stored: true,
            },
            KeysMsg::SetupRefused {
                change: "0b6f2c1e".into(),
                reasons: "manifest_invalid".into(),
                stored: false,
            },
            KeysMsg::SetupRolledBack {
                change: "0b6f2c1e".into(),
                reason: "model.route failed".into(),
                stored: true,
            },
            KeysMsg::SetupRolledBack {
                change: "0b6f2c1e".into(),
                reason: "model.route failed".into(),
                stored: false,
            },
            KeysMsg::SetupProvidersNotFactory {
                change: "0b6f2c1e".into(),
                withdrawn: true,
                stored: true,
            },
            KeysMsg::SetupProvidersNotFactory {
                change: "0b6f2c1e".into(),
                withdrawn: false,
                stored: false,
            },
            KeysMsg::SetupSuperseded {
                change: "0b6f2c1e".into(),
            },
            KeysMsg::SetupUnverified {
                generation: Some(2),
                change: "0b6f2c1e".into(),
                code: "verification_unrecovered".into(),
            },
            KeysMsg::SetupUnknown {
                change: "0b6f2c1e".into(),
                why: "the connection closed".into(),
            },
            KeysMsg::SetupUnclear {
                field: "change.digest".into(),
                change: Some("0b6f2c1e".into()),
                stored: true,
            },
            KeysMsg::SetupUnclear {
                field: "change.id".into(),
                change: None,
                stored: true,
            },
            KeysMsg::SetupUnclear {
                field: "generation".into(),
                change: None,
                stored: false,
            },
            KeysMsg::SetupNeedsTerminal,
            KeysMsg::WizardTitle {
                // As for State::Verified: never the crate's own version.
                version: "0.1.9".into(),
                first: true,
            },
            KeysMsg::WizardIdentity {
                principal: "operator".into(),
                uid: Some(0),
            },
            KeysMsg::WizardPostureNote {
                config: "/opt/example/andromedad.toml".into(),
            },
            KeysMsg::WizardState {
                keys: 0,
                routed: false,
            },
            KeysMsg::WizardStep { step: 1, total: 4 },
            KeysMsg::WizardProviderRow {
                index: 8,
                display: "Local OpenAI-compatible endpoint".into(),
                id: "local".into(),
                enabled: false,
                menu: false,
            },
            KeysMsg::WizardProviderRow {
                index: 8,
                display: "Local OpenAI-compatible endpoint".into(),
                id: "local".into(),
                enabled: false,
                menu: true,
            },
            KeysMsg::WizardEnableNeedsApproval {
                separation: "degraded".into(),
            },
            KeysMsg::WizardKeepsKey {
                name: "anthropic_api_key".into(),
            },
            KeysMsg::WizardKeyNotDeleted {
                name: "anthropic_api_key".into(),
            },
            KeysMsg::WizardChooseProviders,
            KeysMsg::WizardBadChoice,
            KeysMsg::WizardNoKeyNeeded {
                provider: "local".into(),
            },
            KeysMsg::WizardRetryOptions {
                provider: "openrouter".into(),
            },
            KeysMsg::WizardRetryPrompt,
            KeysMsg::WizardNoKeyedProvider,
            KeysMsg::WizardDefaultProvider {
                names: vec!["anthropic".into(), "openrouter".into()],
            },
            KeysMsg::WizardDefaultPrompt,
            KeysMsg::WizardModelListTitle {
                provider: "anthropic".into(),
                count: 9,
                page: 1,
                pages: 1,
            },
            KeysMsg::WizardModelRow {
                index: 2,
                model: "claude-mock-b".into(),
                recommended: true,
            },
            KeysMsg::WizardModelHint,
            KeysMsg::WizardModelListUnavailable {
                provider: "local".into(),
            },
            KeysMsg::WizardStrongPrompt { default: Some(2) },
            KeysMsg::WizardSmallPrompt,
            KeysMsg::WizardManualPrompt,
            KeysMsg::WizardUnroutable {
                provider: "anthropic".into(),
                prefix: "claude-".into(),
            },
            KeysMsg::WizardNotListed {
                provider: "anthropic".into(),
                model: "claude-mock-x".into(),
            },
            KeysMsg::WizardPlanTitle,
            KeysMsg::WizardPlanStrong {
                provider: "anthropic".into(),
                model: "claude-mock-b".into(),
            },
            KeysMsg::WizardPlanSmall {
                provider: "anthropic".into(),
                model: "claude-mock-a".into(),
            },
            KeysMsg::WizardPlanEnable {
                provider: "local".into(),
            },
            KeysMsg::WizardPlanRestart,
            KeysMsg::WizardConfirm,
            KeysMsg::WizardActivated {
                generation: Some(2),
                change: "0b6f2c1e".into(),
            },
            KeysMsg::WizardDone,
            KeysMsg::WizardEnded {
                stored: vec!["anthropic_api_key".into()],
            },
            KeysMsg::WizardCannotEnable {
                provider: "local".into(),
            },
            KeysMsg::WizardCannotEnablePriced {
                provider: "local".into(),
            },
            KeysMsg::WizardViewsDiffer {
                providers: 3,
                routes: 4,
            },
            KeysMsg::WizardMenu,
            KeysMsg::WizardMenuPrompt,
            KeysMsg::WizardCurrentProvider {
                id: "anthropic".into(),
                key: true,
                enabled: true,
            },
            KeysMsg::WizardCurrentRoute {
                purpose: "chat".into(),
                provider: "anthropic".into(),
                model: "claude-mock-b".into(),
            },
        ];
        for (kind, status) in [
            ("auth_failed", Some(401)),
            ("auth_failed", None),
            ("network", None),
            ("timeout", None),
            ("rate_limited", Some(429)),
            ("not_found", Some(404)),
            ("secret_missing", None),
            ("disabled", None),
            ("upstream_error", Some(500)),
            ("something_new", None),
        ] {
            samples.push(KeysMsg::ProbeFailed {
                provider: "openrouter".into(),
                kind: kind.into(),
                status,
                message: "could not resolve openrouter.ai".into(),
            });
        }
        samples
    }

    /// The doctor variant's name, for the coverage test.
    #[allow(clippy::too_many_lines, reason = "one arm per catalog variant")]
    fn doctor_variant(message: &DoctorMsg) -> &'static str {
        match message {
            DoctorMsg::ProbeUnreachable { .. } => "ProbeUnreachable",
            DoctorMsg::ProbeNotServed => "ProbeNotServed",
            DoctorMsg::ProbeHidden { .. } => "ProbeHidden",
            DoctorMsg::ProbeNotCollected => "ProbeNotCollected",
            DoctorMsg::PostureLine { .. } => "PostureLine",
            DoctorMsg::PostureBasis { .. } => "PostureBasis",
            DoctorMsg::PostureSandbox { .. } => "PostureSandbox",
            DoctorMsg::PostureLimits { .. } => "PostureLimits",
            DoctorMsg::PosturePersonal { .. } => "PosturePersonal",
            DoctorMsg::PostureDegraded { .. } => "PostureDegraded",
            DoctorMsg::PostureUnknown => "PostureUnknown",
            DoctorMsg::Header { .. } => "Header",
            DoctorMsg::HeaderOffline { .. } => "HeaderOffline",
            DoctorMsg::DaemonAnswers { .. } => "DaemonAnswers",
            DoctorMsg::DaemonFailed { .. } => "DaemonFailed",
            DoctorMsg::DaemonUnreachable { .. } => "DaemonUnreachable",
            DoctorMsg::ApiVersion { .. } => "ApiVersion",
            DoctorMsg::ApiVersionMismatch { .. } => "ApiVersionMismatch",
            DoctorMsg::NotServed => "NotServed",
            DoctorMsg::NotVisible { .. } => "NotVisible",
            DoctorMsg::RequestFailed { .. } => "RequestFailed",
            DoctorMsg::NotReported => "NotReported",
            DoctorMsg::Identity { .. } => "Identity",
            DoctorMsg::PostureMissing => "PostureMissing",
            DoctorMsg::Boundary { .. } => "Boundary",
            DoctorMsg::Separation { .. } => "Separation",
            DoctorMsg::NoSandbox => "NoSandbox",
            DoctorMsg::Sandbox { .. } => "Sandbox",
            DoctorMsg::Egress { .. } => "Egress",
            DoctorMsg::LimitsDelegated => "LimitsDelegated",
            DoctorMsg::LimitsNotDelegated => "LimitsNotDelegated",
            DoctorMsg::Resources { .. } => "Resources",
            DoctorMsg::PersonalDataHidden => "PersonalDataHidden",
            DoctorMsg::PersonalDataUnhidden => "PersonalDataUnhidden",
            DoctorMsg::PersonalDataUnknownBinds { .. } => "PersonalDataUnknownBinds",
            DoctorMsg::HarnessSandboxed => "HarnessSandboxed",
            DoctorMsg::HarnessUnsandboxed => "HarnessUnsandboxed",
            DoctorMsg::HarnessUnknown => "HarnessUnknown",
            DoctorMsg::LisaWebReachable => "LisaWebReachable",
            DoctorMsg::LisaWebNotReported => "LisaWebNotReported",
            DoctorMsg::LisaWebClosed { .. } => "LisaWebClosed",
            DoctorMsg::DegradedMissing => "DegradedMissing",
            DoctorMsg::ChannelWithdrawn { .. } => "ChannelWithdrawn",
            DoctorMsg::ChannelDetectionOnly => "ChannelDetectionOnly",
            DoctorMsg::ChannelReported => "ChannelReported",
            DoctorMsg::ChannelUnknown => "ChannelUnknown",
            DoctorMsg::ServicesUnlisted => "ServicesUnlisted",
            DoctorMsg::NotRecognized { .. } => "NotRecognized",
            DoctorMsg::OfflineIdentity { .. } => "OfflineIdentity",
            DoctorMsg::SandboxReady { .. } => "SandboxReady",
            DoctorMsg::SandboxUnavailable { .. } => "SandboxUnavailable",
            DoctorMsg::ServicesReady { .. } => "ServicesReady",
            DoctorMsg::ServicesNotReady { .. } => "ServicesNotReady",
            DoctorMsg::ServicesFailed { .. } => "ServicesFailed",
            DoctorMsg::SafeMode { .. } => "SafeMode",
            DoctorMsg::SafeModeNeedsPerson { .. } => "SafeModeNeedsPerson",
            DoctorMsg::ProvidersOk { .. } => "ProvidersOk",
            DoctorMsg::ProvidersFailed { .. } => "ProvidersFailed",
            DoctorMsg::ProvidersNotProbed { .. } => "ProvidersNotProbed",
            DoctorMsg::ProvidersNoKey => "ProvidersNoKey",
            DoctorMsg::Generation { .. } => "Generation",
            DoctorMsg::McpServersNone => "McpServersNone",
            DoctorMsg::McpServersUnsandboxed { .. } => "McpServersUnsandboxed",
            DoctorMsg::McpServersUnreported { .. } => "McpServersUnreported",
            DoctorMsg::FactoryPinned { .. } => "FactoryPinned",
            DoctorMsg::FactoryCounted { .. } => "FactoryCounted",
            DoctorMsg::FactoryOverlayDropped { .. } => "FactoryOverlayDropped",
            DoctorMsg::FactoryKept { .. } => "FactoryKept",
            DoctorMsg::FactoryNoUpdate => "FactoryNoUpdate",
            DoctorMsg::FactoryPruned => "FactoryPruned",
            DoctorMsg::FactoryNotRecent { .. } => "FactoryNotRecent",
            DoctorMsg::FactoryNotRecorded => "FactoryNotRecorded",
            DoctorMsg::GenerationUnverified { .. } => "GenerationUnverified",
            DoctorMsg::GenerationUnreported { .. } => "GenerationUnreported",
            DoctorMsg::DriftUnreverted { .. } => "DriftUnreverted",
            DoctorMsg::ToolHomeReady => "ToolHomeReady",
            DoctorMsg::ToolHomeUnusable { .. } => "ToolHomeUnusable",
            DoctorMsg::ToolHomeWrongOwner => "ToolHomeWrongOwner",
            DoctorMsg::ToolHomeInsecureMode => "ToolHomeInsecureMode",
            DoctorMsg::ToolHomeUnknown { .. } => "ToolHomeUnknown",
            DoctorMsg::ToolHomeExecutorClosed => "ToolHomeExecutorClosed",
            DoctorMsg::ToolHomeNotReported => "ToolHomeNotReported",
            DoctorMsg::DriftEscalated { .. } => "DriftEscalated",
            DoctorMsg::DriftNotVerified => "DriftNotVerified",
            DoctorMsg::DriftUnreadable => "DriftUnreadable",
            DoctorMsg::DriftPeriodUnknown { .. } => "DriftPeriodUnknown",
            DoctorMsg::DriftStale { .. } => "DriftStale",
            DoctorMsg::DriftChecked { .. } => "DriftChecked",
            DoctorMsg::Approvals { .. } => "Approvals",
            DoctorMsg::NotStopped => "NotStopped",
            DoctorMsg::Stopped { .. } => "Stopped",
            DoctorMsg::AuditWritable => "AuditWritable",
            DoctorMsg::AuditUnwritable => "AuditUnwritable",
            DoctorMsg::Disk { .. } => "Disk",
            DoctorMsg::AdoptionNotHeld => "AdoptionNotHeld",
            DoctorMsg::AdoptionVerifying { .. } => "AdoptionVerifying",
            DoctorMsg::AdoptionStuck { .. } => "AdoptionStuck",
            DoctorMsg::AdoptionFailedInForce => "AdoptionFailedInForce",
            DoctorMsg::AdoptionUnknown { .. } => "AdoptionUnknown",
            DoctorMsg::CliPath { .. } => "CliPath",
            DoctorMsg::CliPathOther { .. } => "CliPathOther",
            DoctorMsg::CliPathMissing => "CliPathMissing",
            DoctorMsg::ProcReadable => "ProcReadable",
            DoctorMsg::ProcHidden => "ProcHidden",
            DoctorMsg::NoProc => "NoProc",
            DoctorMsg::NoNewPrivsClear => "NoNewPrivsClear",
            DoctorMsg::NoNewPrivsSet => "NoNewPrivsSet",
            DoctorMsg::NoNewPrivsUnknown => "NoNewPrivsUnknown",
            DoctorMsg::TerminalPrivate => "TerminalPrivate",
            DoctorMsg::TerminalGroupWritable => "TerminalGroupWritable",
            DoctorMsg::NoTerminal => "NoTerminal",
            DoctorMsg::Summary { .. } => "Summary",
            DoctorMsg::Unreachable => "Unreachable",
            DoctorMsg::ChecksFailed => "ChecksFailed",
            DoctorMsg::OfflineSocket { .. } => "OfflineSocket",
            DoctorMsg::OfflineVolume { .. } => "OfflineVolume",
            DoctorMsg::OfflineStartupFailure { .. } => "OfflineStartupFailure",
            DoctorMsg::OfflineCheck { .. } => "OfflineCheck",
            DoctorMsg::FootprintSampling { .. } => "FootprintSampling",
            DoctorMsg::FootprintHeader { .. } => "FootprintHeader",
            DoctorMsg::FootprintColumns => "FootprintColumns",
            DoctorMsg::FootprintItemName { .. } => "FootprintItemName",
            DoctorMsg::FootprintNoteText { .. } => "FootprintNoteText",
            DoctorMsg::FootprintOver { .. } => "FootprintOver",
            DoctorMsg::FootprintBudgets { .. } => "FootprintBudgets",
            DoctorMsg::FootprintSkipped { .. } => "FootprintSkipped",
        }
    }

    /// Every `doctor` message's name, sorted, so a missing sample is
    /// reported by name (and two branches adding names rarely touch
    /// the same line).
    const DOCTOR_NAMES: &[&str] = &[
        "AdoptionFailedInForce",
        "AdoptionNotHeld",
        "AdoptionStuck",
        "AdoptionUnknown",
        "AdoptionVerifying",
        "ApiVersion",
        "ApiVersionMismatch",
        "Approvals",
        "AuditUnwritable",
        "AuditWritable",
        "Boundary",
        "ChannelDetectionOnly",
        "ChannelReported",
        "ChannelUnknown",
        "ChannelWithdrawn",
        "ChecksFailed",
        "CliPath",
        "CliPathMissing",
        "CliPathOther",
        "DaemonAnswers",
        "DaemonFailed",
        "DaemonUnreachable",
        "DegradedMissing",
        "Disk",
        "DriftChecked",
        "DriftEscalated",
        "DriftNotVerified",
        "DriftPeriodUnknown",
        "DriftStale",
        "DriftUnreadable",
        "DriftUnreverted",
        "Egress",
        "FactoryCounted",
        "FactoryKept",
        "FactoryNoUpdate",
        "FactoryNotRecent",
        "FactoryNotRecorded",
        "FactoryOverlayDropped",
        "FactoryPinned",
        "FactoryPruned",
        "FootprintBudgets",
        "FootprintColumns",
        "FootprintHeader",
        "FootprintItemName",
        "FootprintNoteText",
        "FootprintOver",
        "FootprintSampling",
        "FootprintSkipped",
        "Generation",
        "GenerationUnreported",
        "GenerationUnverified",
        "HarnessSandboxed",
        "HarnessUnknown",
        "HarnessUnsandboxed",
        "Header",
        "HeaderOffline",
        "Identity",
        "LimitsDelegated",
        "LimitsNotDelegated",
        "LisaWebClosed",
        "LisaWebNotReported",
        "LisaWebReachable",
        "McpServersNone",
        "McpServersUnreported",
        "McpServersUnsandboxed",
        "NoNewPrivsClear",
        "NoNewPrivsSet",
        "NoNewPrivsUnknown",
        "NoProc",
        "NoSandbox",
        "NoTerminal",
        "NotRecognized",
        "NotReported",
        "NotServed",
        "NotStopped",
        "NotVisible",
        "OfflineCheck",
        "OfflineIdentity",
        "OfflineSocket",
        "OfflineStartupFailure",
        "OfflineVolume",
        "PersonalDataHidden",
        "PersonalDataUnhidden",
        "PersonalDataUnknownBinds",
        "PostureBasis",
        "PostureDegraded",
        "PostureLimits",
        "PostureLine",
        "PostureMissing",
        "PosturePersonal",
        "PostureSandbox",
        "PostureUnknown",
        "ProbeHidden",
        "ProbeNotCollected",
        "ProbeNotServed",
        "ProbeUnreachable",
        "ProcHidden",
        "ProcReadable",
        "ProvidersFailed",
        "ProvidersNoKey",
        "ProvidersNotProbed",
        "ProvidersOk",
        "RequestFailed",
        "Resources",
        "SafeMode",
        "SafeModeNeedsPerson",
        "Sandbox",
        "SandboxReady",
        "SandboxUnavailable",
        "Separation",
        "ServicesFailed",
        "ServicesNotReady",
        "ServicesReady",
        "ServicesUnlisted",
        "Stopped",
        "Summary",
        "TerminalGroupWritable",
        "TerminalPrivate",
        "ToolHomeExecutorClosed",
        "ToolHomeInsecureMode",
        "ToolHomeNotReported",
        "ToolHomeReady",
        "ToolHomeUnknown",
        "ToolHomeUnusable",
        "ToolHomeWrongOwner",
        "Unreachable",
    ];

    #[allow(clippy::too_many_lines)] // One literal per sample.
    fn doctor_samples() -> Vec<DoctorMsg> {
        let names = |items: &[&str]| items.iter().map(|item| (*item).to_owned()).collect();
        vec![
            DoctorMsg::SafeModeNeedsPerson {
                service: Some("lisa".into()),
                from: Some(17),
                to: Some(15),
                why: Some("generation 17 was proposed by the operator".into()),
            },
            DoctorMsg::SafeModeNeedsPerson {
                service: None,
                from: None,
                to: None,
                why: None,
            },
            DoctorMsg::ProbeUnreachable {
                detail: "cannot connect to /srv/andromeda/andromedad.sock".to_owned(),
            },
            DoctorMsg::ProbeNotServed,
            DoctorMsg::ProbeHidden {
                principal: "agent".to_owned(),
            },
            DoctorMsg::ProbeNotCollected,
            DoctorMsg::Header {
                cli: "9.9.9".into(),
                daemon: Some("9.9.9".into()),
                schema: Some(1),
                profile: Some("cli".into()),
            },
            DoctorMsg::Header {
                cli: "9.9.9".into(),
                daemon: None,
                schema: None,
                profile: None,
            },
            DoctorMsg::HeaderOffline {
                cli: "9.9.9".into(),
            },
            DoctorMsg::DaemonAnswers {
                version: Some("9.9.9".into()),
                uptime_seconds: Some(7980),
            },
            DoctorMsg::DaemonAnswers {
                version: None,
                uptime_seconds: None,
            },
            DoctorMsg::DaemonFailed {
                detail: "andromedad refused GET /v2/health: HTTP 500.".into(),
            },
            DoctorMsg::DaemonUnreachable {
                detail: "cannot find the control interface /tmp/t/andromedad.sock".into(),
            },
            DoctorMsg::ApiVersion {
                version: "2".into(),
            },
            DoctorMsg::ApiVersionMismatch {
                found: Some("1".into()),
            },
            DoctorMsg::ApiVersionMismatch { found: None },
            DoctorMsg::NotServed,
            DoctorMsg::NotVisible {
                principal: "harness".into(),
            },
            DoctorMsg::RequestFailed {
                detail: "andromedad refused GET /v2/services: HTTP 500.".into(),
            },
            DoctorMsg::NotReported,
            DoctorMsg::Identity {
                principal: "operator".into(),
                uid: Some(1001),
            },
            DoctorMsg::Identity {
                principal: "harness".into(),
                uid: None,
            },
            DoctorMsg::PostureMissing,
            DoctorMsg::PostureLine {
                kind: Some("disposable".into()),
                boundary: Some("container".into()),
                separation: Some("full".into()),
                egress: Some("cooperative".into()),
            },
            DoctorMsg::PostureLine {
                kind: None,
                boundary: Some("vm".into()),
                separation: None,
                egress: None,
            },
            DoctorMsg::PostureBasis {
                signals: Some(vec![
                    BasisSignal {
                        id: "pid1_andromeda_init".into(),
                        observed: "andromeda-init".into(),
                        reliability: "high".into(),
                    },
                    BasisSignal {
                        id: "dockerenv".into(),
                        observed: "/.dockerenv".into(),
                        reliability: "high".into(),
                    },
                    BasisSignal {
                        id: "overlay_root".into(),
                        observed: "overlay".into(),
                        reliability: "medium".into(),
                    },
                ]),
                overrides: Some(vec![]),
            },
            DoctorMsg::PostureBasis {
                signals: Some(vec![BasisSignal {
                    id: "host_channel_vsock".into(),
                    observed: "host_channel.kind = vsock".into(),
                    reliability: "high".into(),
                }]),
                overrides: Some(vec!["assume_boundary".into()]),
            },
            DoctorMsg::PostureBasis {
                signals: Some(vec![]),
                overrides: None,
            },
            DoctorMsg::PostureBasis {
                signals: None,
                overrides: Some(vec![]),
            },
            DoctorMsg::PostureSandbox {
                backend: Some("linux-landlock".into()),
                features: Some(vec![
                    "uid_separation".into(),
                    "landlock(abi 2)".into(),
                    "seccomp".into(),
                ]),
            },
            DoctorMsg::PostureSandbox {
                backend: Some("none".into()),
                features: Some(vec![]),
            },
            DoctorMsg::PostureSandbox {
                backend: None,
                features: None,
            },
            DoctorMsg::PostureLimits {
                cpu_millis: Some(2000),
                cpu_source: Some("cgroup_v2".into()),
                memory_bytes: Some(6_442_450_944),
                memory_source: Some("cgroup_v2".into()),
                host_memory_bytes: Some(16_750_372_864),
            },
            DoctorMsg::PostureLimits {
                cpu_millis: None,
                cpu_source: None,
                memory_bytes: Some(6_442_450_944),
                memory_source: None,
                host_memory_bytes: None,
            },
            DoctorMsg::PostureLimits {
                cpu_millis: Some(2000),
                cpu_source: Some("unknown".into()),
                memory_bytes: None,
                memory_source: Some("unknown".into()),
                host_memory_bytes: None,
            },
            DoctorMsg::PosturePersonal {
                mounts: Some(vec![]),
                hidden: Some(true),
            },
            DoctorMsg::PosturePersonal {
                mounts: Some(vec!["/home/alice".into(), "/mnt/host/Projects".into()]),
                hidden: Some(false),
            },
            DoctorMsg::PosturePersonal {
                mounts: Some(vec!["/mnt/host/Projects".into()]),
                hidden: None,
            },
            DoctorMsg::PosturePersonal {
                mounts: None,
                hidden: Some(true),
            },
            DoctorMsg::PostureDegraded {
                codes: Some(vec![
                    "egress_not_enforced".into(),
                    "cgroup_not_delegated".into(),
                ]),
            },
            DoctorMsg::PostureDegraded {
                codes: Some(vec![]),
            },
            DoctorMsg::PostureDegraded { codes: None },
            DoctorMsg::PostureUnknown,
            DoctorMsg::Boundary {
                boundary: "container".into(),
                kind: "disposable".into(),
            },
            DoctorMsg::Boundary {
                boundary: "none".into(),
                kind: "personal".into(),
            },
            DoctorMsg::Separation {
                value: "full".into(),
            },
            DoctorMsg::Separation {
                value: "degraded".into(),
            },
            DoctorMsg::NoSandbox,
            DoctorMsg::Sandbox {
                backend: "linux-landlock".into(),
                features: names(&["uid_separation", "landlock", "seccomp"]),
            },
            DoctorMsg::Egress {
                value: "enforced".into(),
            },
            DoctorMsg::Egress {
                value: "cooperative".into(),
            },
            DoctorMsg::Egress {
                value: "none".into(),
            },
            DoctorMsg::LimitsDelegated,
            DoctorMsg::LimitsNotDelegated,
            DoctorMsg::Resources {
                cpu_millis: Some(2000),
                memory_bytes: Some(6_442_450_944),
            },
            DoctorMsg::Resources {
                cpu_millis: None,
                memory_bytes: None,
            },
            DoctorMsg::PersonalDataHidden,
            DoctorMsg::PersonalDataUnhidden,
            DoctorMsg::PersonalDataUnknownBinds {
                mounts: vec!["/srv/data".into(), "/workspace".into()],
            },
            DoctorMsg::HarnessSandboxed,
            DoctorMsg::HarnessUnsandboxed,
            DoctorMsg::HarnessUnknown,
            DoctorMsg::LisaWebReachable,
            DoctorMsg::LisaWebNotReported,
            DoctorMsg::LisaWebClosed {
                mechanism: "nft".into(),
            },
            DoctorMsg::LisaWebClosed {
                mechanism: "landlock_port".into(),
            },
            DoctorMsg::DegradedMissing,
            DoctorMsg::ChannelWithdrawn {
                integrity_unknown: true,
                path: "/tmp/t-sandbox/withdrawn.json".into(),
            },
            DoctorMsg::ChannelWithdrawn {
                integrity_unknown: false,
                path: "/tmp/t-sandbox/withdrawn.json".into(),
            },
            DoctorMsg::ChannelDetectionOnly,
            DoctorMsg::ChannelReported,
            DoctorMsg::ChannelUnknown,
            DoctorMsg::ServicesUnlisted,
            DoctorMsg::NotRecognized {
                explanation: "andromedad does not recognize the current identity".into(),
            },
            DoctorMsg::OfflineIdentity {
                uid: 1000,
                user: Some("ada".into()),
                operator_group: "not_member",
            },
            DoctorMsg::OfflineIdentity {
                uid: 1000,
                user: None,
                operator_group: "needs_relogin",
            },
            DoctorMsg::OfflineIdentity {
                uid: 0,
                user: Some("root".into()),
                operator_group: "member",
            },
            DoctorMsg::SandboxReady {
                backend: Some("linux-landlock".into()),
            },
            DoctorMsg::SandboxReady { backend: None },
            DoctorMsg::SandboxUnavailable {
                state: "unknown".into(),
            },
            DoctorMsg::ServicesReady { count: 3 },
            DoctorMsg::ServicesNotReady {
                services: names(&["notes backoff"]),
            },
            DoctorMsg::ServicesFailed {
                services: names(&["lisa"]),
            },
            DoctorMsg::SafeMode {
                service: Some("lisa".into()),
            },
            DoctorMsg::SafeMode { service: None },
            DoctorMsg::ProvidersOk {
                providers: names(&["anthropic"]),
            },
            DoctorMsg::ProvidersFailed {
                failed: names(&["openrouter"]),
            },
            DoctorMsg::ProvidersNotProbed {
                providers: names(&["anthropic", "openai"]),
            },
            DoctorMsg::ProvidersNoKey,
            DoctorMsg::Generation {
                current: 17,
                good: Some(17),
                tainted: false,
            },
            DoctorMsg::Generation {
                current: 17,
                good: Some(15),
                tainted: true,
            },
            DoctorMsg::Generation {
                current: 1,
                good: None,
                tainted: false,
            },
            DoctorMsg::GenerationUnverified { current: 18 },
            DoctorMsg::GenerationUnreported { current: 18 },
            DoctorMsg::DriftUnreverted {
                since: Some("2026-12-13T10:00:00Z".into()),
                from: Some("2026-12-13T09:59:30Z".into()),
                count: 2,
                recorded: names(&["mcp.json", "plugins/x/.mcp.json"]),
                more: false,
            },
            DoctorMsg::DriftUnreverted {
                since: Some("2026-12-13T10:00:00Z".into()),
                from: Some("2026-12-13T09:59:30Z".into()),
                count: 7,
                recorded: names(&["a", "b", "c", "d", "e", "f", "g"]),
                more: true,
            },
            DoctorMsg::DriftUnreverted {
                since: None,
                from: None,
                count: 1,
                recorded: Vec::new(),
                more: false,
            },
            DoctorMsg::DriftEscalated {
                since: Some("2026-12-13T10:00:00Z".into()),
                unreverted: Some(0),
                truncated: Some(1),
            },
            DoctorMsg::DriftEscalated {
                since: None,
                unreverted: None,
                truncated: None,
            },
            DoctorMsg::DriftNotVerified,
            DoctorMsg::DriftUnreadable,
            DoctorMsg::DriftPeriodUnknown {
                at: "2026-12-13T10:00:00Z".into(),
            },
            DoctorMsg::DriftStale {
                since: "2026-12-13T10:00:00Z".into(),
                interval_seconds: 30,
            },
            DoctorMsg::DriftChecked {
                at: "2026-12-13T10:00:00Z".into(),
            },
            DoctorMsg::ToolHomeReady,
            DoctorMsg::ToolHomeUnusable {
                reason: "missing".into(),
            },
            DoctorMsg::ToolHomeUnusable {
                reason: "not_a_directory".into(),
            },
            DoctorMsg::ToolHomeUnusable {
                reason: "unreadable".into(),
            },
            DoctorMsg::ToolHomeWrongOwner,
            DoctorMsg::ToolHomeInsecureMode,
            DoctorMsg::ToolHomeUnknown {
                code: "gone".into(),
            },
            DoctorMsg::ToolHomeExecutorClosed,
            DoctorMsg::ToolHomeNotReported,
            DoctorMsg::Approvals {
                pending: 0,
                oldest_seconds: None,
            },
            DoctorMsg::Approvals {
                pending: 2,
                oldest_seconds: Some(301),
            },
            DoctorMsg::McpServersNone,
            DoctorMsg::McpServersUnsandboxed {
                servers: vec!["github".into(), "notes-db (plugin notes)".into()],
                unnamed: vec![],
                unreported: vec![],
            },
            DoctorMsg::McpServersUnsandboxed {
                servers: vec!["github".into()],
                unnamed: vec!["plugins/broken".into()],
                unreported: vec!["plugins/old".into()],
            },
            DoctorMsg::McpServersUnsandboxed {
                servers: vec![],
                unnamed: vec!["mcp.json".into()],
                unreported: vec![],
            },
            DoctorMsg::McpServersUnreported {
                plugins: vec!["plugins/notes".into(), "plugins/quiet".into()],
            },
            DoctorMsg::FactoryPinned {
                generation: Some(7),
                count: 34,
                paths: vec![
                    "andromeda:models/routes.toml".into(),
                    "lisa:skills/demo/SKILL.md".into(),
                ],
                unlisted: 2,
                since: None,
                exact: true,
            },
            DoctorMsg::FactoryPinned {
                generation: Some(7),
                count: 1,
                paths: vec!["andromeda:models/routes.toml".into()],
                unlisted: 0,
                since: Some(9),
                exact: false,
            },
            DoctorMsg::FactoryCounted {
                generation: Some(7),
                count: 3,
                since: None,
                exact: true,
            },
            DoctorMsg::FactoryCounted {
                generation: Some(7),
                count: 3,
                since: Some(9),
                exact: false,
            },
            DoctorMsg::FactoryOverlayDropped {
                generation: Some(7),
                previous: Some(6),
                reason: Some("harness.toml: unknown key `loop.max`".into()),
            },
            DoctorMsg::FactoryOverlayDropped {
                generation: Some(7),
                previous: None,
                reason: None,
            },
            DoctorMsg::FactoryKept {
                generation: Some(7),
            },
            DoctorMsg::FactoryNoUpdate,
            DoctorMsg::FactoryPruned,
            DoctorMsg::FactoryNotRecent { looked: 5000 },
            DoctorMsg::FactoryNotRecorded,
            DoctorMsg::NotStopped,
            DoctorMsg::Stopped {
                since: Some("2026-12-04T10:00:00Z".into()),
                by: Some("operator".into()),
            },
            DoctorMsg::Stopped {
                since: None,
                by: None,
            },
            DoctorMsg::AuditWritable,
            DoctorMsg::AuditUnwritable,
            DoctorMsg::Disk {
                free_bytes: 44_236_001_280,
            },
            DoctorMsg::AdoptionNotHeld,
            DoctorMsg::AdoptionVerifying {
                since: "2026-12-14T09:30:00Z".into(),
            },
            DoctorMsg::AdoptionStuck {
                since: Some("2026-12-14T09:30:00Z".into()),
            },
            DoctorMsg::AdoptionStuck { since: None },
            DoctorMsg::AdoptionFailedInForce,
            DoctorMsg::AdoptionUnknown {
                code: "checks_pending".into(),
            },
            DoctorMsg::CliPath {
                path: "/opt/andromeda/bin/andromeda".into(),
            },
            DoctorMsg::CliPathOther {
                path: "/home/ada/.cargo/bin/andromeda".into(),
                expected: "/opt/andromeda/bin/andromeda".into(),
            },
            DoctorMsg::CliPathMissing,
            DoctorMsg::ProcReadable,
            DoctorMsg::ProcHidden,
            DoctorMsg::NoProc,
            DoctorMsg::NoNewPrivsClear,
            DoctorMsg::NoNewPrivsSet,
            DoctorMsg::NoNewPrivsUnknown,
            DoctorMsg::TerminalPrivate,
            DoctorMsg::TerminalGroupWritable,
            DoctorMsg::NoTerminal,
            DoctorMsg::Summary {
                total: 15,
                passed: 11,
                warned: 1,
                failed: 1,
                skipped: 2,
            },
            DoctorMsg::Unreachable,
            DoctorMsg::ChecksFailed,
            DoctorMsg::OfflineSocket {
                path: "/tmp/t/andromedad.sock".into(),
                exists: false,
            },
            DoctorMsg::OfflineSocket {
                path: "/tmp/t/andromedad.sock".into(),
                exists: true,
            },
            DoctorMsg::OfflineVolume {
                version: Some("1".into()),
                error: None,
            },
            DoctorMsg::OfflineVolume {
                version: None,
                error: Some("No such file or directory (os error 2)".into()),
            },
            DoctorMsg::OfflineStartupFailure {
                step: Some(7),
                code: "secrets_unavailable".into(),
                message: "cannot open the secret store".into(),
                fix: Some("sudo andromeda rescue fix-perms".into()),
            },
            DoctorMsg::OfflineStartupFailure {
                step: None,
                code: "config_invalid".into(),
                message: "bad toml".into(),
                fix: None,
            },
            DoctorMsg::OfflineCheck {
                exit_code: Some(78),
                output: "andromedad.toml: unknown key".into(),
            },
            DoctorMsg::OfflineCheck {
                exit_code: None,
                output: String::new(),
            },
            DoctorMsg::FootprintSampling { seconds: 120 },
            DoctorMsg::FootprintHeader {
                profile: "cli".into(),
                form: "container".into(),
                cpus: 2.0,
                memory: "6.0 GiB".into(),
                machine: Some("2.0 GiB".into()),
                idle: Some(true),
                window_seconds: 120,
                calibrated: false,
            },
            DoctorMsg::FootprintHeader {
                profile: "cli".into(),
                form: "vm".into(),
                cpus: 1.5,
                memory: "4.0 GiB".into(),
                machine: None,
                idle: Some(false),
                window_seconds: 0,
                calibrated: true,
            },
            DoctorMsg::FootprintHeader {
                profile: "cli".into(),
                form: "container".into(),
                cpus: 2.0,
                memory: "6.0 GiB".into(),
                machine: Some("6.0 GiB".into()),
                idle: None,
                window_seconds: 120,
                calibrated: true,
            },
            DoctorMsg::FootprintColumns,
            DoctorMsg::FootprintOver {
                item: FootprintItem::Pss("harness".into()),
                measured: "402.0 MiB".into(),
                budget: "≤ 350.0 MiB".into(),
            },
            DoctorMsg::FootprintBudgets {
                error: "No such file or directory (os error 2)".into(),
            },
            DoctorMsg::FootprintSkipped {
                item: FootprintItem::Pss("kernel".into()),
                note: Some(FootprintNote::NeedsRoot),
            },
            DoctorMsg::FootprintSkipped {
                item: FootprintItem::Startup,
                note: None,
            },
        ]
        .into_iter()
        .chain(
            [
                FootprintItem::Pss("kernel".into()),
                FootprintItem::WorkingSet,
                FootprintItem::IdleCpu,
                FootprintItem::AuthorizeP99,
                FootprintItem::Startup,
            ]
            .map(|item| DoctorMsg::FootprintItemName { item }),
        )
        .chain(
            [
                FootprintNote::NeedsRoot,
                FootprintNote::VmNotMeasured,
                FootprintNote::NotIdle,
                FootprintNote::Settling,
                FootprintNote::NotReported,
                FootprintNote::NoBudget,
                FootprintNote::FewSamples { count: 12 },
                FootprintNote::Samples { count: 9822 },
                FootprintNote::Headroom {
                    bytes: 6_140_461_056,
                },
                FootprintNote::ExcludesRuntime,
                FootprintNote::IdleUnknown,
                FootprintNote::Restarted,
                FootprintNote::Unreadable {
                    error: "/sys/fs/cgroup/memory.peak: No such file or directory".into(),
                },
            ]
            .map(|note| DoctorMsg::FootprintNoteText { note }),
        )
        .collect()
    }

    /// The rescue variant's name, for the coverage test.
    #[allow(clippy::too_many_lines, reason = "one arm per catalog variant")]
    fn rescue_variant(message: &RescueMsg) -> &'static str {
        match message {
            RescueMsg::NeedsRoot => "NeedsRoot",
            RescueMsg::Hung { .. } => "Hung",
            RescueMsg::LockUnreadable { .. } => "LockUnreadable",
            RescueMsg::Config { .. } => "Config",
            RescueMsg::Header { .. } => "Header",
            RescueMsg::CannotSwitch { .. } => "CannotSwitch",
            RescueMsg::UnknownAccount { .. } => "UnknownAccount",
            RescueMsg::RootAccount { .. } => "RootAccount",
            RescueMsg::SafeModeNoService => "SafeModeNoService",
            RescueMsg::PermsOwner { .. } => "PermsOwner",
            RescueMsg::PermsMode { .. } => "PermsMode",
            RescueMsg::PermsRefused { .. } => "PermsRefused",
            RescueMsg::PermsNothing => "PermsNothing",
            RescueMsg::PermsPrompt { .. } => "PermsPrompt",
            RescueMsg::PermsNeedsYes => "PermsNeedsYes",
            RescueMsg::PermsCancelled => "PermsCancelled",
            RescueMsg::PermsApplied { .. } => "PermsApplied",
            RescueMsg::PermsOnline => "PermsOnline",
            RescueMsg::BackupListed { .. } => "BackupListed",
            RescueMsg::BackupUnfinished { .. } => "BackupUnfinished",
            RescueMsg::NoBackups => "NoBackups",
            RescueMsg::RestorePrompt { .. } => "RestorePrompt",
            RescueMsg::RestoreNeedsYes => "RestoreNeedsYes",
            RescueMsg::Restored { .. } => "Restored",
            RescueMsg::RestoreNext { .. } => "RestoreNext",
            RescueMsg::RestoreOnline => "RestoreOnline",
            RescueMsg::ResetImportPending { .. } => "ResetImportPending",
            RescueMsg::RestoreFailed { .. } => "RestoreFailed",
            RescueMsg::ResetEmpties { .. } => "ResetEmpties",
            RescueMsg::ResetKeeps { .. } => "ResetKeeps",
            RescueMsg::ResetPrompt => "ResetPrompt",
            RescueMsg::ResetHarnessPrompt => "ResetHarnessPrompt",
            RescueMsg::ResetNeedsYes => "ResetNeedsYes",
            RescueMsg::ResetLeft { .. } => "ResetLeft",
            RescueMsg::ResetDone { .. } => "ResetDone",
            RescueMsg::ResetOnlineOnlyHarness { .. } => "ResetOnlineOnlyHarness",
            RescueMsg::ResetHarnessDone { .. } => "ResetHarnessDone",
            RescueMsg::ResetKeepIgnored { .. } => "ResetKeepIgnored",
            RescueMsg::ResetRollbackNotServed => "ResetRollbackNotServed",
            RescueMsg::ResetNeedsLinux => "ResetNeedsLinux",
            RescueMsg::PermsRefusedLeft { .. } => "PermsRefusedLeft",
            RescueMsg::SafeModeUnknown => "SafeModeUnknown",
            RescueMsg::Volume { .. } => "Volume",
            RescueMsg::Generations { .. } => "Generations",
            RescueMsg::Stopped { .. } => "Stopped",
            RescueMsg::SafeMode { .. } => "SafeMode",
            RescueMsg::KernelDir { .. } => "KernelDir",
            RescueMsg::StartupFailure { .. } => "StartupFailure",
            RescueMsg::NoStartupFailure => "NoStartupFailure",
            RescueMsg::AuditRecord { .. } => "AuditRecord",
            RescueMsg::AuditUnreadable { .. } => "AuditUnreadable",
            RescueMsg::AuditIntact { .. } => "AuditIntact",
            RescueMsg::AuditBroken { .. } => "AuditBroken",
            RescueMsg::SessionsChecked { .. } => "SessionsChecked",
            RescueMsg::SessionBroken { .. } => "SessionBroken",
            RescueMsg::SessionsTorn { .. } => "SessionsTorn",
            RescueMsg::SidecarsMissing { .. } => "SidecarsMissing",
            RescueMsg::IndexMismatch { .. } => "IndexMismatch",
            RescueMsg::SessionsKeyUnreadable { .. } => "SessionsKeyUnreadable",
            RescueMsg::SessionsUnreadable { .. } => "SessionsUnreadable",
            RescueMsg::SessionsNotIntact { .. } => "SessionsNotIntact",
            RescueMsg::NothingToClear { .. } => "NothingToClear",
            RescueMsg::Cleared { .. } => "Cleared",
            RescueMsg::FileFailed { .. } => "FileFailed",
            RescueMsg::NoLockFile { .. } => "NoLockFile",
            RescueMsg::AuditRefused { .. } => "AuditRefused",
            RescueMsg::WithoutAudit { .. } => "WithoutAudit",
            RescueMsg::NextStep => "NextStep",
            RescueMsg::RollbackPrompt { .. } => "RollbackPrompt",
            RescueMsg::ResetRoutesPrompt { .. } => "ResetRoutesPrompt",
            RescueMsg::LisaPrompt { .. } => "LisaPrompt",
            RescueMsg::NoGood => "NoGood",
            RescueMsg::StoreRecoveryPending => "StoreRecoveryPending",
            RescueMsg::StoreRefused { .. } => "StoreRefused",
            RescueMsg::DriftAdopted { .. } => "DriftAdopted",
            RescueMsg::DriftReverted { .. } => "DriftReverted",
            RescueMsg::DriftUnreverted { .. } => "DriftUnreverted",
            RescueMsg::NotRecorded { .. } => "NotRecorded",
            RescueMsg::RolledBack { .. } => "RolledBack",
            RescueMsg::StoreLeaves => "StoreLeaves",
            RescueMsg::RoutesReset { .. } => "RoutesReset",
            RescueMsg::RoutesAlready => "RoutesAlready",
            RescueMsg::RollbackAlready => "RollbackAlready",
            RescueMsg::LisaRemoved { .. } => "LisaRemoved",
            RescueMsg::LisaCleared { .. } => "LisaCleared",
            RescueMsg::RoutesOnlinePrompt { .. } => "RoutesOnlinePrompt",
            RescueMsg::RoutesOnlineRefused { .. } => "RoutesOnlineRefused",
            RescueMsg::RoutesOnlineApplied { .. } => "RoutesOnlineApplied",
            RescueMsg::RoutesOnlineRolledBack { .. } => "RoutesOnlineRolledBack",
            RescueMsg::RoutesOnlineSuperseded { .. } => "RoutesOnlineSuperseded",
            RescueMsg::RoutesOnlineUnknown { .. } => "RoutesOnlineUnknown",
            RescueMsg::RoutesOnlineUnverified { .. } => "RoutesOnlineUnverified",
            RescueMsg::RoutesOnlineUnclear { .. } => "RoutesOnlineUnclear",
            RescueMsg::RoutesOnlineNeedsApproval { .. } => "RoutesOnlineNeedsApproval",
            RescueMsg::RoutesOnlineMoved { .. } => "RoutesOnlineMoved",
            RescueMsg::RoutesPinned => "RoutesPinned",
            RescueMsg::ChangesNotServed => "ChangesNotServed",
            RescueMsg::RollbackDone { .. } => "RollbackDone",
            RescueMsg::RollbackOnlinePrompt { .. } => "RollbackOnlinePrompt",
            RescueMsg::RollbackNotServed => "RollbackNotServed",
            RescueMsg::GenerationUnknown { .. } => "GenerationUnknown",
            RescueMsg::DriftNotRecorded { .. } => "DriftNotRecorded",
            RescueMsg::LisaLeft { .. } => "LisaLeft",
            RescueMsg::LisaNotCleared { .. } => "LisaNotCleared",
            RescueMsg::SafeModeStays => "SafeModeStays",
            RescueMsg::RollbackNeedsTarget => "RollbackNeedsTarget",
            RescueMsg::Online { .. } => "Online",
        }
    }

    /// Every `rescue` message's name, sorted, so a missing sample is
    /// reported by name (and two branches adding names rarely touch
    /// the same line).
    const RESCUE_NAMES: &[&str] = &[
        "AuditBroken",
        "AuditIntact",
        "AuditRecord",
        "AuditRefused",
        "AuditUnreadable",
        "BackupListed",
        "BackupUnfinished",
        "CannotSwitch",
        "ChangesNotServed",
        "Cleared",
        "Config",
        "DriftAdopted",
        "DriftNotRecorded",
        "DriftReverted",
        "DriftUnreverted",
        "FileFailed",
        "GenerationUnknown",
        "Generations",
        "Header",
        "Hung",
        "IndexMismatch",
        "KernelDir",
        "LisaCleared",
        "LisaLeft",
        "LisaNotCleared",
        "LisaPrompt",
        "LisaRemoved",
        "LockUnreadable",
        "NeedsRoot",
        "NextStep",
        "NoBackups",
        "NoGood",
        "NoLockFile",
        "NoStartupFailure",
        "NotRecorded",
        "NothingToClear",
        "Online",
        "PermsApplied",
        "PermsCancelled",
        "PermsMode",
        "PermsNeedsYes",
        "PermsNothing",
        "PermsOnline",
        "PermsOwner",
        "PermsPrompt",
        "PermsRefused",
        "PermsRefusedLeft",
        "ResetDone",
        "ResetEmpties",
        "ResetHarnessDone",
        "ResetHarnessPrompt",
        "ResetImportPending",
        "ResetKeepIgnored",
        "ResetKeeps",
        "ResetLeft",
        "ResetNeedsLinux",
        "ResetNeedsYes",
        "ResetOnlineOnlyHarness",
        "ResetPrompt",
        "ResetRollbackNotServed",
        "ResetRoutesPrompt",
        "RestoreFailed",
        "RestoreNeedsYes",
        "RestoreNext",
        "RestoreOnline",
        "RestorePrompt",
        "Restored",
        "RollbackAlready",
        "RollbackDone",
        "RollbackNeedsTarget",
        "RollbackNotServed",
        "RollbackOnlinePrompt",
        "RollbackPrompt",
        "RolledBack",
        "RootAccount",
        "RoutesAlready",
        "RoutesOnlineApplied",
        "RoutesOnlineMoved",
        "RoutesOnlineNeedsApproval",
        "RoutesOnlinePrompt",
        "RoutesOnlineRefused",
        "RoutesOnlineRolledBack",
        "RoutesOnlineSuperseded",
        "RoutesOnlineUnclear",
        "RoutesOnlineUnknown",
        "RoutesOnlineUnverified",
        "RoutesPinned",
        "RoutesReset",
        "SafeMode",
        "SafeModeNoService",
        "SafeModeStays",
        "SafeModeUnknown",
        "SessionBroken",
        "SessionsChecked",
        "SessionsKeyUnreadable",
        "SessionsNotIntact",
        "SessionsTorn",
        "SessionsUnreadable",
        "SidecarsMissing",
        "StartupFailure",
        "Stopped",
        "StoreLeaves",
        "StoreRecoveryPending",
        "StoreRefused",
        "UnknownAccount",
        "Volume",
        "WithoutAudit",
    ];

    #[allow(clippy::too_many_lines, reason = "one sample per variant and branch")]
    fn rescue_samples() -> Vec<RescueMsg> {
        let text = |s: &str| s.to_owned();
        vec![
            RescueMsg::RollbackPrompt {
                current: Some(17),
                to: 15,
            },
            RescueMsg::ResetRoutesPrompt { current: Some(17) },
            RescueMsg::LisaPrompt { kept: 12 },
            RescueMsg::NoGood,
            RescueMsg::StoreRecoveryPending,
            RescueMsg::StoreRefused {
                code: text("not_found"),
                error: text("generation 40 does not exist"),
            },
            RescueMsg::DriftAdopted {
                generation: 18,
                count: 2,
            },
            RescueMsg::DriftReverted { count: 1 },
            RescueMsg::DriftUnreverted {
                path: text("tools/web.toml"),
                error: text("permission denied"),
                more: 1,
            },
            RescueMsg::NotRecorded {
                error: text("disk full"),
            },
            RescueMsg::RolledBack {
                generation: 18,
                to: 15,
            },
            RescueMsg::StoreLeaves,
            RescueMsg::RoutesReset { generation: 18 },
            RescueMsg::RoutesAlready,
            RescueMsg::RollbackAlready,
            RescueMsg::LisaRemoved {
                path: text("memory/notes.md"),
            },
            RescueMsg::LisaCleared { count: 3 },
            RescueMsg::RoutesOnlinePrompt {
                current: Some(17),
                files: text("models/providers.toml, models/routes.toml"),
            },
            RescueMsg::RoutesOnlineRefused {
                change: text("0b6f2c1e"),
                reasons: text("ring0_immutable"),
            },
            RescueMsg::RoutesOnlineApplied {
                generation: Some(18),
                change: text("0b6f2c1e"),
            },
            RescueMsg::RoutesOnlineRolledBack {
                change: text("0b6f2c1e"),
                reason: text("model.route failed"),
            },
            RescueMsg::RoutesOnlineSuperseded {
                change: text("0b6f2c1e"),
            },
            RescueMsg::RoutesOnlineUnknown {
                change: text("0b6f2c1e"),
                why: text("the connection closed"),
            },
            RescueMsg::RoutesOnlineUnverified {
                generation: Some(18),
                change: text("0b6f2c1e"),
                code: text("verification_unrecovered"),
            },
            RescueMsg::RoutesOnlineUnclear {
                field: text("change.digest"),
                change: Some(text("0b6f2c1e")),
                submitted: true,
            },
            RescueMsg::RoutesOnlineUnclear {
                field: text("change.id"),
                change: None,
                submitted: true,
            },
            RescueMsg::RoutesOnlineUnclear {
                field: text("current"),
                change: None,
                submitted: false,
            },
            RescueMsg::RoutesOnlineNeedsApproval {
                change: text("0b6f2c1e"),
                reasons: text("adds_egress"),
                approval: Some(text("7d1e")),
                again: false,
            },
            RescueMsg::RoutesOnlineNeedsApproval {
                change: text("0b6f2c1e"),
                reasons: text("adds_egress"),
                approval: None,
                again: true,
            },
            RescueMsg::RoutesOnlineMoved {
                view: Some(17),
                current: 18,
            },
            RescueMsg::RoutesPinned,
            RescueMsg::ChangesNotServed,
            RescueMsg::RollbackDone {
                generation: Some(18),
            },
            RescueMsg::RollbackOnlinePrompt {
                current: Some(17),
                to: 15,
            },
            RescueMsg::RollbackNotServed,
            RescueMsg::GenerationUnknown { generation: 40 },
            RescueMsg::DriftNotRecorded {
                error: text("disk full"),
            },
            RescueMsg::LisaLeft {
                path: text("/srv/andromeda/lisa/.andromeda-removing-aside-7-0"),
                why: text("cannot be opened: permission denied"),
            },
            RescueMsg::LisaNotCleared { left: 1 },
            RescueMsg::SafeModeStays,
            RescueMsg::RollbackNeedsTarget,
            RescueMsg::ResetEmpties {
                path: text("/srv/andromeda/generations"),
            },
            RescueMsg::ResetKeeps {
                keep_workspace: false,
            },
            RescueMsg::ResetKeeps {
                keep_workspace: true,
            },
            RescueMsg::ResetPrompt,
            RescueMsg::ResetHarnessPrompt,
            RescueMsg::ResetNeedsYes,
            RescueMsg::ResetLeft {
                path: text("/srv/workspace/mnt"),
                why: text("another filesystem or a mount point"),
            },
            RescueMsg::ResetDone {
                removed: 412,
                left: 0,
            },
            RescueMsg::ResetDone {
                removed: 410,
                left: 1,
            },
            RescueMsg::ResetOnlineOnlyHarness { level: text("all") },
            RescueMsg::ResetHarnessDone {
                generation: Some(18),
            },
            RescueMsg::ResetHarnessDone { generation: None },
            RescueMsg::ResetKeepIgnored {
                level: text("harness"),
            },
            RescueMsg::ResetRollbackNotServed,
            RescueMsg::ResetNeedsLinux,
            RescueMsg::NeedsRoot,
            RescueMsg::Hung { pid: text("4242") },
            RescueMsg::LockUnreadable {
                path: text("/srv/andromeda/kernel/.lock"),
                error: text("Permission denied (os error 13)"),
            },
            RescueMsg::Config {
                path: text("/srv/andromedad.toml"),
                error: text("unknown field `hom`"),
            },
            RescueMsg::Header {
                direct: true,
                locked: true,
                home: text("/srv/andromeda"),
            },
            RescueMsg::Header {
                direct: true,
                locked: false,
                home: text("/srv/andromeda"),
            },
            RescueMsg::Header {
                direct: false,
                locked: false,
                home: text("/tmp/t/andromedad.sock"),
            },
            RescueMsg::CannotSwitch {
                account: text("andromeda"),
                error: text("Operation not permitted (os error 1)"),
            },
            RescueMsg::UnknownAccount {
                account: text("andromeda"),
            },
            RescueMsg::RootAccount {
                account: text("root"),
            },
            RescueMsg::SafeModeNoService,
            RescueMsg::PermsOwner {
                path: text("/srv/andromeda/kernel/secrets/values/anthropic_api_key"),
                from: 0,
                to: text("andromeda"),
            },
            RescueMsg::PermsMode {
                path: text("/srv/andromeda/kernel/audit"),
                from: 0o755,
                to: 0o700,
            },
            RescueMsg::PermsRefused {
                path: text("/srv/andromeda/kernel/approvals/x"),
                why: text("a symbolic link"),
            },
            RescueMsg::PermsNothing,
            RescueMsg::PermsPrompt { count: 3 },
            RescueMsg::PermsNeedsYes,
            RescueMsg::PermsCancelled,
            RescueMsg::PermsApplied { count: 3 },
            RescueMsg::PermsOnline,
            RescueMsg::BackupListed {
                from: 1,
                to: 2,
                migration: text("sessions_v2"),
                committed: Some(text("2026-12-03 15:02 UTC")),
                by: text("0.1.9"),
                files: 12,
            },
            RescueMsg::BackupListed {
                from: 1,
                to: 2,
                migration: text("sessions_v2"),
                committed: None,
                by: text("0.1.9"),
                files: 0,
            },
            RescueMsg::BackupUnfinished {
                from: 1,
                to: 2,
                phase: text("commit"),
            },
            RescueMsg::NoBackups,
            RescueMsg::RestorePrompt {
                version: 2,
                target: 1,
            },
            RescueMsg::RestoreNeedsYes,
            RescueMsg::Restored {
                from: 2,
                to: 1,
                undone: 1,
            },
            RescueMsg::RestoreNext { schema: 1 },
            RescueMsg::RestoreOnline,
            RescueMsg::ResetImportPending {
                staging: "/tmp/t/home/.import-5e0c".into(),
            },
            RescueMsg::RestoreFailed {
                code: text("restore_refused"),
                error: text("backup/1/sessions.json does not match its manifest"),
            },
            RescueMsg::PermsRefusedLeft { count: 2 },
            RescueMsg::SafeModeUnknown,
            RescueMsg::Volume {
                version: Some(text("2")),
                free: Some(44_236_340_838),
            },
            RescueMsg::Volume {
                version: None,
                free: None,
            },
            RescueMsg::Generations {
                current: Some(17),
                good: Some(15),
            },
            RescueMsg::Generations {
                current: None,
                good: None,
            },
            RescueMsg::Stopped { active: true },
            RescueMsg::Stopped { active: false },
            RescueMsg::SafeMode {
                active: true,
                service: Some(text("lisa")),
            },
            RescueMsg::SafeMode {
                active: true,
                service: None,
            },
            RescueMsg::SafeMode {
                active: false,
                service: None,
            },
            RescueMsg::KernelDir {
                owner: Some(999),
                mode: Some(0o700),
            },
            RescueMsg::KernelDir {
                owner: None,
                mode: None,
            },
            RescueMsg::StartupFailure {
                step: Some(10),
                code: text("gateway_bind"),
                message: text("cannot listen on 127.0.0.1:7780: address in use"),
            },
            RescueMsg::StartupFailure {
                step: None,
                code: text("?"),
                message: String::new(),
            },
            RescueMsg::NoStartupFailure,
            RescueMsg::AuditRecord {
                seq: 48231,
                ts: text("2026-12-06T12:00:00Z"),
                kind: text("daemon.stopping"),
            },
            RescueMsg::AuditUnreadable {
                error: text("No such file or directory (os error 2)"),
            },
            RescueMsg::AuditIntact {
                first: 1,
                last: 48231,
                segments: 3,
                bridges: 0,
            },
            RescueMsg::AuditBroken {
                error: text("hash mismatch at seq 812"),
            },
            RescueMsg::SessionsChecked {
                sessions: 14,
                records: 9_412,
                broken: 0,
            },
            RescueMsg::SessionsChecked {
                sessions: 14,
                records: 9_412,
                broken: 2,
            },
            RescueMsg::SessionBroken {
                session: text("7979a783-3202-4c37-81e0-5504bb5f0001"),
                code: andromeda_runtime::sessions::BrokenLogCode::ChainBreak,
            },
            RescueMsg::SessionBroken {
                session: text("7979a783-3202-4c37-81e0-5504bb5f0002"),
                code: andromeda_runtime::sessions::BrokenLogCode::SignatureInvalid,
            },
            RescueMsg::SessionsTorn {
                sessions: vec![text("7979a783-3202-4c37-81e0-5504bb5f0003")],
            },
            RescueMsg::SidecarsMissing { count: 3 },
            RescueMsg::IndexMismatch {
                session: text("7979a783-3202-4c37-81e0-5504bb5f0004"),
                block: 2,
                expected: 4_096,
                found: Some(4_090),
            },
            RescueMsg::IndexMismatch {
                session: text("7979a783-3202-4c37-81e0-5504bb5f0004"),
                block: 3,
                expected: 120,
                found: None,
            },
            RescueMsg::SessionsKeyUnreadable {
                error: text("not a regular file"),
            },
            RescueMsg::SessionsUnreadable {
                error: text("permission denied"),
            },
            RescueMsg::SessionsNotIntact {
                broken: 2,
                sessions: 14,
            },
            RescueMsg::NothingToClear {
                target: RescueTarget::Stop,
            },
            RescueMsg::NothingToClear {
                target: RescueTarget::SafeMode,
            },
            RescueMsg::Cleared {
                target: RescueTarget::Stop,
            },
            RescueMsg::Cleared {
                target: RescueTarget::SafeMode,
            },
            RescueMsg::FileFailed {
                path: text("/srv/andromeda/kernel/stopped"),
                error: text("Read-only file system (os error 30)"),
            },
            RescueMsg::NoLockFile {
                path: text("/srv/andromeda/kernel/.lock"),
            },
            RescueMsg::AuditRefused {
                error: text("the audit chain is broken at seq 812"),
            },
            RescueMsg::WithoutAudit {
                log: text("/srv/andromeda/logs/rescue.log"),
            },
            RescueMsg::NextStep,
            RescueMsg::Online {
                status: text("degraded"),
                generation: Some(17),
                stopped: Some(false),
                safe_mode: Some(true),
                tail_seq: Some(48231),
            },
            RescueMsg::Online {
                status: text("stopped"),
                generation: None,
                stopped: None,
                safe_mode: None,
                tail_seq: None,
            },
        ]
    }

    #[test]
    fn every_rescue_variant_has_a_sample() {
        let sampled: BTreeSet<&str> = rescue_samples().iter().map(rescue_variant).collect();
        assert_eq!(sampled, name_set(RESCUE_NAMES));
    }

    /// #457 review: every broken-log code is named as `--json` writes it and
    /// explained in both languages, each differently.
    #[test]
    fn every_broken_log_code_is_named_and_explained() {
        use andromeda_runtime::sessions::BrokenLogCode as C;
        let all = [
            C::ChainBreak,
            C::SeqGap,
            C::InvalidRecord,
            C::UnreadableLine,
            C::FoldError,
            C::MissingLog,
            C::SetAside,
            C::Unreadable,
            C::SignatureInvalid,
        ];
        let mut en = BTreeSet::new();
        let mut zh = BTreeSet::new();
        for code in all {
            assert_eq!(
                serde_json::to_value(code).unwrap(),
                serde_json::Value::from(broken_log_code(code)),
                "{code:?}"
            );
            assert!(en.insert(super::en::session_code_en(code)), "{code:?}");
            assert!(zh.insert(super::zh::session_code_zh(code)), "{code:?}");
        }
    }

    #[test]
    fn every_doctor_variant_has_a_sample() {
        let sampled: BTreeSet<&str> = doctor_samples().iter().map(doctor_variant).collect();
        assert_eq!(sampled, name_set(DOCTOR_NAMES));
    }

    fn catalog(lang: Lang) -> String {
        let mut text = String::new();
        for message in samples() {
            let label = match &message {
                Msg::Code { code } => format!("Code {}", code.wire()),
                Msg::Keys(KeysMsg::ProbeFailed { kind, .. }) => format!("Keys::ProbeFailed {kind}"),
                Msg::Exec(exec) => format!("Exec::{}", exec_variant(exec)),
                Msg::Doctor(doctor) => format!("Doctor::{}", doctor_variant(doctor)),
                Msg::Rescue(rescue) => format!("Rescue::{}", rescue_variant(rescue)),
                Msg::State(state) => format!("State::{}", state_variant(state)),
                other => variant(other).to_owned(),
            };
            let _ = writeln!(text, "[{label}] {}", message.render(lang));
        }
        // A version bump is not a change of wording.
        text.replace(env!("CARGO_PKG_VERSION"), "<version>")
    }

    /// T10-4: both catalogs, every variant, locked as golden files.
    #[test]
    fn both_catalogs_match_their_golden_files() {
        crate::golden::assert_golden("messages.en.txt", &catalog(Lang::En));
        crate::golden::assert_golden("messages.zh.txt", &catalog(Lang::Zh));
    }

    #[test]
    fn every_exec_variant_has_a_sample() {
        let sampled: BTreeSet<&str> = exec_samples().iter().map(exec_variant).collect();
        assert_eq!(sampled, name_set(EXEC_NAMES));
    }

    /// A list of names as a set; a name listed twice is a mistake.
    fn name_set(list: &'static [&'static str]) -> BTreeSet<&'static str> {
        let set: BTreeSet<&str> = list.iter().copied().collect();
        assert_eq!(set.len(), list.len(), "a name is listed twice");
        set
    }

    #[test]
    #[should_panic(expected = "a name is listed twice")]
    fn a_name_listed_twice_is_caught() {
        name_set(&["Stopped", "Refused", "Stopped"]);
    }

    #[test]
    fn every_variant_has_a_sample() {
        let sampled: BTreeSet<&str> = samples().iter().map(variant).collect();
        assert_eq!(sampled, name_set(VARIANTS));
    }

    /// No message says nothing, in either language: the console's helpers
    /// answer only their own variants and leave the rest empty.
    #[test]
    fn no_message_renders_empty() {
        for message in samples() {
            for lang in [Lang::En, Lang::Zh] {
                assert!(
                    !message.render(lang).trim().is_empty(),
                    "{} is empty in {lang:?}",
                    variant(&message)
                );
            }
        }
    }

    /// The Chinese catalog is Chinese: every message has CJK text, apart
    /// from the few that are only names and numbers in both languages.
    #[test]
    fn the_chinese_catalog_is_translated() {
        let cjk = |text: &str| text.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c));
        for message in samples() {
            let zh = message.render(Lang::Zh);
            // Only names and numbers in both languages.
            let same_in_both = matches!(
                message,
                Msg::VersionDaemon { .. }
                    | Msg::WhoamiLine { listener: None, .. }
                    | Msg::Gen(
                        GenMsg::Marks {
                            tainted: Some(false),
                            pinned: false,
                            good: false,
                        } | GenMsg::Check { ms: None, .. }
                            | GenMsg::File { .. }
                            | GenMsg::PlanFile { .. }
                            | GenMsg::Source(GenSource::Other { .. })
                    )
                    | Msg::Change(ChangeMsg::Operation { .. } | ChangeMsg::Digest { .. })
                    | Msg::Session(
                        SessionMsg::Call { .. } | SessionMsg::TaintCell { tainted: None }
                    )
                    // andromedad's own wording of a key, under a translated title.
                    | Msg::Approvals(ApprovalsMsg::ConfirmsForSessionKey { .. })
                    // A file's operation, path and mode, above its diff;
                    // rows of andromedad's names and numbers, under a
                    // translated header line.
                    | Msg::Console(
                        ConsoleMsg::FileHeader { .. }
                            | ConsoleMsg::TaskRow { .. }
                            | ConsoleMsg::AuditRow { .. }
                            | ConsoleMsg::ServiceRow { .. }
                            | ConsoleMsg::BudgetRow { .. }
                    )
            );
            assert!(cjk(&zh) || same_in_both, "untranslated: {zh}");
            assert!(!zh.contains('\n'), "one line: {zh:?}");
        }
    }

    /// T10 §4.9: every error code of 00 §4.4 has its own explanation. The
    /// codes are read from the conventions document, so a code added there
    /// fails here until the catalog explains it.
    #[test]
    fn every_documented_error_code_is_explained() {
        let conventions =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/v0.2/dev/00-conventions.md");
        let text = std::fs::read_to_string(&conventions).unwrap();
        let section = text
            .split("\n### 4.4")
            .nth(1)
            .and_then(|rest| rest.split("\n### ").next())
            .expect("00 §4.4");
        let documented: BTreeSet<&str> = section
            .lines()
            .filter_map(|line| {
                let cells: Vec<&str> = line.split('|').map(str::trim).collect();
                let status = cells.get(1)?;
                let code = cells.get(2)?.strip_prefix('`')?.strip_suffix('`')?;
                status.parse::<u16>().ok().map(|_| code)
            })
            .collect();
        assert!(documented.len() >= 25, "{documented:?}");
        // These four have messages of their own (T10 §4.3).
        let special = [
            "principal_unknown",
            "forbidden",
            "ring0_immutable",
            "stopped",
        ];
        for code in &documented {
            assert!(
                special.contains(code) || Code::parse(code).is_some(),
                "00 §4.4 code {code} has no explanation in the catalog"
            );
        }
        for code in Code::ALL {
            assert!(
                documented.contains(code.wire()),
                "{} is not in 00 §4.4",
                code.wire()
            );
            assert_eq!(Code::parse(code.wire()), Some(code));
        }
    }

    #[test]
    fn the_language_comes_from_the_flag_then_the_locale() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_owned())
            }
        };
        assert_eq!(Lang::select(None, env(&[])), Lang::En);
        assert_eq!(
            Lang::select(None, env(&[("LANG", "zh_CN.UTF-8")])),
            Lang::Zh
        );
        assert_eq!(Lang::select(None, env(&[("LANG", "zh-TW")])), Lang::Zh);
        assert_eq!(Lang::select(None, env(&[("LANG", "ZH")])), Lang::Zh);
        assert_eq!(Lang::select(None, env(&[("LANG", "C.UTF-8")])), Lang::En);
        // POSIX order: LC_ALL, then LC_MESSAGES, then LANG; empty is unset.
        assert_eq!(
            Lang::select(
                None,
                env(&[("LC_ALL", "en_US.UTF-8"), ("LANG", "zh_CN.UTF-8")])
            ),
            Lang::En
        );
        assert_eq!(
            Lang::select(
                None,
                env(&[("LC_ALL", ""), ("LC_MESSAGES", "zh_CN"), ("LANG", "en")])
            ),
            Lang::Zh
        );
        // The flag wins over any locale.
        assert_eq!(
            Lang::select(Some("en"), env(&[("LC_ALL", "zh_CN.UTF-8")])),
            Lang::En
        );
        assert_eq!(Lang::select(Some("zh"), env(&[])), Lang::Zh);
        // Not "z" alone, not a multi-byte first character.
        assert_eq!(Lang::from_tag("z"), Lang::En);
        assert_eq!(Lang::from_tag("中文"), Lang::En);
    }

    /// T10 §6: no human-readable text bypasses the catalog through a print
    /// macro. Each allowed file is listed with the most call sites it may
    /// have and why; a new one fails here until it goes through `Output`
    /// (and so `Msg`) or is listed. A listed file may be absent (a branch
    /// not merged yet).
    #[test]
    fn print_macros_appear_only_where_allowed() {
        // `Output::note` writes without a macro since #257 (a closed stderr
        // must not panic).
        const ALLOWED: [(&str, usize, &str); 3] = [
            (
                "gate/mod.rs",
                1,
                "gate translate: JSON for scripts; gate text is fixed English for the model \
                 (T11 §4.5.3)",
            ),
            (
                "main.rs",
                4,
                "the v0.1 task commands, moved to the catalog with T10-9",
            ),
            (
                "shim/mod.rs",
                1,
                "`bwrap --version` for LISA: a fixed line LISA parses (T11 §4.8.1)",
            ),
        ];
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = Vec::new();
        let mut pending = vec![root.clone()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    let source = std::fs::read_to_string(&path).unwrap();
                    let count = print_macros(outside_tests(&source));
                    if count > 0 {
                        let name = path.strip_prefix(&root).unwrap();
                        found.push((name.to_string_lossy().replace('\\', "/"), count));
                    }
                }
            }
        }
        found.sort();
        for (file, count) in &found {
            let limit = ALLOWED
                .iter()
                .find(|(allowed, ..)| allowed == file)
                .map_or(0, |(_, limit, _)| *limit);
            assert!(
                count <= &limit,
                "{file} has {count} print macro call(s), {limit} allowed: print through \
                 Output and the catalog, or list the file with its reason"
            );
        }
        assert!(
            found.iter().any(|(file, _)| file == "main.rs"),
            "the scan found nothing: {found:?}"
        );
    }

    /// The source before its first inline test module (`#[cfg(test)]`
    /// followed by `mod … {`): test modules print what they like. A
    /// `#[cfg(test)] mod name;` declaration is not one.
    fn outside_tests(source: &str) -> &str {
        let mut offset = 0;
        let mut lines = source.split_inclusive('\n').peekable();
        while let Some(line) = lines.next() {
            if line.trim() == "#[cfg(test)]"
                && lines.peek().is_some_and(|next| {
                    let next = next.trim();
                    next.contains("mod ") && next.ends_with('{')
                })
            {
                return &source[..offset];
            }
            offset += line.len();
        }
        source
    }

    /// Counts `print!`, `println!`, `eprint!` and `eprintln!` invocations.
    fn print_macros(code: &str) -> usize {
        let bytes = code.as_bytes();
        ["print!(", "println!(", "eprint!(", "eprintln!("]
            .into_iter()
            .map(|needle| {
                code.match_indices(needle)
                    .filter(|(at, _)| {
                        *at == 0 || {
                            let before = bytes[at - 1];
                            !(before.is_ascii_alphanumeric() || before == b'_')
                        }
                    })
                    .count()
            })
            .sum()
    }

    /// Commands the catalog names that are not built yet, with the work item
    /// that adds each. A command leaves this list in the PR that builds it.
    const PLANNED: [(&str, &str); 0] = [];

    /// #179 review: every `andromeda <command>` a message tells the user to
    /// run (always in backticks) exists in the CLI, or is listed in
    /// [`PLANNED`]; and no planned command is listed once it exists.
    #[test]
    fn messages_name_only_commands_that_exist_or_are_planned() {
        use clap::CommandFactory as _;

        let cli = crate::Cli::command();
        let existing: BTreeSet<String> = cli
            .get_subcommands()
            .map(|command| command.get_name().to_owned())
            .collect();
        let mut named = BTreeSet::new();
        for lang in [Lang::En, Lang::Zh] {
            for message in samples() {
                let text = message.render(lang);
                // The odd-numbered pieces are inside backticks.
                for quoted in text.split('`').skip(1).step_by(2) {
                    let command = quoted.strip_prefix("sudo ").unwrap_or(quoted);
                    if let Some(rest) = command.strip_prefix("andromeda ") {
                        let word = rest.split(' ').next().unwrap_or_default();
                        named.insert(word.to_owned());
                    }
                }
            }
        }
        assert!(named.contains("keys"), "the scan finds commands: {named:?}");
        for command in &named {
            let planned = PLANNED.iter().any(|(name, _)| name == command);
            assert!(
                existing.contains(command) || planned,
                "a message names `andromeda {command}`, which neither exists nor is planned"
            );
        }
        for (command, item) in PLANNED {
            assert!(
                !existing.contains(command),
                "`andromeda {command}` exists now: remove it from PLANNED ({item})"
            );
        }
    }

    #[test]
    fn the_print_macro_counter_counts_whole_names() {
        assert_eq!(
            print_macros("eprintln!(\"a\"); println!(); print!(\"x\"); my_println!(y)"),
            3
        );
        let source = "#[cfg(test)]\nmod golden;\nfn a() {}\n#[cfg(test)]\nmod tests {\n}\n";
        assert_eq!(
            outside_tests(source),
            "#[cfg(test)]\nmod golden;\nfn a() {}\n"
        );
    }
}
