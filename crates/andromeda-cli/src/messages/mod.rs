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
    AlreadyExists,
    RevisionConflict,
    GenerationConflict,
    ApprovalDigestMismatch,
    InvalidTask,
    InvalidChange,
    ApprovalRequired,
    SecretMissing,
    ProviderUnknown,
    PostureViolation,
    ActionMismatch,
    AuthorizationStale,
    BudgetExhausted,
    LimitExceeded,
    SandboxUnavailable,
    StorageUnavailable,
    InternalError,
}

impl Code {
    pub(crate) const ALL: [Self; 21] = [
        Self::BadRequest,
        Self::ExecNotAuthorized,
        Self::HostManaged,
        Self::NotFound,
        Self::AlreadyExists,
        Self::RevisionConflict,
        Self::GenerationConflict,
        Self::ApprovalDigestMismatch,
        Self::InvalidTask,
        Self::InvalidChange,
        Self::ApprovalRequired,
        Self::SecretMissing,
        Self::ProviderUnknown,
        Self::PostureViolation,
        Self::ActionMismatch,
        Self::AuthorizationStale,
        Self::BudgetExhausted,
        Self::LimitExceeded,
        Self::SandboxUnavailable,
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
            Self::AlreadyExists => "already_exists",
            Self::RevisionConflict => "revision_conflict",
            Self::GenerationConflict => "generation_conflict",
            Self::ApprovalDigestMismatch => "approval_digest_mismatch",
            Self::InvalidTask => "invalid_task",
            Self::InvalidChange => "invalid_change",
            Self::ApprovalRequired => "approval_required",
            Self::SecretMissing => "secret_missing",
            Self::ProviderUnknown => "provider_unknown",
            Self::PostureViolation => "posture_violation",
            Self::ActionMismatch => "action_mismatch",
            Self::AuthorizationStale => "authorization_stale",
            Self::BudgetExhausted => "budget_exhausted",
            Self::LimitExceeded => "limit_exceeded",
            Self::SandboxUnavailable => "sandbox_unavailable",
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
    /// `andromeda exec` (T10 §4.6.7).
    Exec(ExecMsg),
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
            Msg::Exec(_) => "Exec",
        }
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

    const EXEC_VARIANTS: usize = 12;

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

    /// Every variant name, so a missing sample is reported by name.
    const VARIANTS: [&str; 29] = [
        "PrincipalUnknown",
        "NeedsOperatorTool",
        "NeedsOperatorHarness",
        "OperatorNotAllowed",
        "Refused",
        "NeedsOperatorOther",
        "Ring0Immutable",
        "Stopped",
        "DaemonSaid",
        "WhoamiLine",
        "VersionCli",
        "VersionDaemon",
        "VersionDaemonUnreachable",
        "VersionDaemonMismatch",
        "VersionDaemonRefused",
        "VersionDaemonFailed",
        "Code",
        "HttpFailed",
        "SocketMissing",
        "NotListening",
        "ConnectFailed",
        "TimedOut",
        "TransportFailed",
        "ClosedWithoutAnswer",
        "StreamInterrupted",
        "ApiVersionMismatch",
        "UnreadableResponse",
        "InvalidRequest",
        "Exec",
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
        samples.extend(exec_samples().into_iter().map(Msg::Exec));
        samples
    }

    fn catalog(lang: Lang) -> String {
        let mut text = String::new();
        for message in samples() {
            let label = match &message {
                Msg::Code { code } => format!("Code {}", code.wire()),
                Msg::Exec(exec) => format!("Exec::{}", exec_variant(exec)),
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
        assert_eq!(sampled.len(), EXEC_VARIANTS, "{sampled:?}");
    }

    #[test]
    fn every_variant_has_a_sample() {
        let sampled: BTreeSet<&str> = samples().iter().map(variant).collect();
        let all: BTreeSet<&str> = VARIANTS.into_iter().collect();
        assert_eq!(sampled, all);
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
                Msg::VersionDaemon { .. } | Msg::WhoamiLine { listener: None, .. }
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
    const PLANNED: [(&str, &str); 6] = [
        ("approvals", "T10-12"),
        ("doctor", "T10-6"),
        ("keys", "T10-5"),
        ("rescue", "T10-17"),
        ("resume", "T10-11"),
        ("usage", "T10-11"),
    ];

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
