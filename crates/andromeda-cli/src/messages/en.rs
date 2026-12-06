//! English catalog. The default language (T10 §4.4).

use std::fmt::Write as _;

use super::{Code, Membership, Msg, Step, Who};

fn who(who: &Who) -> String {
    match (who.uid, &who.user) {
        (Some(uid), Some(user)) => format!("uid={uid}({user})"),
        (Some(uid), None) => format!("uid={uid}"),
        (None, _) => "an unknown uid".to_owned(),
    }
}

fn principal_unknown(identity: &Who, membership: Membership) -> String {
    let head = format!(
        "andromedad does not recognize the current identity: {}",
        who(identity)
    );
    match (membership, &identity.user) {
        (Membership::Active, _) => format!(
            "{head}, although this process is in the andromeda-operators group. andromedad \
             caches group memberships for 60 seconds: retry in a minute. If it persists, \
             andromedad resolves accounts from another database than this machine's files; \
             ask an administrator."
        ),
        (Membership::NeedsRelogin, _) => format!(
            "{head}. The account is in the andromeda-operators group, but this login session \
             started before it was added: log in again (or start a new session with `newgrp \
             andromeda-operators`), or run this command with sudo."
        ),
        (Membership::NotMember, Some(user)) => format!(
            "{head} is not root and not in the andromeda-operators group. Ask an administrator \
             to run `usermod -aG andromeda-operators {user}` and log in again, or run this \
             command with sudo."
        ),
        (Membership::NotMember, None) => format!(
            "{head} is not root and not in the andromeda-operators group. This uid has no entry \
             in /etc/passwd (a directory account?): ask an administrator to add it to the \
             andromeda-operators group, then log in again; or run this command with sudo."
        ),
    }
}

fn stopped(since: Option<&str>, by: Option<&str>) -> String {
    let when = match (since, by) {
        (Some(since), Some(by)) => format!(" (since {since}, triggered by {by})"),
        (Some(since), None) => format!(" (since {since})"),
        (None, Some(by)) => format!(" (triggered by {by})"),
        (None, None) => String::new(),
    };
    format!("The system is in emergency stop{when}. Resume it with `andromeda resume`.")
}

fn whoami_line(principal: &str, uid: Option<u32>, listener: Option<&str>) -> String {
    let mut line = principal.to_owned();
    let mut details = Vec::new();
    if let Some(uid) = uid {
        details.push(format!("uid {uid}"));
    }
    if let Some(listener) = listener {
        details.push(format!("listener {listener}"));
    }
    if !details.is_empty() {
        let _ = write!(line, " ({})", details.join(", "));
    }
    line
}

fn code(code: Code) -> &'static str {
    match code {
        Code::BadRequest => "andromedad rejected the request as malformed.",
        Code::ExecNotAuthorized => {
            "This execution has no allowing decision: authorize the call first."
        }
        Code::HostManaged => {
            "On this platform the host app manages the keys: add or remove them there, not in \
             the guest."
        }
        Code::NotFound => "No such object: check the id.",
        Code::AlreadyExists => "It already exists.",
        Code::RevisionConflict => {
            "It changed meanwhile (or is no longer pending): fetch it again and retry."
        }
        Code::GenerationConflict => {
            "The system moved to another generation meanwhile: review the current generation \
             and propose again."
        }
        Code::ApprovalDigestMismatch => {
            "The item changed or was replaced since you looked at it: open it again and \
             confirm what it says now."
        }
        Code::InvalidTask => "The task is not valid.",
        Code::InvalidChange => "The change did not pass validation.",
        Code::ApprovalRequired => {
            "This needs an approval first: find it with `andromeda approvals list`, decide \
             it, then retry."
        }
        Code::SecretMissing => {
            "The key it needs is not stored: add it with `andromeda keys add <provider>`."
        }
        Code::ProviderUnknown => "No such provider is registered.",
        Code::PostureViolation => {
            "The current isolation posture does not allow this: see `andromeda doctor`."
        }
        Code::ActionMismatch => {
            "What would run differs from what was authorized, so it was not run."
        }
        Code::AuthorizationStale => {
            "The authorization is too old to execute: authorize the call again."
        }
        Code::BudgetExhausted => "The budget is exhausted: see `andromeda usage`.",
        Code::LimitExceeded => {
            "A count limit was reached (sessions, pending items and the like): finish or \
             close some first."
        }
        Code::SandboxUnavailable => {
            "No sandbox backend is available and degrading is not allowed: see `andromeda \
             doctor`."
        }
        Code::StorageUnavailable => {
            "The state volume cannot be written (a full disk?), so nothing that must be \
             audited can run: free space, then see `andromeda doctor`."
        }
        Code::InternalError => {
            "andromedad failed internally: see its log, or run `andromeda doctor`."
        }
    }
}

fn step(step: Step) -> &'static str {
    match step {
        Step::Connect => "connect to",
        Step::Configure => "configure the connection to",
        Step::Send => "send the request to",
        Step::Read => "read the response from",
        Step::ReceiveWhole => "receive the whole response from",
        Step::Resolve => "resolve",
        Step::Other(action) => action,
    }
}

fn http_failed(request: &str, status: u16, code: Option<&str>) -> String {
    let code = code.map(|code| format!(" {code}")).unwrap_or_default();
    format!("andromedad refused {request}: HTTP {status}{code}.")
}

// One arm per message: the length is the catalog itself.
#[allow(clippy::too_many_lines)]
pub(super) fn render(message: &Msg) -> String {
    match message {
        Msg::PrincipalUnknown {
            who: identity,
            membership,
        } => principal_unknown(identity, *membership),
        Msg::NeedsOperatorTool { who: identity } => format!(
            "This command needs an operator. The current process is identified as tool ({}) \
             — the agent's working identity, which by design cannot approve, enter keys, roll \
             back or stop the system. Run it as an operator in a separate terminal, an SSH \
             session or a container exec.",
            who(identity)
        ),
        Msg::NeedsOperatorHarness { who: identity } => format!(
            "This command needs an operator. The current process is identified as harness \
             ({}). LISA and its child processes may propose changes and read their own \
             sessions' records, but cannot decide.",
            who(identity)
        ),
        Msg::OperatorNotAllowed => "Operators cannot call this endpoint: it belongs to another \
                                    principal (the harness, or the host app)."
            .to_owned(),
        Msg::Refused { reason, evidence } => {
            let mut text = if reason == "agent_surface" {
                "andromedad refused this from the agent's own desktop or terminal: an operator \
                 decision must come from a separate terminal, an SSH session, a container exec \
                 or the host app."
                    .to_owned()
            } else {
                format!("andromedad refused this request (reason: {reason}).")
            };
            if let Some(evidence) = evidence {
                let _ = write!(text, " Evidence: {evidence}.");
            }
            text
        }
        Msg::NeedsOperatorOther {
            principal,
            who: identity,
        } => format!(
            "This command is not available to the {principal} principal ({}). Run it as an \
             operator.",
            who(identity)
        ),
        Msg::Ring0Immutable => "This change touches the trust kernel itself and cannot go \
                                through the change pipeline; it is only updated with a release."
            .to_owned(),
        Msg::Stopped { since, by } => stopped(since.as_deref(), by.as_deref()),
        Msg::DaemonSaid { message } => format!("andromedad said: {message}"),
        Msg::WhoamiLine {
            principal,
            uid,
            listener,
        } => whoami_line(principal, *uid, listener.as_deref()),
        Msg::VersionCli {
            version,
            commit,
            target,
        } => format!("andromeda {version} (commit {commit}, {target})"),
        Msg::VersionDaemon { version } => format!("andromedad {version}"),
        Msg::VersionDaemonUnreachable => "andromedad: not reachable".to_owned(),
        Msg::VersionDaemonMismatch { found } => format!(
            "andromedad: answers with control API version {}, this CLI speaks version {}; \
             install matching versions",
            found.as_deref().unwrap_or("(none)"),
            crate::client::API_VERSION
        ),
        Msg::VersionDaemonRefused { status } => {
            format!("andromedad: reachable, but refused to tell its version (HTTP {status})")
        }
        Msg::VersionDaemonFailed => {
            "andromedad: reachable, but its answer did not carry a version".to_owned()
        }
        Msg::Code { code: which } => code(*which).to_owned(),
        Msg::HttpFailed {
            request,
            status,
            code,
        } => http_failed(request, *status, code.as_deref()),
        Msg::SocketMissing { path } => format!(
            "cannot find the control interface {path}: andromedad is not running, or \
             ANDROMEDA_SOCKET points at the wrong place. Run `andromeda doctor` first; if the \
             daemon will not start, use `sudo andromeda rescue`"
        ),
        Msg::NotListening { path } => format!(
            "the socket file {path} exists but nothing is listening: andromedad has exited. \
             Check the andromedad log, or run `sudo andromeda rescue`"
        ),
        Msg::ConnectFailed { target, error } => {
            format!("cannot connect to andromedad at {target}: {error}")
        }
        Msg::TimedOut {
            target,
            step: which,
        } => format!(
            "timed out trying to {} andromedad at {target}; the daemon may be overloaded or \
             stuck. Run `andromeda doctor`",
            step(*which)
        ),
        Msg::TransportFailed {
            target,
            step: which,
            error,
        } => format!("could not {} andromedad at {target}: {error}", step(*which)),
        Msg::ClosedWithoutAnswer { target } => format!(
            "andromedad at {target} closed the connection without answering; it may have \
             restarted. Retry, or run `andromeda doctor`"
        ),
        Msg::StreamInterrupted { target, reason } => format!(
            "the stream from andromedad at {target} was interrupted ({reason}); the outcome of \
             the operation is unknown, check the audit log"
        ),
        Msg::ApiVersionMismatch { target, found } => format!(
            "the CLI and andromedad do not match: this CLI ({}) speaks control API v{}, but \
             {target} answered with API version {}. Install matching versions of andromeda and \
             andromedad",
            env!("CARGO_PKG_VERSION"),
            crate::client::API_VERSION,
            found.as_deref().unwrap_or("(none)")
        ),
        Msg::UnreadableResponse { detail } | Msg::InvalidRequest { detail } => detail.clone(),
    }
}
