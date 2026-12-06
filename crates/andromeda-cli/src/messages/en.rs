//! English catalog. The default language (T10 §4.4).

use std::fmt::Write as _;

use super::{AuditMsg, Code, KeysMsg, Membership, Msg, OpsMsg, Step, ViewMsg, Who};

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
        Msg::Keys(message) => keys(message),
        Msg::Ops(message) => ops(message),
        Msg::Audit(message) => audit(message),
        Msg::View(message) => view(message),
    }
}

fn http(status: Option<u16>) -> String {
    status
        .map(|status| format!(" (HTTP {status})"))
        .unwrap_or_default()
}

fn probe_failed(provider: &str, kind: &str, status: Option<u16>, message: &str) -> String {
    let http = http(status);
    match kind {
        "auth_failed" => format!(
            "{provider} ✘ authentication failed{http}: the key is invalid or revoked. Enter it \
             again with `andromeda keys add {provider}`."
        ),
        "network" => format!(
            "{provider} ✘ network error: {message}. Check this machine's DNS and outbound \
             network; the key itself was not checked."
        ),
        "timeout" => {
            format!("{provider} ✘ no answer in time: {message}. The key itself was not checked.")
        }
        "rate_limited" => format!(
            "{provider} ✘ rate limited{http}: the provider accepted the key but is throttling \
             it now."
        ),
        "not_found" => format!(
            "{provider} ✘ the provider did not find what the probe asked for{http}: {message}"
        ),
        "secret_missing" => format!("{provider} ✘ no key is stored for it."),
        "disabled" => {
            format!("{provider} ✘ the provider is not enabled; run `andromeda setup` to choose it.")
        }
        _ => format!("{provider} ✘ the provider answered with an error{http}: {message}"),
    }
}

// One arm per message.
#[allow(clippy::too_many_lines)]
fn keys(message: &KeysMsg) -> String {
    match message {
        KeysMsg::OnCommandLine => "A key is not accepted on the command line: it would stay in \
                                   the shell history and the process list. Drop that argument \
                                   and type the key when asked, or use --stdin or --from-file. \
                                   Consider removing that line from your shell history."
            .to_owned(),
        KeysMsg::NeedsInput => "No terminal to type the key on: pass it with --stdin or \
                                --from-file <PATH>."
            .to_owned(),
        KeysMsg::Prompt {
            provider: Some(provider),
        } => format!("{provider} API key (input is not echoed): "),
        KeysMsg::Prompt { provider: None } => "API key (input is not echoed): ".to_owned(),
        KeysMsg::Empty => "The key is empty.".to_owned(),
        KeysMsg::TooLong => "The key is longer than 8192 bytes.".to_owned(),
        KeysMsg::BadByte { position } => format!(
            "The key contains a space or an invisible character (byte {position}). Copy it \
             again and retry."
        ),
        KeysMsg::FileExposed => "The key file can be read by its group or by others: make it \
                                 readable by its owner only (chmod 600) and retry."
            .to_owned(),
        KeysMsg::FileUnreadable { error } => format!("cannot read the key file: {error}"),
        KeysMsg::DeleteFile => {
            "The key is stored; delete the key file now, it is no longer needed.".to_owned()
        }
        KeysMsg::BadProvider => "The provider argument is not a provider id (lowercase letters, \
                                 digits and -, starting with a letter, at most 32). If you typed \
                                 the key there, it was not sent or shown: remove it from your \
                                 shell history."
            .to_owned(),
        KeysMsg::BadName => "The name is not a key name (lowercase letters, digits and _, \
                             starting with a letter, at most 64). If you typed the key there, it \
                             was not sent or shown: remove it from your shell history."
            .to_owned(),
        KeysMsg::ProviderUnverified => "andromedad does not list its providers yet, and this is \
                                        not a provider Andromeda ships: give the key's name \
                                        with --name to store it anyway."
            .to_owned(),
        KeysMsg::StdinIsTerminal => "--stdin reads a key that is piped or redirected; on a \
                                     terminal it would show what you type. Leave --stdin out to \
                                     be asked without echo."
            .to_owned(),
        KeysMsg::ProviderNotRegistered { registered } => {
            if registered.is_empty() {
                "This provider is not registered. No provider is registered.".to_owned()
            } else {
                format!(
                    "This provider is not registered. Registered: {}.",
                    registered.join(", ")
                )
            }
        }
        KeysMsg::ProvidersUnchecked {
            provider: Some(provider),
        } => format!(
            "andromedad does not list its providers yet, so whether {provider} is registered \
             was not checked."
        ),
        KeysMsg::ProvidersUnchecked { provider: None } => "andromedad does not list its \
                                                           providers yet, so whether this \
                                                           provider is registered was not \
                                                           checked."
            .to_owned(),
        KeysMsg::ProviderDisabled { provider } => format!(
            "Provider {provider} is not enabled. Run `andromeda setup` and choose it to enable \
             it."
        ),
        KeysMsg::NameNotReferenced {
            provider,
            referenced,
        } => format!(
            "{provider} references {referenced}; --name only stores the key under the name given \
             and does not change the reference (that takes a change to providers.toml)."
        ),
        KeysMsg::ProbeSkipped {
            provider: Some(provider),
        } => format!(
            "Not probed: a probe of {provider} tests the key it references, not the one just \
             stored."
        ),
        KeysMsg::ProbeSkipped { provider: None } => "Not probed: a probe of the provider tests \
                                                     the key it references, not the one just \
                                                     stored."
            .to_owned(),
        KeysMsg::ReplacePrompt { name, set_at } => match set_at {
            Some(at) => format!("{name} already exists (set {at}). Replace it? [y/N] "),
            None => format!("{name} already exists. Replace it? [y/N] "),
        },
        KeysMsg::ExistsNeedsYes { name } => format!(
            "{name} already exists. To replace it without a terminal to confirm on, pass --yes."
        ),
        KeysMsg::Cancelled => "Cancelled; nothing was changed.".to_owned(),
        KeysMsg::Stored {
            name: Some(name),
            created: true,
        } => format!("Stored as {name}."),
        KeysMsg::Stored {
            name: Some(name),
            created: false,
        } => format!("Replaced {name}."),
        KeysMsg::Stored {
            name: None,
            created: true,
        } => "Stored under the name given with --name.".to_owned(),
        KeysMsg::Stored {
            name: None,
            created: false,
        } => "Replaced the key under the name given with --name.".to_owned(),
        KeysMsg::ProbePassed {
            provider,
            status,
            latency_ms,
        } => {
            let mut details = Vec::new();
            if let Some(status) = status {
                details.push(format!("HTTP {status}"));
            }
            if let Some(latency) = latency_ms {
                details.push(format!("{latency} ms"));
            }
            if details.is_empty() {
                format!("Probing {provider} … passed")
            } else {
                format!("Probing {provider} … passed ({})", details.join(", "))
            }
        }
        KeysMsg::ProbeFailed {
            provider,
            kind,
            status,
            message,
        } => probe_failed(provider, kind, *status, message),
        KeysMsg::ProbeUnavailable { provider } => format!(
            "andromedad cannot probe providers yet, so the key for {provider} was stored but \
             not checked."
        ),
        KeysMsg::Header => "NAME\tPROVIDERS\tUPDATED\tLAST PROBE".to_owned(),
        KeysMsg::CellPassed => "passed".to_owned(),
        KeysMsg::CellFailed { status, kind } => match status {
            Some(status) => format!("failed: HTTP {status}"),
            None => format!("failed: {kind}"),
        },
        KeysMsg::CellNotProbed => "not probed".to_owned(),
        KeysMsg::CellUnreferenced => "— (unreferenced)".to_owned(),
        KeysMsg::Footer { count } => format!(
            "{count} {}. Key values are never shown anywhere.",
            if *count == 1 { "key" } else { "keys" }
        ),
        KeysMsg::NotFound { stored } => {
            if stored.is_empty() {
                "No key has that name; no key is stored.".to_owned()
            } else {
                format!("No key has that name. Stored: {}.", stored.join(", "))
            }
        }
        KeysMsg::RemoveImpact { name, providers } => {
            if providers.is_empty() {
                format!("Will delete {name}. No provider uses it.")
            } else {
                format!(
                    "Will delete {name}. Providers left without a key: {}; requests to them \
                     will fail with secret_missing.",
                    providers.join(", ")
                )
            }
        }
        KeysMsg::RemovePrompt => "Deleting cannot be undone (rolling back a generation does not \
                                  restore keys). Continue? [y/N] "
            .to_owned(),
        KeysMsg::RemoveNeedsYes { name } => format!(
            "Deleting {name} needs a confirmation: pass --yes when there is no terminal to \
             confirm on."
        ),
        KeysMsg::Removed { name } => format!("Deleted {name}."),
    }
}

fn ops(message: &OpsMsg) -> String {
    match message {
        OpsMsg::ServicesHeader => "NAME\tACCOUNT\tSTATE\tPID\tUPTIME\tRESTARTS\tMEMORY".to_owned(),
        OpsMsg::ServicesFooter { count, components } => format!(
            "{count} supervised {}. Internal components: {components}",
            if *count == 1 { "process" } else { "processes" }
        ),
        OpsMsg::Restarting { service, state } => format!("restarting {service} ({state})"),
        OpsMsg::StopOn { since, by } => {
            let mut text = "Emergency stop is on".to_owned();
            match (since, by) {
                (Some(since), Some(by)) => {
                    let _ = write!(text, " (since {since}, by {by})");
                }
                (Some(since), None) => {
                    let _ = write!(text, " (since {since})");
                }
                (None, Some(by)) => {
                    let _ = write!(text, " (by {by})");
                }
                (None, None) => {}
            }
            text.push_str(
                ". Processes running as agent were ended, lisa and the services were stopped, \
                 and the model gateway refuses every request.",
            );
            text
        }
        OpsMsg::StopEffects => {
            "Pending approvals can only be denied while stopped. To resume: `andromeda resume`"
                .to_owned()
        }
        OpsMsg::ReasonDropped { too_long: true } => "the reason is longer than 256 characters \
                                                     and was not recorded; the stop went \
                                                     through without it"
            .to_owned(),
        OpsMsg::ReasonDropped { too_long: false } => {
            "andromedad did not take the reason; the stop went through without it".to_owned()
        }
        OpsMsg::NotStopped => "Andromeda is not in emergency stop; nothing to resume.".to_owned(),
        OpsMsg::ResumePrompt { code } => {
            format!("Type {code} to lift the emergency stop, or press Enter to cancel: ")
        }
        OpsMsg::ResumeCancelled => "Not resumed; the emergency stop stays on.".to_owned(),
        OpsMsg::ResumeNeedsYes => "resuming asks for a confirmation code on a terminal; \
                                   without one, run `andromeda resume --yes`"
            .to_owned(),
        OpsMsg::Resumed => "Emergency stop lifted: lisa and the services start again.".to_owned(),
        OpsMsg::StopIncomplete {
            since,
            by,
            failures,
            detail,
        } => {
            let mut text = format!(
                "The emergency stop is in effect{}, but not every step finished",
                stop_since(since.as_ref(), by.as_ref())
            );
            if failures.is_empty() {
                if let Some(detail) = detail {
                    let _ = write!(text, ": {detail}");
                }
            } else {
                let _ = write!(text, ": {}", failures.join("; "));
            }
            text.push_str(". Check with `andromeda doctor`; `andromeda stop` can be run again.");
            text
        }
        OpsMsg::StopNotOn { detail } => match detail {
            Some(detail) => format!("The emergency stop is NOT in effect: {detail}"),
            None => "andromedad answered, but says the emergency stop is NOT in effect.".to_owned(),
        },
        OpsMsg::StillStopped { since, by, detail } => {
            let mut text = format!(
                "Still in emergency stop{}",
                stop_since(since.as_ref(), by.as_ref())
            );
            if let Some(detail) = detail {
                let _ = write!(text, ": {detail}");
            }
            text.push('.');
            text
        }
        OpsMsg::ResumeIncomplete { detail } => format!(
            "The emergency stop is lifted, but not every step finished: {detail}. Check with \
             `andromeda services list`."
        ),
        OpsMsg::BadService => {
            "That is not a service name; see `andromeda services list`.".to_owned()
        }
    }
}

fn stop_since(since: Option<&String>, by: Option<&String>) -> String {
    match (since, by) {
        (Some(since), Some(by)) => format!(" (since {since}, by {by})"),
        (Some(since), None) => format!(" (since {since})"),
        (None, Some(by)) => format!(" (by {by})"),
        (None, None) => String::new(),
    }
}

fn audit(message: &AuditMsg) -> String {
    match message {
        AuditMsg::NoRecords => "no audit records match".to_owned(),
        AuditMsg::More {
            after_seq: Some(seq),
            ..
        } => format!(
            "more records may match; continue with --after-seq {seq}, keeping the same filters"
        ),
        AuditMsg::More {
            before_seq: Some(seq),
            ..
        } => format!(
            "older records may match; continue with --before-seq {seq}, keeping the same filters"
        ),
        AuditMsg::More { .. } => "more records may match; narrow with --since and --until, or \
                                  page oldest first with --after-seq or --reverse"
            .to_owned(),
        AuditMsg::ScanLimitHit => {
            "andromedad stopped at its scan limit; the records shown may not be all that match"
                .to_owned()
        }
        AuditMsg::Reconnecting { seconds } => {
            format!("andromedad did not answer; trying again in {seconds} s")
        }
    }
}

fn view(message: &ViewMsg) -> String {
    match message {
        ViewMsg::UsageHeader {
            since,
            attribution,
            pricing,
        } => {
            let attribution = match attribution.as_str() {
                "unattributed" => "unattributed (LISA has not declared sessions)".to_owned(),
                "session" => "per session".to_owned(),
                other => other.to_owned(),
            };
            format!(
                "Usage since {since} · session attribution: {attribution} · pricing: {}",
                if *pricing { "on" } else { "off" }
            )
        }
        ViewMsg::BudgetsHeader => "BUDGET\tREQUESTS\tINPUT TOKENS\tOUTPUT TOKENS\tCOST".to_owned(),
        ViewMsg::BudgetToday => "today".to_owned(),
        ViewMsg::BudgetMonth => "this month".to_owned(),
        ViewMsg::BudgetUnattributedToday => "unattributed today".to_owned(),
        ViewMsg::BudgetOriginToday { origin } => format!("{origin} today"),
        ViewMsg::BudgetSession { id } => format!("session {id}"),
        ViewMsg::BudgetOther { scope, key } => format!("{scope} {key}"),
        ViewMsg::Exhausted { dimension } => format!("exhausted: {dimension}"),
        ViewMsg::RowsTitle { by } => match by.as_str() {
            "provider" => "By provider".to_owned(),
            "model" => "By model".to_owned(),
            "session" => "By session".to_owned(),
            "day" => "By day".to_owned(),
            other => format!("By {other}"),
        },
        ViewMsg::RowsHeader { by } => format!(
            "{}\tREQUESTS\tFAILED\tINPUT TOKENS\tCACHED\tOUTPUT TOKENS\tESTIMATED\tCOST",
            match by.as_str() {
                "provider" => "PROVIDER".to_owned(),
                "model" => "MODEL".to_owned(),
                "session" => "SESSION".to_owned(),
                "day" => "DATE".to_owned(),
                other => other.to_ascii_uppercase(),
            }
        ),
        ViewMsg::Total => "total".to_owned(),
        ViewMsg::NoRows => "no model requests in this window".to_owned(),
        ViewMsg::Resets { list } => format!("Resets: {list}"),
        ViewMsg::HarnessHeader => {
            "COMPONENT\tNAME\tRING\tDOMAIN\tSINCE\tSOURCE\tSUMMARY".to_owned()
        }
        ViewMsg::NoComponent { name, known } => {
            format!("this generation has no component {name}; it has: {known}")
        }
        ViewMsg::Generation { generation } => format!("generation {generation}"),
    }
}
