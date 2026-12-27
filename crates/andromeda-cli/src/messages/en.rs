//! English catalog. The default language (T10 §4.4).

use std::fmt::Write as _;

use super::{
    ApprovalsMsg, AuditMsg, BasisSignal, ChainProblem, ChangeMsg, ChatMsg, Code, ConsoleMsg,
    ConsoleState, DoctorMsg, ExecEnd, ExecMsg, FootprintItem, FootprintNote, GenMsg, GenSource,
    KeysMsg, Membership, Msg, OpsMsg, RescueMsg, RescueTarget, SessionMsg, StateMsg, StateResumed,
    Step, ViewMsg, Who, bytes, grouped,
};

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
        Code::GenerationUnknown => {
            "No such generation: it never existed, or was pruned. Nothing was changed."
        }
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
        Code::NothingToRollBack => {
            "Nothing to roll back: that generation is current, or has the same content."
        }
        Code::DriftPending => {
            "Files were changed outside the change pipeline and are not adopted yet: \
             andromedad adopts or reverts them first. Try again once the drift scan has run or \
             the start's verification is done; see `andromeda doctor`."
        }
        Code::RecoveryPending => {
            "Another activation is settling, or an earlier one was interrupted: try again \
             shortly. If it persists, andromedad recovers it when it next starts."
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
        Code::PackageFailed => {
            "The package step failed, so nothing took effect; the message says which step. See \
             `andromeda doctor`."
        }
        Code::SandboxUnavailable => {
            "No sandbox backend is available and degrading is not allowed: see `andromeda \
             doctor`."
        }
        Code::ToolHomeUnavailable => {
            "The tool account's home (<workspace>/.home) is not usable, so no executor run can \
             start: `andromeda doctor` says why and how to fix it."
        }
        Code::ApplyUnavailable => {
            "The approved change cannot take effect right now; it stays approved."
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
        // `not_wired` with a part: only that part cannot apply yet, not
        // the whole build (coordinator, 2026-12-13).
        Msg::ApplyUnavailable {
            reason: Some(reason),
            part: Some(part),
        } if reason == "not_wired" => {
            format!("This build cannot yet apply changes to {part}; the change stays approved.")
        }
        Msg::ApplyUnavailable { reason, part } => {
            let base = match reason.as_deref() {
                Some("not_wired") => "This build of andromedad cannot apply changes yet: the \
                                  change stays approved. Applying it again will not help until \
                                  a build that can apply changes is installed."
                    .to_owned(),
                Some("components_not_ready") => {
                    "The kernel's parts are not up yet: the change stays \
                                             approved. Apply it again shortly; see `andromeda \
                                             doctor`."
                        .to_owned()
                }
                Some(other) => format!(
                    "The approved change cannot take effect right now (reason: {other}); it stays \
                 approved."
                ),
                None => "The approved change cannot take effect right now; it stays approved."
                    .to_owned(),
            };
            match part {
                Some(part) => format!("{base} The part that cannot take effect: {part}."),
                None => base,
            }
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
        Msg::Gen(message) => generation(message),
        Msg::Change(message) => change(message),
        Msg::Session(message) => session(message),
        Msg::Console(message) => console(message),
        Msg::Ops(message) => ops(message),
        Msg::Approvals(message) => approvals(message),
        Msg::Audit(message) => audit(message),
        Msg::View(message) => view(message),
        Msg::Chat(message) => chat(message),
        Msg::Exec(message) => exec(message),
        Msg::Doctor(message) => doctor(message),
        Msg::Rescue(message) => rescue(message),
        Msg::State(message) => state(message),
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

fn chat(message: &ChatMsg) -> String {
    match message {
        ChatMsg::Ready { address } => {
            format!("LISA is ready. It listens on {address}, inside this machine only.")
        }
        ChatMsg::Forward => "To talk to it, run this on the computer that runs the container (it \
                             needs socat), with the container's name in place of <container>:"
            .to_owned(),
        ChatMsg::Browse => "While it runs, open http://127.0.0.1:5757/ in a browser there. Ctrl-C \
                            ends it."
            .to_owned(),
        ChatMsg::Exposure => "As long as it runs, every user and program of that computer can \
                              talk to LISA as you: stop it when you are done, and do not let it \
                              listen on another address than 127.0.0.1."
            .to_owned(),
        ChatMsg::Approvals => "What Andromeda asks you is answered in `andromeda console`, never \
                               in the conversation."
            .to_owned(),
        ChatMsg::PipeTerminal => "chat pipe carries a browser's connection, not a terminal: run \
                                  it from a forwarder, with `docker exec -i` (not `-it`). \
                                  `andromeda chat` shows how."
            .to_owned(),
        ChatMsg::NotReady { state, detail } => format!(
            "LISA is not ready (it is {state}{}). `andromeda services list` shows when it is, \
             `andromeda doctor` what is wrong.",
            detail
                .as_ref()
                .map(|detail| format!(": {detail}"))
                .unwrap_or_default()
        ),
        ChatMsg::NotLisa { address } => format!(
            "andromedad says LISA is ready, but {address} could not be confirmed as LISA's own \
             port, so nothing was sent to it. Try again in a few seconds; if it stays, see \
             `andromeda doctor`."
        ),
        ChatMsg::ConnectFailed { address, error } => {
            format!("could not connect to LISA at {address}: {error}")
        }
        ChatMsg::Broken { error } => format!("the connection to LISA broke: {error}"),
    }
}

fn exec(message: &ExecMsg) -> String {
    let look_up = |exec: &Option<String>| match exec {
        Some(id) => format!(" Look for exec {id} in the audit log."),
        None => String::new(),
    };
    match message {
        ExecMsg::NotRun => "The command did not run.".to_owned(),
        ExecMsg::Invalid { detail } => {
            format!("the command cannot be sent to the executor: {detail}")
        }
        ExecMsg::Forwarded { signal } => {
            format!("sent SIG{signal} to the command; press Ctrl-C again to kill it")
        }
        ExecMsg::KillSent => "sent SIGKILL to the command; press Ctrl-C again to disconnect \
                              (the executor then kills whatever is left)"
            .to_owned(),
        ExecMsg::SignalFailed { signal, detail } => {
            format!("could not send SIG{signal} to the command: {detail}")
        }
        ExecMsg::Truncated {
            streamed_bytes,
            stdout,
            stderr,
        } => {
            let mut text = "output truncated".to_owned();
            if let Some(bytes) = streamed_bytes {
                let _ = write!(text, " after {bytes} bytes");
            }
            match (stdout, stderr) {
                (Some(stdout), Some(stderr)) => {
                    let _ = write!(
                        text,
                        "; the executor kept the rest in {stdout} and {stderr}"
                    );
                }
                _ => text.push_str("; the executor kept the rest"),
            }
            text
        }
        ExecMsg::SpillDropped { bytes } => {
            format!("{bytes} bytes of output past the executor's spill limit were dropped")
        }
        ExecMsg::SpawnFailed {
            code,
            step,
            message,
        } => format!("the command could not be started ({code} at {step}): {message}"),
        ExecMsg::Ended { end, signal } => {
            let what = match end {
                ExecEnd::Signaled => "the command was killed by a signal".to_owned(),
                ExecEnd::Timeout => "the command reached its time limit and was stopped".to_owned(),
                ExecEnd::CpuLimit => "the command reached its CPU-time limit".to_owned(),
                ExecEnd::Oom => "the command ran out of memory and was killed".to_owned(),
                ExecEnd::Killed => "the command was killed on request".to_owned(),
                ExecEnd::Stopped => "the command was ended by an emergency stop".to_owned(),
                ExecEnd::PostureChanged => "the command was stopped because a new personal data \
                                            mount appeared and the sandbox is rebuilt"
                    .to_owned(),
                ExecEnd::ClientDisconnected => {
                    "the executor stopped the command because this client went quiet".to_owned()
                }
                ExecEnd::HelperLost => {
                    "the executor lost its sandbox helper; the command's outcome is unknown"
                        .to_owned()
                }
                ExecEnd::Other(reason) => format!("the command ended: {reason}"),
            };
            match signal {
                Some(signal) => format!("{what} (SIG{signal})"),
                None => what,
            }
        }
        ExecMsg::Interrupted { exec, detail } => format!(
            "the exec stream broke off ({detail}); the command's outcome is unknown.{}",
            look_up(exec)
        ),
        ExecMsg::NoExit { exec } => format!(
            "the exec stream ended without an exit event; the command's outcome is unknown.{}",
            look_up(exec)
        ),
        ExecMsg::Undecodable { exec } => format!(
            "the executor sent output that could not be decoded; the CLI stopped reading, and \
             the command's outcome is unknown.{}",
            look_up(exec)
        ),
    }
}

fn list(items: &[String]) -> String {
    items.join(", ")
}

/// How the posture block names a boundary signal (T07 §4.3.1).
fn signal(signal: &BasisSignal) -> String {
    let observed = &signal.observed;
    let what = match signal.id.as_str() {
        "pid1_andromeda_init" => "PID 1 is andromeda-init".to_owned(),
        "dockerenv" | "containerenv" => observed.clone(),
        "k8s_serviceaccount" => "a Kubernetes service account".to_owned(),
        "userns_mapped" => "a mapped user namespace".to_owned(),
        "overlay_root" => format!("the root is {observed}"),
        "cgroupns_root" => "a cgroup namespace root".to_owned(),
        // Declared by the deployment configuration, corroborated by a
        // virtio device (T07 §4.3.1).
        "host_channel_vsock" => {
            return format!(
                "the vsock host channel ({}, declared by the deployment configuration)",
                signal.reliability
            );
        }
        "dmi_vm_vendor" | "dmi_physical" => format!("DMI: {observed}"),
        "xen_hypervisor" => format!("hypervisor {observed}"),
        "virtio_bus" => "a virtio bus".to_owned(),
        "dt_virt" => format!("device tree: {observed}"),
        "cpuinfo_hypervisor" => "the hypervisor CPU flag".to_owned(),
        other => other.to_owned(),
    };
    format!("{what} ({})", signal.reliability)
}

/// A limit's source, as the posture block shows it.
fn source(source: &str) -> String {
    match source {
        "cgroup_v2" => "cgroup v2".to_owned(),
        "cgroup_v1" => "cgroup v1".to_owned(),
        "meminfo" => "MemTotal".to_owned(),
        "online_cpus" => "online CPUs".to_owned(),
        "unknown" => "source unknown".to_owned(),
        other => other.to_owned(),
    }
}

/// A list the posture block shows: unknown when missing or unreadable,
/// `none` when empty.
fn list_or_none(items: Option<&[String]>) -> String {
    match items {
        None => "unknown".to_owned(),
        Some([]) => "none".to_owned(),
        Some(items) => items.join(", "),
    }
}

/// The note on a factory update's count when it had no earlier list.
fn inexact(exact: bool) -> &'static str {
    if exact {
        ""
    } else {
        " (the update had no earlier factory list, so this may count files it did not change)"
    }
}

/// The note when a later generation is current: what the update did then.
fn later(since: Option<u64>) -> String {
    since.map_or_else(String::new, |now| {
        format!(
            "; that was then: generation {now} is current now, and whether they still differ is \
             not checked"
        )
    })
}

/// A number, or "unknown".
fn known(value: Option<u64>) -> String {
    value.map_or_else(|| "unknown".to_owned(), |v| v.to_string())
}

fn or_unknown(value: Option<&str>) -> &str {
    value.unwrap_or("unknown")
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
        KeysMsg::FileNotOwned => "The key file belongs to another user: it must be yours or root's."
            .to_owned(),
        KeysMsg::SetupNeedsFlags => "setup --non-interactive needs --provider and --key-file."
            .to_owned(),
        KeysMsg::SetupStopped => "Andromeda is in emergency stop: nothing was written. Resume it \
                                  first (`andromeda resume`)."
            .to_owned(),
        KeysMsg::SetupNotServed { what, stored } => {
            if *stored {
                format!(
                    "This andromedad does not serve {what} yet: the key is stored; the routes are \
                     unchanged."
                )
            } else {
                format!("This andromedad does not serve {what} yet: nothing was written.")
            }
        }
        KeysMsg::SetupNotEnabled { provider } => format!(
            "Provider {provider} is not enabled: setup --non-interactive does not enable providers \
             (the interactive wizard will). Nothing was written."
        ),
        KeysMsg::SetupNeedsModel { provider } => format!(
            "--model is needed: the built-in registry suggests no model for {provider}. Nothing was \
             written."
        ),
        KeysMsg::SetupUnroutable { provider, prefix } => format!(
            "LISA cannot route this model to {provider} (it recognises the provider by the {prefix} \
             prefix). Choose another model. Nothing was written."
        ),
        KeysMsg::SetupModelNotListed { provider, model } => format!(
            "{model} is not in the model list {provider} returned: the key is stored, the routes \
             are unchanged (the activation's model.route check would fail)."
        ),
        KeysMsg::SetupRoutesKept => "Routes exist and no --model was given: only the key was stored; \
                                     the routes are unchanged."
            .to_owned(),
        KeysMsg::SetupActivated {
            generation,
            provider,
            model,
            change,
        } => format!(
            "Generation {} is active (change {change}): chat · plan · execute · triage · summarize → \
             {provider} {model}. It passed its verification.",
            generation.map_or_else(|| "?".to_owned(), |g| g.to_string())
        ),
        KeysMsg::SetupNeedsApproval {
            change,
            reasons,
            approval,
            again,
            stored,
            enabling,
        } => {
            let earlier = if *again {
                " The same change was already waiting from an earlier run, so this run's copy was \
                 withdrawn."
            } else {
                ""
            };
            let approve = approval.as_ref().map_or_else(
                || "the change's approval (`andromeda approvals list` shows it)".to_owned(),
                |approval| format!("it with `andromeda approvals approve {approval}`"),
            );
            let why = enabling.as_ref().map_or_else(String::new, |provider| {
                format!(
                    " Enabling {provider} is a Ring 1 loosening, which T02 lets through without \
                     asking only under full principal separation."
                )
            });
            let kept = if *stored {
                "The key is stored; the routes change once the change is applied."
            } else {
                "The routes change once the change is applied."
            };
            format!(
                "andromedad asks for an approval of change {change} ({reasons}); the change is left \
                 waiting.{earlier}{why} Approve {approve}, then apply it with `andromeda change apply \
                 {change}`. {kept}"
            )
        }
        KeysMsg::SetupRefused {
            change,
            reasons,
            stored,
        } => {
            let kept = if *stored {
                "the key is stored; the routes are unchanged."
            } else {
                "the routes are unchanged."
            };
            format!("andromedad refused change {change} ({reasons}): {kept}")
        }
        KeysMsg::SetupRolledBack {
            change,
            reason,
            stored,
        } => {
            let kept = if *stored {
                "The key is stored; the routes are as they were."
            } else {
                "The routes are as they were."
            };
            format!(
                "Change {change} was rolled back: the new generation failed its verification \
                 ({reason}). {kept}"
            )
        }
        KeysMsg::SetupProvidersNotFactory {
            change,
            withdrawn,
            stored,
        } => {
            let state = if *withdrawn {
                "The change was withdrawn".to_owned()
            } else {
                format!(
                    "The change could not be withdrawn: it stays approved and unapplied (POST \
                     /v2/changes/{change}/withdraw withdraws it)"
                )
            };
            let kept = if *stored { " The key is stored." } else { "" };
            format!(
                "Enabling the provider replaces the whole of models/providers.toml, and the \
                 preview of change {change} would remove settings from it, not only comments (or could not be read): \
                 setup does not replace a file that holds more than the factory's. {state}; \
                 nothing was applied.{kept} To enable the provider, change models/providers.toml \
                 with `andromeda change propose`."
            )
        }
        KeysMsg::SetupSuperseded { change } => format!(
            "Another generation was activated while change {change} waited: it was not applied. \
             Run the command again."
        ),
        KeysMsg::SetupUnverified {
            generation,
            change,
            code,
        } => format!(
            "Generation {} (change {change}) was applied, but its verification failed and it could \
             not be rolled back ({code}): the current generation needs a person. `andromeda doctor` \
             shows what fails; `sudo andromeda rescue rollback --last-good` returns to the last \
             good generation.",
            generation.map_or_else(|| "?".to_owned(), |g| g.to_string())
        ),
        KeysMsg::SetupUnknown { change, why } => format!(
            "Change {change} was submitted, but what became of it is not known ({why}): \
             `andromeda doctor` shows the current generation."
        ),
        KeysMsg::SetupNeedsTerminal => "setup asks its questions on a terminal; in a script use setup --non-interactive.".to_owned(),
        KeysMsg::WizardTitle { version, first } => if *first { format!("Andromeda {version} · first configuration") } else { format!("Andromeda {version} · configuration") },
        KeysMsg::WizardIdentity { principal, uid } => match uid { Some(uid) => format!("Identity   {principal} (uid {uid})"), None => format!("Identity   {principal}") },
        KeysMsg::WizardPostureNote { config } => format!("           setup does not change the posture. To tighten it to personal: set [posture] force_kind in {config}, then restart andromedad."),
        KeysMsg::WizardState { keys, routed } => format!("Now       {}, {}.", if *keys == 0 { "no key stored".to_owned() } else { format!("{keys} provider(s) with a key") }, if *routed { "a default model is set" } else { "no default model" }),
        KeysMsg::WizardStep { step, total } => format!("Step {step} of {total}  {}", match step { 1 => "choose providers (andromeda keys add adds more later)", 2 => "enter the keys", 3 => "choose the default model", _ => "confirm" }),
        KeysMsg::WizardProviderRow {
            index,
            display,
            id,
            enabled,
            menu,
        } => {
            let hint = match (enabled, menu) {
                (true, _) => "",
                (false, false) => "   not enabled; enabled in step 4 if it becomes the default provider",
                (false, true) => {
                    "   not enabled; storing a key does not enable it (2 makes it the default and \
                     enables it)"
                }
            };
            format!("  {index}) {display:<24} {id}{hint}")
        }
        KeysMsg::WizardEnableNeedsApproval { separation } => format!(
            "With principal separation {separation}, enabling a provider needs an approval: setup \
             leaves that change waiting and says how to approve and apply it (exit 6)."
        ),
        KeysMsg::WizardKeepsKey { name } => format!("{name} is kept as it is."),
        KeysMsg::WizardKeyNotDeleted { name } => {
            format!("andromedad did not delete {name}: it is still stored.")
        }
        KeysMsg::WizardChooseProviders => "Numbers, several separated by commas: ".to_owned(),
        KeysMsg::WizardBadChoice => "Not one of the choices; try again.".to_owned(),
        KeysMsg::WizardNoKeyNeeded { provider } => format!("{provider} needs no key."),
        KeysMsg::WizardRetryOptions { provider } => format!(
            "  r) type it again   k) keep it and go on (check later with andromeda keys test \
             {provider})   s) delete this key and skip the provider"
        ),
        KeysMsg::WizardRetryPrompt => "Choose [r]: ".to_owned(),
        KeysMsg::WizardNoKeyedProvider => "No chosen provider has a key: there is no default model to choose.".to_owned(),
        KeysMsg::WizardDefaultProvider { names } => format!(
            "Default provider  {}",
            names
                .iter()
                .enumerate()
                .map(|(i, n)| format!("{}) {n}", i + 1))
                .collect::<Vec<_>>()
                .join("   ")
        ),
        KeysMsg::WizardDefaultPrompt => "Choose [1]: ".to_owned(),
        KeysMsg::WizardModelListTitle { provider, count, page, pages } => if *pages > 1 { format!("{provider}'s models (from the provider, {count}), page {page} of {pages} (n next, p previous):") } else { format!("{provider}'s models (from the provider, {count}):") },
        KeysMsg::WizardModelRow { index, model, recommended } => format!("  {index}) {model}{}", if *recommended { "      ← the release's recommendation" } else { "" }),
        KeysMsg::WizardModelHint => "  m) type a model id      / type a keyword to filter".to_owned(),
        KeysMsg::WizardModelListUnavailable { provider } => format!("{provider} gave no model list: type the model id."),
        KeysMsg::WizardStrongPrompt { default } => match default { Some(d) => format!("Chat, planning and execution (strong tier) [{d}]: "), None => "Chat, planning and execution (strong tier): ".to_owned() },
        KeysMsg::WizardSmallPrompt => "Small background work (small tier: triage, classification, summaries; Enter = the same as above): ".to_owned(),
        KeysMsg::WizardManualPrompt => "Model id: ".to_owned(),
        KeysMsg::WizardUnroutable { provider, prefix } => format!("LISA cannot route this model to {provider} (it recognises the provider by the {prefix} prefix). Choose another model."),
        KeysMsg::WizardNotListed { provider, model } => format!("{model} is not in the model list {provider} returned; use it anyway? [y/N]: "),
        KeysMsg::WizardPlanTitle => "A new generation will hold:".to_owned(),
        KeysMsg::WizardPlanStrong { provider, model } => {
            format!("  models/routes.toml   chat · plan · execute   {provider}   {model}")
        }
        KeysMsg::WizardPlanSmall { provider, model } => {
            format!("                       triage · summarize      {provider}   {model}")
        }
        KeysMsg::WizardPlanEnable { provider } => {
            format!(
                "  models/providers.toml   {provider} enabled (the whole file is replaced; it \
                 holds only the factory's)"
            )
        }
        KeysMsg::WizardPlanRestart => "LISA restarts once to use the new routes; conversations in \
                                       progress are resumed by LISA."
            .to_owned(),
        KeysMsg::WizardConfirm => "Continue? [Y/n]: ".to_owned(),
        KeysMsg::WizardActivated { generation, change } => format!("Generation {} is active (change {change}); it passed its verification.", generation.map_or_else(|| "?".to_owned(), |g| g.to_string())),
        KeysMsg::WizardDone => "Done. Talk to LISA: andromeda chat says how to open the conversation. Model usage: andromeda usage. Keys: andromeda keys list.".to_owned(),
        KeysMsg::WizardEnded { stored } => if stored.is_empty() { "Stopped: nothing was stored and no routes were written. Run andromeda setup again to continue.".to_owned() } else { format!("Stopped: the keys stored stay ({}); no routes were written. Run andromeda setup again to choose the default model.", stored.join(", ")) },
        KeysMsg::WizardCannotEnablePriced { provider } => format!(
            "{provider} cannot be enabled here: models/providers.toml turns pricing on \
             ([pricing]), and setup would replace that whole file. Enable it with a change to \
             models/providers.toml instead (`andromeda change propose`)."
        ),
        KeysMsg::WizardViewsDiffer { providers, routes } => format!(
            "andromedad's providers (generation {providers}) and routes (generation {routes}) come \
             from different generations: run andromeda setup again."
        ),
        KeysMsg::WizardCannotEnable { provider } => format!("{provider} cannot be enabled here: models/providers.toml already holds other overrides, which setup does not rewrite. Enable it with a change to models/providers.toml instead (`andromeda change propose`)."),
        KeysMsg::WizardMenuPrompt => "Choose: ".to_owned(),
        KeysMsg::WizardMenu => "1) add a provider  2) change the default model  3) test every key  q) quit".to_owned(),
        KeysMsg::WizardCurrentProvider { id, key, enabled } => format!("  {id:<12} {}{}", if *key { "key stored" } else { "no key" }, if *enabled { "" } else { " · not enabled" }),
        KeysMsg::WizardCurrentRoute { purpose, provider, model } => format!("  route {purpose:<10} → {provider} {model}"),
        KeysMsg::SetupUnclear {
            field,
            change,
            stored,
        } => match (change, stored) {
            (Some(change), _) => format!(
                "andromedad's answer about change {change} did not carry {field}: the key is \
                 stored; nothing was applied."
            ),
            (None, true) => format!(
                "andromedad answered the change without {field}: the key is stored; whether the \
                 change was submitted is not known, and nothing was applied."
            ),
            (None, false) => {
                format!("andromedad's answer did not carry {field}: nothing was written.")
            }
        },
        KeysMsg::KeyWorks {
            provider,
            status,
            latency_ms,
            model,
            listed,
        } => {
            let details: Vec<String> = status
                .map(|status| format!("HTTP {status}"))
                .into_iter()
                .chain(latency_ms.map(|latency| format!("{latency} ms")))
                .collect();
            let details = if details.is_empty() {
                String::new()
            } else {
                format!(" ({})", details.join(", "))
            };
            let passed = format!("passed{details}");
            match (model, listed) {
                (Some(model), Some(false)) => format!(
                    "{provider} ✘ the key works{details}, but {model}, which the routes use, is \
                     not in the provider's model list. Choose another model with \
                     `andromeda setup`."
                ),
                (Some(model), Some(true)) => {
                    format!("{provider} ✔ {passed} · {model} is in the model list")
                }
                _ => format!("{provider} ✔ {passed}"),
            }
        }
        KeysMsg::NothingToTest => "No provider has a stored key. Store one with \
                                   `andromeda keys add <provider>`."
            .to_owned(),
        KeysMsg::TestUnavailable => {
            "andromedad cannot probe providers yet; nothing was tested.".to_owned()
        }
        KeysMsg::ProbeRefused { provider, detail } => {
            format!("{provider} ✘ andromedad refused the probe: {detail}")
        }
        KeysMsg::NotEnabled { provider } => {
            format!("{provider} – not enabled; its key was not tested")
        }
        KeysMsg::TestFailed { failed, total } => format!(
            "{failed} of {total} {} did not pass.",
            if *total == 1 { "provider" } else { "providers" }
        ),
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
        OpsMsg::NotStopped => {
            "Andromeda is not in emergency stop; no resume is left unfinished.".to_owned()
        }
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

fn seq_text(seq: Option<u64>) -> String {
    seq.map(|seq| format!(" Audit seq {seq}."))
        .unwrap_or_default()
}

// One arm per message.
#[allow(clippy::too_many_lines)]
fn approvals(message: &ApprovalsMsg) -> String {
    match message {
        ApprovalsMsg::BadId => {
            "An approval ID, or at least its first 8 characters, is expected.".to_owned()
        }
        ApprovalsMsg::NoSuchItem => {
            "No approval among the 200 newest starts with that ID.".to_owned()
        }
        ApprovalsMsg::Ambiguous { count } => {
            format!("That ID starts {count} approvals; give more of it.")
        }
        ApprovalsMsg::NoneListed { state } => format!("No approvals ({state})."),
        ApprovalsMsg::ListHeader => "ID\tKIND\tRISK\tTAINT\tLEFT\tSESSION\tSUMMARY".to_owned(),
        ApprovalsMsg::Yes => "yes".to_owned(),
        ApprovalsMsg::No => "no".to_owned(),
        ApprovalsMsg::ListFooter { pending } => {
            format!("{pending} pending. Details: andromeda approvals show <ID>")
        }
        ApprovalsMsg::WatchHeader { at } => format!("— updated {at} —"),
        ApprovalsMsg::Title { id, state, left } => match left {
            Some(left) => format!("Approval {id} · state {state} · {left} left"),
            None => format!("Approval {id} · state {state}"),
        },
        ApprovalsMsg::Facts {
            kind,
            risk,
            session,
            origin,
            generation,
        } => {
            let mut text = format!("kind {kind} · risk {risk}");
            if let Some(session) = session {
                let _ = write!(text, " · session {session}");
                if let Some(origin) = origin {
                    let _ = write!(text, " ({origin})");
                }
            }
            if let Some(generation) = generation {
                let _ = write!(text, " · generation {generation}");
            }
            text
        }
        ApprovalsMsg::Tainted { sources, dropped } => {
            let mut text = "TAINTED: this session read untrusted content".to_owned();
            if sources.is_empty() && *dropped == 0 {
                text.push_str(" (sources not reported)");
            } else if !sources.is_empty() {
                let _ = write!(text, " — {}", sources.join("; "));
            }
            if *dropped > 0 {
                let _ = write!(text, " (and {dropped} more, not listed)");
            }
            text
        }
        ApprovalsMsg::Untrusted { text } => format!("The harness says (untrusted): {text}"),
        ApprovalsMsg::OperationsTitle => "Files the change touches:".to_owned(),
        ApprovalsMsg::ActionsTitle => "Actions the kernel resolved:".to_owned(),
        ApprovalsMsg::Reasons { reasons } => format!("Why it asks: {}", reasons.join("; ")),
        ApprovalsMsg::Tool { name } => format!("Tool: {name}"),
        ApprovalsMsg::SessionGrants { grants } => format!(
            "--scope session would also allow, for the rest of this session: {}",
            grants.join("; ")
        ),
        ApprovalsMsg::ConfirmsForSession => "Approving also confirms for this session (later \
                                             calls like these are not asked again):"
            .to_owned(),
        ApprovalsMsg::ConfirmsForSessionKey { key } => format!("  - {key}"),
        ApprovalsMsg::ConfirmsForSessionUnknown => "Whether approving also confirms anything \
                                                    for this session: unknown (andromedad did \
                                                    not say)"
            .to_owned(),
        ApprovalsMsg::Binds { text } => format!("Also bound by the digest: {text}"),
        ApprovalsMsg::Scopes { scopes } => format!("Scopes offered: {}", scopes.join(" | ")),
        ApprovalsMsg::Digest { short } => format!("Digest: sha256 {short}"),
        ApprovalsMsg::AskStats {
            asked,
            denied,
            minutes,
        } => format!(
            "This session was asked {asked} times in the last {minutes} minutes, {denied} denied."
        ),
        ApprovalsMsg::NotPending { state } => {
            format!("This approval is no longer pending (it is {state}); nothing was sent.")
        }
        ApprovalsMsg::NotThisDigest => {
            "The digest given is not this approval's; nothing was sent.".to_owned()
        }
        ApprovalsMsg::DigestDiffers => "The approval's digest does not match what it binds as \
                                        this CLI computes it; nothing was sent. Report this."
            .to_owned(),
        ApprovalsMsg::CannotVerify { kind } => format!(
            "This CLI cannot check a digest of kind {kind}, so it does not approve this item. \
             Denying works here."
        ),
        ApprovalsMsg::ChangeDiffers { what } => format!(
            "andromedad's record of the change does not agree with the approval ({what}); nothing \
             was sent. Report this."
        ),
        ApprovalsMsg::ChangeCut { files } => format!(
            "This change cannot be approved: andromedad shows at most 64 KiB of a file's \
             difference, and cuts it here ({}), so the rest would be approved unread. Nothing was \
             sent. Deny it, and ask for the change in parts small enough to read.",
            files.join(", ")
        ),
        ApprovalsMsg::ChangeNotAwaiting { state } => {
            format!("The change is no longer awaiting approval (it is {state}); nothing was sent.")
        }
        ApprovalsMsg::Approved { scope, seq } => format!("Approved ({scope}).{}", seq_text(*seq)),
        ApprovalsMsg::Denied { seq } => format!("Denied.{}", seq_text(*seq)),
        ApprovalsMsg::Withdrawn { id } => format!(
            "Cancelled {id}: withdrawn without a decision, so whatever waited for it is refused \
             and nothing was granted (audited as approval.cancelled)."
        ),
        ApprovalsMsg::Replaced => "The approval changed after it was shown (andromedad has \
                                   another digest for it); look at it again."
            .to_owned(),
        ApprovalsMsg::AgentSurface { evidence } => format!(
            "andromedad refused: this terminal belongs to the agent's desktop ({evidence}). \
             Decide from an operator's own terminal."
        ),
        ApprovalsMsg::AgentSurfaceNoNewPrivs { evidence } => format!(
            "andromedad refused: this shell runs with no_new_privs, as every process the agent \
             starts does, so no decision is taken from it ({evidence}). Usual causes: a \
             container started with --security-opt no-new-privileges (its docker exec shells \
             inherit it), or a terminal launched from a systemd unit with NoNewPrivileges=. \
             Approve from a shell without it."
        ),
        ApprovalsMsg::NeedsDigest => "Without a terminal, approve and deny need the whole ID \
                                      and --digest (`andromeda approvals show --json <ID>` shows \
                                      both); --yes does not stand in for them."
            .to_owned(),
        ApprovalsMsg::HarnessContext => "approve does not run where ANDROMEDA_SESSION is set: \
                                         that is the harness's context, and andromedad refuses it \
                                         too. Approve from an operator's terminal."
            .to_owned(),
        ApprovalsMsg::ScopeNotOffered { offered } => {
            format!(
                "That scope is not offered; this approval offers: {}.",
                offered.join(", ")
            )
        }
        ApprovalsMsg::CodePrompt { code, tainted } => format!(
            "{}Type {code} to approve, or press Enter to cancel: ",
            if *tainted {
                "This session read untrusted content. "
            } else {
                ""
            }
        ),
        ApprovalsMsg::Cancelled => "Nothing was decided.".to_owned(),
        ApprovalsMsg::ReasonTooLong => "The reason is longer than 500 characters.".to_owned(),
        ApprovalsMsg::DenyPrompt => "Press Enter to deny, or Ctrl-D to cancel: ".to_owned(),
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
        _ => audit_check(message),
    }
}

fn mark(passed: bool) -> char {
    if passed { '✔' } else { '✘' }
}

fn span(first_seq: Option<u64>, last_seq: Option<u64>) -> String {
    match (first_seq, last_seq) {
        (Some(first), Some(last)) => format!(" (seq {first} → {last})"),
        _ => String::new(),
    }
}

fn records(count: u64) -> String {
    if count == 1 {
        "1 record".to_owned()
    } else {
        format!("{} records", grouped(count))
    }
}

/// `audit verify` and `audit export` (T10-14).
#[allow(clippy::too_many_lines)]
fn audit_check(message: &AuditMsg) -> String {
    match message {
        AuditMsg::VerifyRecords { records: 0, .. } => "Audit chain: no records".to_owned(),
        AuditMsg::VerifyRecords {
            records: count,
            first_seq,
            last_seq,
            anchored,
            confirmed_by,
        } => {
            let before = first_seq.map_or(0, |seq| seq.saturating_sub(1));
            let anchor = match (anchored, confirmed_by) {
                (false, _) => String::new(),
                (true, Some(by)) => format!(
                    ", starting after seq {before} (pruned; confirmed by audit.pruned at seq {by})"
                ),
                (true, None) => format!(
                    ", starting after seq {before}, which no audit.pruned record here confirms"
                ),
            };
            format!(
                "Audit chain: {}{}{anchor}",
                records(*count),
                span(*first_seq, *last_seq)
            )
        }
        AuditMsg::VerifyChecks {
            seq_continuous,
            chain_intact,
            tail,
        } => {
            let tail = match tail {
                Some(matches) => format!("{} tail matches andromedad", mark(*matches)),
                None => "– tail not compared".to_owned(),
            };
            let seq = match seq_continuous {
                Some(continuous) => format!("{} sequence continuous", mark(*continuous)),
                None => "– sequence not checked".to_owned(),
            };
            let chain = match chain_intact {
                Some(intact) => format!("{} hash chain intact", mark(*intact)),
                None => "– hash chain not checked".to_owned(),
            };
            format!("  {seq}   {chain}   {tail}")
        }
        AuditMsg::VerifyProblem {
            problem,
            seq,
            line,
            expected,
            actual,
        } => {
            let at = match (seq, line) {
                (Some(seq), Some(line)) => format!("seq {seq} (line {line}): "),
                (Some(seq), None) => format!("seq {seq}: "),
                (None, Some(line)) => format!("line {line}: "),
                (None, None) => String::new(),
            };
            let diff = match (expected, actual) {
                (Some(expected), Some(actual)) => {
                    format!("; expected {expected}, found {actual}")
                }
                _ => String::new(),
            };
            format!("  ✘ {at}{}{diff}", chain_problem(*problem))
        }
        AuditMsg::VerifyMore { count } => format!("  … and {} more not listed", grouped(*count)),
        AuditMsg::TimeWentBack { count } => format!(
            "  ! {} earlier than the record before (the clock was set back)",
            records(*count)
        ),
        AuditMsg::UnknownKinds { count } => format!(
            "  ! {} of kinds this andromeda does not know (written by a newer version)",
            records(*count)
        ),
        AuditMsg::VerifyTail { seq, hash } => format!(
            "Tail: seq {seq}, hash {hash}. Keep both off this machine: a later check can show \
             they are still on the chain."
        ),
        AuditMsg::VerifyPassed => "passed".to_owned(),
        AuditMsg::VerifyNothing => "nothing was checked: the range holds no records".to_owned(),
        AuditMsg::QuarantineHint {
            after_seq: Some(after),
            resume_seq: Some(resume),
            first_from,
        } => {
            let first = first_from.map_or_else(String::new, |from| format!("--from-seq {from} "));
            format!(
                "The log skips from seq {after} to seq {resume} (the export's header says a \
                 quarantine lies in its range). Verify each side on its own: `andromeda audit \
                 verify {first}--to-seq {after}` and `andromeda audit verify --from-seq {}`. The \
                 step across the skip is checked by neither: both passing is not the whole log \
                 passing.",
                resume + 1
            )
        }
        AuditMsg::QuarantineHint { .. } => "The export's header says a quarantine lies in its \
                                            range. Verify each side on its own with --to-seq and \
                                            --from-seq; the step across it is checked by neither."
            .to_owned(),
        AuditMsg::TailMoving => "andromedad's log kept growing while the tail was compared, so \
                                 it was not compared"
            .to_owned(),
        AuditMsg::VerifyFailed { problems: 1 } => {
            "the audit chain did not verify: 1 problem".to_owned()
        }
        AuditMsg::VerifyFailed { problems } => format!(
            "the audit chain did not verify: {} problems",
            grouped(*problems)
        ),
        AuditMsg::TailUnknown => {
            "andromedad did not report its audit tail, so the tail was not compared".to_owned()
        }
        AuditMsg::FromAfterTo => "--from-seq is after --to-seq".to_owned(),
        AuditMsg::FileUnreadable { error } => format!("could not read the export: {error}"),
        AuditMsg::ExportedRecords {
            records: 0, path, ..
        } => format!("Exported no records to {path}."),
        AuditMsg::ExportedRecords {
            records: count,
            first_seq,
            last_seq,
            path,
        } => format!(
            "Exported {}{} to {path}.",
            records(*count),
            span(*first_seq, *last_seq)
        ),
        AuditMsg::ExportedBytes { bytes, path } => {
            format!("Exported {} bytes of CSV to {path}.", grouped(*bytes))
        }
        AuditMsg::ExportSelection => "With --kind the export is a selection: its chain cannot \
                                      be verified."
            .to_owned(),
        AuditMsg::ExportExists { path } => {
            format!("{path} exists already; export to a new file")
        }
        AuditMsg::ExportWriteFailed { error } => format!("could not write the export: {error}"),
        AuditMsg::ExportIncomplete { problem } => format!(
            "the export andromedad sent is incomplete or altered: {}",
            chain_problem(*problem)
        ),
        AuditMsg::ExportToTerminal => "will not write the audit log to a terminal: it holds the \
                                       harness's and the model's words as written. Give a file, \
                                       or pipe it."
            .to_owned(),
        AuditMsg::PartialRemoved => "The partial file was removed.".to_owned(),
        AuditMsg::NoRecords
        | AuditMsg::More { .. }
        | AuditMsg::ScanLimitHit
        | AuditMsg::Reconnecting { .. } => audit(message),
    }
}

fn chain_problem(problem: ChainProblem) -> &'static str {
    match problem {
        ChainProblem::BadHeader => "not an audit export (no export header of version 1)",
        ChainProblem::NotVerifiable => {
            "the export is a selection (--kind), so its chain cannot be checked"
        }
        ChainProblem::HeaderMismatch => "the export header names another first record",
        ChainProblem::ParseError => "not an audit record",
        ChainProblem::SeqDuplicate => "a sequence number comes again",
        ChainProblem::SeqGap => "sequence numbers are missing",
        ChainProblem::ChainBroken => "the hash chain is broken",
        ChainProblem::Incomplete => "the export ends before its end line",
        ChainProblem::EndMismatch => "the end line does not match what was read",
        ChainProblem::TrailingData => "lines follow the end line",
        ChainProblem::TailMismatch => "the chain does not end where andromedad's log does",
        ChainProblem::AnchorUnconfirmed => {
            "the chain starts after pruned records, but no audit.pruned record confirms the anchor"
        }
        ChainProblem::QuarantineCrossed => {
            "the export crosses a quarantine: the sequence skips there, and the chain past it was \
             not checked"
        }
    }
}

fn view(message: &ViewMsg) -> String {
    match message {
        ViewMsg::CostUnknown { unpriced } => format!("cost unknown ({unpriced} unpriced calls)"),
        ViewMsg::CostAtLeast { cost, unpriced } => match unpriced {
            Some(n) => format!("≥ {cost} ({n} unpriced calls)"),
            None => format!("≥ {cost} (unpriced calls not recorded)"),
        },
        ViewMsg::UsagePerSessionUnrecorded => "per-session usage history isn't recorded in this \
                                               version of andromedad, so --by session and \
                                               --session cannot be answered; see the totals of \
                                               andromeda usage (by provider, model or day)"
            .to_owned(),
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

// One arm per message.
#[allow(clippy::too_many_lines)]
fn doctor(message: &DoctorMsg) -> String {
    match message {
        DoctorMsg::PostureLine {
            kind,
            boundary,
            separation,
            egress,
        } => format!(
            "Posture    {} · boundary {} · principal separation {} · egress control {}",
            or_unknown(kind.as_deref()),
            or_unknown(boundary.as_deref()),
            or_unknown(separation.as_deref()),
            or_unknown(egress.as_deref())
        ),
        DoctorMsg::PostureBasis { signals, overrides } => {
            let mut line = format!(
                "Boundary   {}",
                match signals.as_deref() {
                    None => "signals unknown".to_owned(),
                    Some([]) => "no signal".to_owned(),
                    Some(signals) => signals.iter().map(signal).collect::<Vec<_>>().join(" · "),
                }
            );
            match overrides.as_deref() {
                None => line.push_str("; overrides unknown"),
                Some([]) => {}
                Some(overrides) => {
                    let _ = write!(line, "; overridden: {}", overrides.join(", "));
                }
            }
            line
        }
        DoctorMsg::PostureSandbox { backend, features } => format!(
            "Sandbox    {}: {}",
            or_unknown(backend.as_deref()),
            list_or_none(features.as_deref())
        ),
        DoctorMsg::PostureLimits {
            cpu_millis,
            cpu_source,
            memory_bytes,
            memory_source,
            host_memory_bytes,
        } => {
            let mut line = match cpu_millis {
                Some(millis) => format!("Limits     CPU {millis}m"),
                None => "Limits     CPU unknown".to_owned(),
            };
            if let Some(from) = cpu_source {
                let _ = write!(line, " ({})", source(from));
            }
            match memory_bytes {
                Some(bytes) => {
                    let _ = write!(line, " · memory {}", gib(*bytes));
                }
                None => line.push_str(" · memory unknown"),
            }
            let mut notes = Vec::new();
            if let Some(from) = memory_source {
                notes.push(source(from));
            }
            if let Some(host) = host_memory_bytes {
                notes.push(format!("host MemTotal {}", gib(*host)));
            }
            if !notes.is_empty() {
                let _ = write!(line, " ({})", notes.join("; "));
            }
            line
        }
        DoctorMsg::PosturePersonal { mounts, hidden } => match mounts.as_deref() {
            None | Some([]) => format!("Personal   {}", list_or_none(mounts.as_deref())),
            Some(mounts) => format!(
                "Personal   {} ({})",
                mounts.join(", "),
                match hidden {
                    Some(true) => "hidden from tools",
                    Some(false) => "not hidden from tools",
                    None => "whether hidden from tools is unknown",
                }
            ),
        },
        DoctorMsg::PostureDegraded { codes } => {
            format!("Degraded   {}", list_or_none(codes.as_deref()))
        }
        DoctorMsg::PostureUnknown => "Posture    unknown (see the checks below)".to_owned(),
        DoctorMsg::Header {
            cli,
            daemon,
            schema,
            profile,
        } => {
            let mut line = format!("Andromeda {cli}");
            match daemon {
                Some(daemon) => {
                    let _ = write!(line, " · andromedad {daemon}");
                }
                None => line.push_str(" · andromedad (version not reported)"),
            }
            let _ = write!(line, " · API v{}", crate::client::API_VERSION);
            if let Some(schema) = schema {
                let _ = write!(line, " · state volume schema {schema}");
            }
            if let Some(profile) = profile {
                let _ = write!(line, " · profile {profile}");
            }
            line
        }
        DoctorMsg::HeaderOffline { cli } => {
            format!("Andromeda {cli} · andromedad is not reachable")
        }
        DoctorMsg::DaemonAnswers {
            version,
            uptime_seconds,
        } => match (version, uptime_seconds) {
            (Some(version), Some(up)) => {
                format!("andromedad {version} answers (up {})", super::duration(*up))
            }
            (Some(version), None) => format!("andromedad {version} answers"),
            _ => "andromedad answers".to_owned(),
        },
        DoctorMsg::DaemonFailed { detail } => {
            format!("andromedad answered, but not with its health: {detail}")
        }
        DoctorMsg::DaemonUnreachable { detail } => detail.clone(),
        DoctorMsg::ApiVersion { version } => format!("control API v{version}"),
        DoctorMsg::ApiVersionMismatch { found } => format!(
            "andromedad speaks control API version {}, this CLI speaks v{}: install matching \
             versions",
            found.as_deref().unwrap_or("(none)"),
            crate::client::API_VERSION
        ),
        DoctorMsg::NotServed => "this andromedad does not report it yet".to_owned(),
        DoctorMsg::ProbeUnreachable { detail } => format!(
            "andromedad does not answer ({detail}). The environment report is collected by \
             andromedad, with its privileged helper's sandbox facts and the deployment's posture; \
             `andromeda doctor` shows what can be checked without it."
        ),
        DoctorMsg::ProbeNotServed => "this andromedad does not serve GET /v2/posture yet, so it \
                                      has no environment report to show"
            .to_owned(),
        DoctorMsg::ProbeHidden { principal } => format!(
            "only the operator and the host see the environment report (its mount roots can name \
             host users); you are the {principal} principal"
        ),
        DoctorMsg::ProbeNotCollected => "andromedad has no environment report yet: its posture \
                                         stays pending until startup step 7 collects one"
            .to_owned(),
        DoctorMsg::NotVisible { principal } => {
            format!("not shown to the {principal} principal")
        }
        DoctorMsg::RequestFailed { detail } => format!("could not be read: {detail}"),
        DoctorMsg::NotReported => "andromedad did not report it".to_owned(),
        DoctorMsg::Identity { principal, uid } => {
            let uid = uid.map(|uid| format!(" (uid {uid})")).unwrap_or_default();
            if principal == "operator" {
                format!("operator{uid}")
            } else {
                format!("{principal}{uid}: an operator sees more of this report")
            }
        }
        DoctorMsg::PostureMissing => {
            "andromedad answered without a posture: nothing about isolation can be vouched for"
                .to_owned()
        }
        DoctorMsg::Boundary { boundary, kind } => {
            if matches!(boundary.as_str(), "container" | "vm" | "jail") {
                format!("{kind} · boundary {boundary}")
            } else {
                format!(
                    "{kind} · boundary {boundary}: no machine boundary, so commands are refused"
                )
            }
        }
        DoctorMsg::Separation { value } => {
            if value == "full" {
                "principals separated (full)".to_owned()
            } else {
                format!("principal separation {value}: the agent's processes are not kept apart")
            }
        }
        DoctorMsg::NoSandbox => "no sandbox backend: commands cannot be confined".to_owned(),
        DoctorMsg::Sandbox { backend, features } => {
            if features.is_empty() {
                format!("{backend} (no features)")
            } else {
                format!("{backend}: {}", list(features))
            }
        }
        DoctorMsg::Egress { value } => match value.as_str() {
            "enforced" => "outbound network enforced".to_owned(),
            "cooperative" => "outbound network cooperative: the allowlist is not enforced by the \
                              kernel, and LISA's subagents, task-engine runs and scheduled \
                              heartbeats can fetch a URL with a literal IP address directly, \
                              outside the proxy (give the container CAP_NET_ADMIN before it \
                              handles untrusted content)"
                .to_owned(),
            other => format!("outbound network {other}: nothing controls outbound traffic"),
        },
        DoctorMsg::LimitsDelegated => "cgroup limits delegated".to_owned(),
        DoctorMsg::LimitsNotDelegated => "cgroups not delegated: per-execution cgroup limits \
                                          and approval-origin check 2 are unavailable (limits \
                                          fall back to rlimits). The default Docker container \
                                          cannot delegate them; use the VM unit \
                                          (Delegate=yes), or set [spawner] cgroup_base to a \
                                          root-owned subtree with the cpu, memory and pids \
                                          controllers"
            .to_owned(),
        DoctorMsg::Resources {
            cpu_millis,
            memory_bytes,
        } => {
            let cpu =
                cpu_millis.map_or_else(|| "CPU unknown".to_owned(), |cpu| format!("CPU {cpu}m"));
            let memory = memory_bytes.map_or_else(
                || "memory unknown".to_owned(),
                |memory| format!("memory {}", super::bytes(memory)),
            );
            format!("{cpu} · {memory} (2000m and 5.5 GiB recommended)")
        }
        DoctorMsg::PersonalDataHidden => "no personal data visible to tools".to_owned(),
        DoctorMsg::PersonalDataUnhidden => {
            "personal data is visible to the agent's tools".to_owned()
        }
        DoctorMsg::PersonalDataUnknownBinds { mounts } => format!(
            "no personal data visible to tools, but hidden only because its origin could not \
             be shown: {} (a bind that is not a known volume counts as personal data, and no \
             command can run in a hidden directory; if it holds none, mount a Docker named \
             volume or a whole filesystem such as a tmpfs there)",
            mounts.join(", ")
        ),
        DoctorMsg::HarnessSandboxed => "LISA runs sandboxed".to_owned(),
        DoctorMsg::HarnessUnsandboxed => "LISA runs without a sandbox".to_owned(),
        DoctorMsg::LisaWebReachable => "tools can reach LISA's web server on the loopback, \
                                         which LISA trusts as its owner: a tool could approve \
                                         its own requests (give the container CAP_NET_ADMIN, \
                                         or run on a kernel with Landlock ABI 4, Linux 6.7 or \
                                         later)"
            .to_owned(),
        DoctorMsg::LisaWebNotReported => "not reported: andromedad does not say what keeps \
                                           tools from LISA's web server on the loopback"
            .to_owned(),
        // What each mechanism covers (#458 review): the packet filter
        // rejects the tool account's every connection to the port; Landlock
        // binds only the processes the executor starts.
        DoctorMsg::LisaWebClosed { mechanism } => match mechanism.as_str() {
            "nft" => "LISA's owner port is closed to the tool account (agent): the packet \
                      filter (nft) rejects its connections"
                .to_owned(),
            "landlock_port" => "LISA's owner port is closed to tools the executor starts: \
                                Landlock's connect rule (a process it did not start, such as \
                                docker exec -u agent, is not covered)"
                .to_owned(),
            other => format!("LISA's owner port is closed to tools: {other}"),
        },
        DoctorMsg::DegradedMissing => {
            "the posture lists no degradations at all, so this cannot be confirmed".to_owned()
        }
        DoctorMsg::HarnessUnknown => {
            "LISA's isolation is not reported (not running, or not shown to this principal)"
                .to_owned()
        }
        DoctorMsg::ChannelWithdrawn {
            integrity_unknown,
            path,
        } => format!(
            "the package channel is withdrawn ({}): system files may have changed. Check them, \
             then delete {path} and restart the helper",
            if *integrity_unknown {
                "integrity unknown"
            } else {
                "integrity"
            }
        ),
        DoctorMsg::ChannelDetectionOnly => "the root package channel is on, with protected \
                                            files only detected and restored, not blocked"
            .to_owned(),
        DoctorMsg::ChannelReported => "the package channel reports normally".to_owned(),
        DoctorMsg::ChannelUnknown => "the package channel is not reported (unknown)".to_owned(),
        DoctorMsg::ServicesUnlisted => "andromedad lists no services, not even LISA".to_owned(),
        DoctorMsg::NotRecognized { explanation } => explanation.clone(),
        DoctorMsg::OfflineIdentity {
            uid,
            user,
            operator_group,
        } => {
            let user = user
                .as_deref()
                .map(|user| format!(" ({user})"))
                .unwrap_or_default();
            let group = match *operator_group {
                "member" => "in the andromeda-operators group",
                "needs_relogin" => "added to andromeda-operators; log in again to use it",
                _ => "not in the andromeda-operators group",
            };
            format!("caller   uid {uid}{user}, {group}")
        }
        DoctorMsg::SandboxReady { backend } => match backend {
            Some(backend) => format!("{backend} ready"),
            None => "ready".to_owned(),
        },
        DoctorMsg::SandboxUnavailable { state } => {
            format!("the sandbox is not ready ({state}): commands get sandbox_unavailable")
        }
        DoctorMsg::ServicesReady { count } => format!(
            "{count} {} ready (to talk to LISA: andromeda chat)",
            if *count == 1 { "service" } else { "services" }
        ),
        DoctorMsg::ServicesNotReady { services } => format!("not ready: {}", list(services)),
        DoctorMsg::ServicesFailed { services } => {
            format!("critical services failed: {}", list(services))
        }
        DoctorMsg::SafeMode { service } => match service {
            Some(service) => format!("in safe mode (because of {service})"),
            None => "in safe mode".to_owned(),
        },
        DoctorMsg::SafeModeNeedsPerson {
            service,
            from,
            to,
            why,
        } => {
            let number = |n: &Option<u64>| n.map_or_else(|| "?".to_owned(), |n| n.to_string());
            let held = service.as_deref().unwrap_or("its service");
            format!(
                "in safe mode{}: going back from generation {} to generation {} needs a \
                 person{}. Online: `andromeda gen rollback {to}`; with andromedad stopped: \
                 `sudo andromeda rescue rollback --to {to}`, then `sudo andromeda rescue \
                 clear-safe-mode`, then start andromedad; to retry the current generation: \
                 `andromeda services restart {held}`",
                service
                    .as_deref()
                    .map_or_else(String::new, |s| format!(" (because of {s})")),
                number(from),
                number(to),
                why.as_deref()
                    .map_or_else(String::new, |why| format!(": {why}")),
                to = number(to),
            )
        }
        DoctorMsg::ProvidersOk { providers } => {
            format!("the last probe passed: {}", list(providers))
        }
        DoctorMsg::ProvidersFailed { failed } => format!(
            "the last probe failed: {}; see `andromeda keys list`",
            list(failed)
        ),
        DoctorMsg::ProvidersNotProbed { providers } => {
            format!("not probed yet: {}", list(providers))
        }
        DoctorMsg::ProvidersNoKey => "no enabled provider has a key: add one with `andromeda \
                                      keys add <provider>`"
            .to_owned(),
        DoctorMsg::Generation {
            current,
            good,
            tainted,
        } => {
            let mut line = match good {
                Some(good) if good == current => format!("{current} (marked good)"),
                Some(good) => format!("{current} (last known good {good})"),
                None => format!("{current} (none marked good yet)"),
            };
            if *tainted {
                line.push_str(", awaiting review");
            }
            line
        }
        DoctorMsg::McpServersNone => "no third-party MCP server is configured for LISA".to_owned(),
        DoctorMsg::McpServersUnreported { plugins } => format!(
            "andromedad did not say whether {} configure(s) MCP servers (an andromedad from \
             before `mcp_servers`)",
            plugins.join(", ")
        ),
        DoctorMsg::McpServersUnsandboxed {
            servers,
            unnamed,
            unreported,
        } => {
            let mut line = if servers.is_empty() {
                String::from("LISA has third-party MCP configuration")
            } else {
                format!(
                    "{} third-party MCP server(s): {}",
                    servers.len(),
                    servers.join(", ")
                )
            };
            if !unnamed.is_empty() {
                let _ = write!(
                    line,
                    "{} {} (servers not named here)",
                    if servers.is_empty() {
                        " in"
                    } else {
                        "; also in"
                    },
                    unnamed.join(", ")
                );
            }
            if !unreported.is_empty() {
                let _ = write!(
                    line,
                    "; andromedad did not say about {}",
                    unreported.join(", ")
                );
            }
            line.push_str(
                ". In this version they are not sandboxed by the executor: a local server runs \
                 as LISA's own child with LISA's privileges, network and environment, the model \
                 gateway token and LISA_WEB_TOKEN included, until `andromeda mcp wrap` (v0.2.x); \
                 their results taint the session",
            );
            line
        }
        DoctorMsg::FactoryPinned {
            generation,
            count,
            paths,
            unlisted,
            since,
            exact,
        } => {
            let more = if *unlisted == 0 {
                String::new()
            } else {
                format!(" and {unlisted} more")
            };
            format!(
                "the image update to generation {} kept the overlay's content in {count} file(s) \
                 over the newer factory version: {}{more}{}{}; review them against the new defaults \
                 (`andromeda rescue reset-routes` takes the factory's model routes)",
                known(*generation),
                paths.join(", "),
                inexact(*exact),
                later(*since)
            )
        }
        DoctorMsg::FactoryCounted {
            generation,
            count,
            since,
            exact,
        } => format!(
            "the image update to generation {} kept the overlay's content in {count} file(s) over \
             the newer factory version{}{}; the operator's `andromeda doctor` names them",
            known(*generation),
            inexact(*exact),
            later(*since)
        ),
        DoctorMsg::FactoryOverlayDropped {
            generation,
            previous,
            reason,
        } => {
            let why = reason
                .as_ref()
                .map_or_else(String::new, |r| format!(": {r}"));
            let earlier = previous.map_or_else(
                || "an earlier generation".to_owned(),
                |p| format!("generation {p}"),
            );
            format!(
                "the image update (generation {}) dropped the overlay, which did not pass the \
                 check on the new factory layer{why}; every overlay file is the factory's now. \
                 The overlay is still in {earlier}: once what failed is fixed, roll back to it",
                known(*generation)
            )
        }
        DoctorMsg::FactoryKept { generation } => format!(
            "the latest factory layer (generation {}) kept no overlay over a file it changed",
            known(*generation)
        ),
        DoctorMsg::FactoryNoUpdate => "no image update recorded".to_owned(),
        DoctorMsg::FactoryPruned => "neither an image update nor the first start is in what the \
                                     audit log still holds: older records were pruned, so what an \
                                     image update kept is not known"
            .to_owned(),
        DoctorMsg::FactoryNotRecent { looked } => format!(
            "no image update among the latest {looked} generation activations; older ones were \
             not read"
        ),
        DoctorMsg::FactoryNotRecorded => {
            "this andromedad does not record what an image update kept".to_owned()
        }
        DoctorMsg::GenerationUnverified { current } => format!(
            "generation {current}, or a failed generation it was built on, did not pass \
             verification: a person must act. `andromeda gen show {current}` shows its source and \
             the failed checks, and `andromeda gen list` marks which generation failed \
             verification. After a change or a rollback: `andromeda gen rollback \
             --last-good`, or approve a change that fixes it. After a factory (image) update a \
             rollback does not help: approve a fix on the current generation, or follow F07 \
             §4.1 (`sudo andromeda rescue factory-reset --level harness` and reapply the fix, or \
             go back to the previous image)"
        ),
        DoctorMsg::GenerationUnreported { current } => format!(
            "generation {current}: andromedad did not report its verification state (possibly an \
             older andromedad)"
        ),
        DoctorMsg::DriftUnreverted {
            since,
            from,
            count,
            recorded,
            more,
        } => {
            let mut shown = match recorded.len() {
                0 => String::new(),
                n if n <= 5 => format!(
                    "; the most recent recorded failures: {}",
                    recorded.join(", ")
                ),
                n => format!(
                    "; the most recent recorded failures: {} and {} more",
                    recorded[..5].join(", "),
                    n - 5
                ),
            };
            if *more && !recorded.is_empty() {
                shown.push_str(" (the audit may hold more)");
            }
            format!(
                "drift handling escalated{}: {count} protected place(s) could not be put back or \
                 checked{shown}. A person must act. `andromeda audit query --kind \
                 drift.reverted{}` lists them (the records with `failed`, and why; a code rather \
                 than a path is a scan that could not run, and andromedad's log says what it \
                 needs). Put them back by hand (a tree the kernel cannot walk: `sudo andromeda \
                 rescue fix-perms`) and the next drift scan clears this, or adopt the change \
                 through `andromeda change propose --from <DIR> --title <TEXT>` and its approval",
                since
                    .as_deref()
                    .map(|since| format!(" since {since}"))
                    .unwrap_or_default(),
                from.as_deref()
                    .map(|from| format!(" --since {from}"))
                    .unwrap_or_default()
            )
        }
        DoctorMsg::DriftEscalated {
            since,
            unreverted,
            truncated,
        } => {
            let count = |n: &Option<u64>| {
                n.map_or_else(|| "an unknown number of".to_owned(), |n| n.to_string())
            };
            format!(
                "drift handling escalated{}: {} place(s) could not be put back or checked, and \
                 the last scan stopped at {} place(s). The drift.reverted records name the paths \
                 that failed to revert; andromedad's log says why",
                since
                    .as_deref()
                    .map(|since| format!(" since {since}"))
                    .unwrap_or_default(),
                count(unreverted),
                count(truncated)
            )
        }
        DoctorMsg::DriftNotVerified => "no drift scan has completed since andromedad started: \
                                        it started moments ago, or its scans fail (see its log)"
            .to_owned(),
        DoctorMsg::DriftUnreadable => "andromedad does not report when it last scanned for \
                                       drift in a form this CLI reads"
            .to_owned(),
        DoctorMsg::DriftPeriodUnknown { at } => format!(
            "last scan {at}, but andromedad does not report its scan period, so whether that is \
             recent cannot be judged"
        ),
        DoctorMsg::DriftStale {
            since,
            interval_seconds,
        } => format!(
            "drift scan stale since {since}: none completed for over two scan periods \
             ({interval_seconds}s); see andromedad's log"
        ),
        DoctorMsg::DriftChecked { at } => format!("last scan {at}"),
        DoctorMsg::ToolHomeReady => {
            "the tool account's home is in place: a directory owned by agent, not writable by \
             its group or by others"
                .to_owned()
        }
        DoctorMsg::ToolHomeUnusable { reason } => {
            let refused = "every executor run (agent commands, `andromeda exec`, package \
                           steps) is refused with 503 tool_home_unavailable";
            let home = "the tool account's home (<workspace>/.home; /workspace/.home by default)";
            let restart = "restart the container (in a VM, `systemctl restart \
                           andromeda-prepare.service`, or reboot)";
            match reason.as_str() {
                "missing" => format!(
                    "{home} is missing: {refused}. To create it, {restart}: andromeda-init \
                     creates it, owned by agent, mode 0700, once the workspace is mounted \
                     (restarting andromedad alone does not). Where nothing runs andromeda-init, \
                     create it as the tool account: `sudo -u agent mkdir -m 0700 \
                     <workspace>/.home` (no root, and it fails rather than follow a link)"
                ),
                "not_a_directory" => format!(
                    "{home} is not a directory (a file or a link): {refused}. andromeda-init \
                     refuses to start with it: remove or rename the file or link at that path, \
                     then {restart}, and andromeda-init creates the directory"
                ),
                _ => format!(
                    "andromedad cannot inspect {home} (a permission or I/O error): {refused}. A \
                     restart alone does not fix this: check the permissions and mounts of the \
                     workspace volume (andromedad's account must be able to search the \
                     workspace; its log has the error)"
                ),
            }
        }
        DoctorMsg::ToolHomeWrongOwner => "the tool account's home (<workspace>/.home; \
                                          /workspace/.home by default) is owned by another \
                                          account, which could plant files tool runs read: \
                                          every executor run (agent commands, `andromeda \
                                          exec`, package steps) is refused with 503 \
                                          tool_home_unavailable. Inspect it, then move it \
                                          aside or remove it, and restart the container (in \
                                          a VM, `systemctl restart \
                                          andromeda-prepare.service`, or reboot): \
                                          andromeda-init creates a fresh one (it takes over \
                                          only an empty \
                                          one and refuses a non-empty one). Do not chown it: \
                                          that would keep any files planted inside"
            .to_owned(),
        DoctorMsg::ToolHomeInsecureMode => "the tool account's home (<workspace>/.home; \
                                       /workspace/.home by default) is writable by its group \
                                       or by others, who could plant files tool runs read: \
                                       every executor run (agent commands, `andromeda exec`, \
                                       package steps) is refused with 503 \
                                       tool_home_unavailable. Inspect it, then move it aside \
                                       or remove it, and restart the container (in a VM, \
                                       `systemctl restart andromeda-prepare.service`, or \
                                       reboot): andromeda-init creates a fresh one, mode \
                                       0700. Do not chmod it: that would keep \
                                       any files planted inside"
            .to_owned(),
        DoctorMsg::ToolHomeUnknown { code } => {
            format!(
                "andromedad reports the tool account's home as {code}, which this CLI does not know"
            )
        }
        DoctorMsg::ToolHomeExecutorClosed => "the executor is not open: no executor run can \
                                              start, and the tool account's home was not \
                                              checked (andromedad's log says why)"
            .to_owned(),
        DoctorMsg::ToolHomeNotReported => "andromedad does not report the tool account's home \
                                           (older than release item 57, which a missing home \
                                           broke): update it"
            .to_owned(),
        DoctorMsg::Approvals {
            pending,
            oldest_seconds,
        } => match (pending, oldest_seconds) {
            (0, _) => "none pending".to_owned(),
            (pending, Some(age)) => format!(
                "{pending} pending, the oldest for {}",
                super::duration(*age)
            ),
            (pending, None) => format!("{pending} pending"),
        },
        DoctorMsg::NotStopped => "not in emergency stop".to_owned(),
        DoctorMsg::Stopped { since, by } => stopped(since.as_deref(), by.as_deref()),
        DoctorMsg::AuditWritable => "the audit log is writable".to_owned(),
        DoctorMsg::AuditUnwritable => "the audit log cannot be written: nothing that must be \
                                       audited can run"
            .to_owned(),
        DoctorMsg::Disk { free_bytes } => format!("{} free", super::bytes(*free_bytes)),
        DoctorMsg::AdoptionNotHeld => "skill-text drift is not held from adoption".to_owned(),
        DoctorMsg::AdoptionVerifying { since } => format!(
            "drift adoption is held while the start verifies the generation in force (since \
             {since})"
        ),
        DoctorMsg::AdoptionStuck { since } => format!(
            "drift adoption has been held since {}, waiting for a start verification that will \
             not come on its own (a drift generation sits on the one awaiting it): stop \
             andromedad, then run sudo andromeda rescue rollback --to <G>, G being the \
             generation of the latest drift.reverted record with held \"adoption\" (andromeda \
             audit query --kind drift.reverted), or --last-good",
            since.as_deref().unwrap_or("an unknown time")
        ),
        DoctorMsg::AdoptionFailedInForce => "drift adoption is held: a generation whose \
                                             verification failed is in force (the generation \
                                             check says what to do)"
            .to_owned(),
        DoctorMsg::AdoptionUnknown { code } => {
            format!("drift adoption is held for a reason this CLI does not know: {code}")
        }
        DoctorMsg::CliPath { path } => path.clone(),
        DoctorMsg::CliPathOther { path, expected } => {
            format!("{path}, not {expected}: check it is the installed version")
        }
        DoctorMsg::CliPathMissing => "andromeda is not on PATH".to_owned(),
        DoctorMsg::ProcReadable => "/proc shows other processes".to_owned(),
        DoctorMsg::ProcHidden => "/proc is mounted with hidepid, so where an approval comes \
                                  from cannot be checked"
            .to_owned(),
        DoctorMsg::NoProc => "no /proc here".to_owned(),
        DoctorMsg::NoNewPrivsClear => "this shell does not run with no_new_privs".to_owned(),
        DoctorMsg::NoNewPrivsSet => "this shell runs with no_new_privs, as the agent's \
                                     processes do: andromedad refuses every approval decision \
                                     from it (fail closed). Usual causes: a container started \
                                     with --security-opt no-new-privileges (its docker exec \
                                     shells inherit it), or a terminal launched from a systemd \
                                     unit with NoNewPrivileges=. Approve from a shell without it"
            .to_owned(),
        DoctorMsg::NoNewPrivsUnknown => "NoNewPrivs cannot be read for this shell or one of its \
                                         parents: andromedad refuses every approval decision \
                                         from it"
            .to_owned(),
        DoctorMsg::TerminalPrivate => "this terminal is not writable by its group".to_owned(),
        DoctorMsg::TerminalGroupWritable => {
            "other users may write to this terminal: run `mesg n`".to_owned()
        }
        DoctorMsg::NoTerminal => "not run from a terminal".to_owned(),
        DoctorMsg::Summary {
            total,
            passed,
            warned,
            failed,
            skipped,
        } => format!(
            "{total} checks: {passed} passed, {warned} {}, {failed} failed, {skipped} skipped",
            if *warned == 1 { "warning" } else { "warnings" }
        ),
        DoctorMsg::Unreachable => "andromedad cannot be reached; the report shows what could \
                                   be checked here"
            .to_owned(),
        DoctorMsg::ChecksFailed => "some checks failed; see the report".to_owned(),
        DoctorMsg::OfflineSocket { path, exists } => {
            if *exists {
                format!("socket   {path} exists, but nothing answers on it")
            } else {
                format!("socket   {path} does not exist")
            }
        }
        DoctorMsg::OfflineVolume { version, error } => match (version, error) {
            (Some(version), _) => format!("volume   VERSION {version}"),
            (None, Some(error)) => format!("volume   VERSION cannot be read: {error}"),
            (None, None) => "volume   VERSION cannot be read".to_owned(),
        },
        DoctorMsg::OfflineStartupFailure {
            step,
            code,
            message,
            fix,
        } => {
            let step = step
                .map(|step| format!(" at step {step}"))
                .unwrap_or_default();
            let fix = fix
                .as_deref()
                .map(|fix| format!(" Fix: {fix}"))
                .unwrap_or_default();
            format!("startup  the last start failed{step}: {code}: {message}.{fix}")
        }
        DoctorMsg::OfflineCheck { exit_code, output } => {
            let status = exit_code.map_or_else(
                || "did not finish".to_owned(),
                |code| format!("exited {code}"),
            );
            if output.is_empty() {
                format!("check    andromedad --check {status}")
            } else {
                format!("check    andromedad --check {status}: {output}")
            }
        }
        DoctorMsg::FootprintSampling { seconds } => {
            format!("measuring the footprint for {seconds} s…")
        }
        DoctorMsg::FootprintHeader {
            profile,
            form,
            cpus,
            memory,
            machine,
            idle,
            window_seconds,
            calibrated,
        } => {
            let machine = machine
                .as_ref()
                .map(|machine| format!(" · this machine {machine}"))
                .unwrap_or_default();
            let idle = match idle {
                Some(true) => "idle ✔",
                Some(false) => "not idle: results for reference only",
                None => "idle ?",
            };
            let window = if *window_seconds == 0 {
                "one sample".to_owned()
            } else {
                format!("window {window_seconds} s")
            };
            let calibrated = if *calibrated {
                "budgets calibrated"
            } else {
                "budgets not calibrated (targets, 02 §10)"
            };
            format!(
                "Footprint · profile {profile} · {form} · budget limits {cpus} CPUs / {memory}\
                 {machine} · {idle} · {window} · {calibrated}"
            )
        }
        DoctorMsg::FootprintColumns => "ITEM\tMEASURED\tBUDGET\tRESULT".to_owned(),
        DoctorMsg::FootprintItemName { item } => footprint_item(item),
        DoctorMsg::FootprintNoteText { note } => footprint_note(note),
        DoctorMsg::FootprintOver {
            item,
            measured,
            budget,
        } => format!(
            "{} is {measured}, over its budget ({budget})",
            footprint_item(item)
        ),
        DoctorMsg::FootprintSkipped { item, note } => match note {
            Some(note) => format!(
                "{} was not judged ({})",
                footprint_item(item),
                footprint_note(note)
            ),
            None => format!("{} was not judged", footprint_item(item)),
        },
        DoctorMsg::FootprintBudgets { error } => {
            format!("the footprint budgets could not be read, so nothing was measured: {error}")
        }
    }
}

fn footprint_item(item: &FootprintItem) -> String {
    match item {
        FootprintItem::Pss(group) => format!("{group} PSS"),
        FootprintItem::WorkingSet => "working set".to_owned(),
        FootprintItem::IdleCpu => "idle CPU".to_owned(),
        FootprintItem::AuthorizeP99 => "authorization p99".to_owned(),
        FootprintItem::Startup => "start to chat".to_owned(),
    }
}

fn footprint_note(note: &FootprintNote) -> String {
    match note {
        FootprintNote::NeedsRoot => "needs root".to_owned(),
        FootprintNote::VmNotMeasured => "not measured in a VM yet".to_owned(),
        FootprintNote::NotIdle => "not idle".to_owned(),
        FootprintNote::Settling => "still settling after start".to_owned(),
        FootprintNote::NotReported => "andromedad does not report it".to_owned(),
        FootprintNote::NoBudget => "no budget in budgets.toml".to_owned(),
        FootprintNote::FewSamples { count } => format!("only {count} samples"),
        FootprintNote::Samples { count } => format!("{} samples", grouped(*count)),
        FootprintNote::Headroom { bytes: left } => format!("{} left", bytes(*left)),
        FootprintNote::ExcludesRuntime => "without the container runtime".to_owned(),
        FootprintNote::IdleUnknown => "idle could not be told".to_owned(),
        FootprintNote::Restarted => "lisa restarted since".to_owned(),
        FootprintNote::Unreadable { error } => format!("could not read: {error}"),
    }
}

/// `andromeda gen` (T10-13).
#[allow(clippy::too_many_lines)] // One arm per message.
fn generation(message: &GenMsg) -> String {
    match message {
        GenMsg::ListColumns => "\tGEN\tCREATED\tSOURCE\tVERIFIED\tMARKS".to_owned(),
        GenMsg::Source(source) => gen_source(source),
        GenMsg::Verified { ok: Some(true) } => "passed".to_owned(),
        GenMsg::Verified { ok: Some(false) } => "failed".to_owned(),
        GenMsg::Verified { ok: None } => "not verified".to_owned(),
        GenMsg::Marks {
            tainted,
            pinned,
            good,
        } => {
            let mut marks = Vec::new();
            match tainted {
                Some(true) => marks.push("pending review"),
                Some(false) => {}
                None => marks.push("pending review: ?"),
            }
            if *pinned {
                marks.push("pinned");
            }
            if *good {
                marks.push("good");
            }
            // No mark is "-", as for other empty cells: a message never
            // renders empty (`no_message_renders_empty`).
            if marks.is_empty() {
                return "-".to_owned();
            }
            marks.join(", ")
        }
        GenMsg::NoGenerations => "andromedad lists no generations".to_owned(),
        GenMsg::Unreadable { key } => {
            format!("cannot read andromedad's answer: it has no `{key}` list")
        }
        GenMsg::ShowTitle { generation, title } => match title {
            Some(title) if !title.is_empty() => format!("Generation {generation}: {title}"),
            _ => format!("Generation {generation}"),
        },
        GenMsg::ShowFacts {
            parent,
            created,
            source,
            tainted,
            good_since,
        } => {
            let parent = parent.map_or_else(|| "none".to_owned(), |parent| parent.to_string());
            let mut line = format!("parent {parent} · created {created} · source {source}");
            match tainted {
                Some(true) => line.push_str(" · pending review"),
                Some(false) => {}
                None => line.push_str(" · pending review: ?"),
            }
            if let Some(since) = good_since {
                let _ = write!(line, " · good since {since}");
            }
            line
        }
        GenMsg::Classification {
            ring,
            kinds,
            executable,
            egress,
        } => {
            let executable = if *executable {
                "executable content"
            } else {
                "no executable content"
            };
            let kinds = if kinds.is_empty() { "none" } else { kinds };
            let egress = if egress.is_empty() { "none" } else { egress };
            format!("{ring} · {kinds} · {executable} · new egress: {egress}")
        }
        GenMsg::FactoryConflicts { paths } => {
            format!("factory files changed under this overlay: {paths}")
        }
        GenMsg::Check { name, ok, ms } => {
            let mark = if *ok { '✔' } else { '✘' };
            match ms {
                Some(ms) => format!("  {mark} {name} ({ms} ms)"),
                None => format!("  {mark} {name}"),
            }
        }
        GenMsg::EntryColumns => "DOMAIN\tPATH\tOP\tMODE\tSHA256".to_owned(),
        GenMsg::File { domain, path, op } => format!("=== {domain}/{path} ({op})"),
        GenMsg::DiffCut => "… (the diff is cut at 64 KiB)".to_owned(),
        GenMsg::Binary { size, sha256 } => {
            let size =
                size.map_or_else(|| "size unknown".to_owned(), |size| format!("{size} bytes"));
            match sha256 {
                Some(sha) => format!("binary, {size}, sha256 {sha}…"),
                None => format!("binary, {size}"),
            }
        }
        GenMsg::BinaryDeleted => "binary, deleted".to_owned(),
        GenMsg::NoDifference { from, to } => {
            format!("generations {from} and {to} have the same content")
        }
        GenMsg::NoCurrent => "andromedad reports no current generation".to_owned(),
        GenMsg::NoPrevious => "the current generation has no parent to go back to".to_owned(),
        GenMsg::NoGood => "no generation is marked good".to_owned(),
        GenMsg::AlreadyCurrent { generation } => {
            format!("generation {generation} is the current one; nothing to roll back")
        }
        GenMsg::RollbackPlan { from, to, files } => {
            let files = match files {
                0 => "no file's content changes.".to_owned(),
                1 => "1 file changes:".to_owned(),
                files => format!("{files} files change:"),
            };
            format!(
                "This makes a new generation with the content of generation {to}; numbers \
                 never go back and the history stays. From the current generation {from}, {files}"
            )
        }
        GenMsg::PlanFile { domain, path, op } => format!("  {domain}/{path} ({op})"),
        GenMsg::RollbackPackages => {
            "packages.toml changes: the rollback installs or removes packages.".to_owned()
        }
        GenMsg::RollbackTarget {
            generation,
            tainted,
            verified,
        } => {
            let review = match tainted {
                Some(true) => format!(
                    "Generation {generation} is pending review, and the new generation will be too."
                ),
                Some(false) => format!("Generation {generation} is not pending review."),
                None => format!(
                    "andromedad does not say whether generation {generation} is pending review; \
                     the new generation takes its mark."
                ),
            };
            let verified = match verified {
                Some(true) => "Its verification passed.",
                Some(false) => "Its verification failed.",
                None => "It was not verified.",
            };
            format!("{review} {verified}")
        }
        GenMsg::RollbackUnassessed { from, to } => format!(
            "Whether this loosens the policy is not assessed here: read \
             `andromeda gen diff {from} {to}` first."
        ),
        GenMsg::CurrentMoved { was, now } => format!(
            "the current generation moved from {was} to {now} after the plan was shown; \
             nothing was sent: run the rollback again"
        ),
        GenMsg::Prompt => "Continue? [y/N] ".to_owned(),
        GenMsg::RollbackNeedsYes => {
            "a rollback needs a confirmation: pass --yes when there is no terminal to confirm on"
                .to_owned()
        }
        GenMsg::Cancelled => "cancelled; nothing changed".to_owned(),
        GenMsg::RolledBack {
            generation,
            to,
            verified,
        } => {
            let made = generation.map_or_else(
                || "A new generation".to_owned(),
                |generation| format!("Generation {generation}"),
            );
            let verified = match verified {
                Some(true) => " Verification passed.",
                Some(false) => " Verification failed: see `andromeda gen show`.",
                None => "",
            };
            format!("{made} is active, with the content of generation {to}.{verified}")
        }
        GenMsg::Pinned { generation } => format!("Generation {generation} is pinned."),
        GenMsg::Unpinned { generation } => format!("Generation {generation} is no longer pinned."),
        GenMsg::MarkGoodTarget {
            generation,
            tainted,
        } => match tainted {
            Some(true) => format!(
                "This marks the current generation {generation} good and clears its \
                 \"pending review\" mark: read `andromeda gen show {generation}` first."
            ),
            Some(false) => format!("This marks the current generation {generation} good."),
            None => format!(
                "This marks the current generation {generation} good and clears its \
                 \"pending review\" mark if it has one: andromedad does not say."
            ),
        },
        GenMsg::MarkGoodNeedsYes => "marking good a generation that may be pending review needs \
                                     a confirmation: pass --yes when there is no terminal to \
                                     confirm on"
            .to_owned(),
        GenMsg::MarkedGood { generation, good } => {
            let mut line =
                format!("Generation {generation} is marked good and is no longer pending review.");
            if let Some(good) = good {
                let _ = write!(
                    line,
                    " The good pointer stays at generation {good}, which `rollback --last-good` \
                     goes to."
                );
            }
            line
        }
    }
}

fn gen_source(source: &GenSource) -> String {
    match source {
        GenSource::Change {
            change,
            proposer: Some(proposer),
        } => format!("change {change} ({proposer})"),
        GenSource::Change { change, .. } => format!("change {change}"),
        GenSource::Rollback { to: Some(to) } => format!("rollback → {to}"),
        GenSource::Rollback { to: None } => "rollback".to_owned(),
        GenSource::Factory => "factory".to_owned(),
        GenSource::Drift => "drift adopted".to_owned(),
        GenSource::FactoryUpdate => "factory update".to_owned(),
        GenSource::Other { kind: Some(kind) } => kind.clone(),
        GenSource::Other { kind: None } => "unknown".to_owned(),
    }
}

/// `andromeda change` (T10-13).
#[allow(clippy::too_many_lines)] // One arm per message.
fn change(message: &ChangeMsg) -> String {
    // A list the answer does not give is unknown, never "none".
    let or_none = |text: &Option<String>| match text.as_deref() {
        None => "?".to_owned(),
        Some("") => "none".to_owned(),
        Some(text) => text.to_owned(),
    };
    match message {
        ChangeMsg::ListColumns => "ID\tSTATE\tBASE\tPROPOSER\tTITLE".to_owned(),
        ChangeMsg::NoChanges => "no changes match".to_owned(),
        ChangeMsg::Head { id, state, title } => match title {
            Some(title) => format!("Change {id} · {state} · {title}"),
            None => format!("Change {id} · {state}"),
        },
        ChangeMsg::Facts {
            base,
            proposer,
            tainted,
            session,
        } => {
            let base = base.map_or_else(|| "?".to_owned(), |base| base.to_string());
            let proposer = proposer.as_deref().unwrap_or("?");
            let session = session
                .as_deref()
                .map(|session| format!(" in session {session}"))
                .unwrap_or_default();
            let taint = match tainted {
                Some(true) => " · from a tainted session",
                Some(false) => "",
                None => " · tainted: ?",
            };
            format!("on generation {base} · proposed by {proposer}{session}{taint}")
        }
        ChangeMsg::Rationale { text } => format!("rationale: {text}"),
        ChangeMsg::Classification {
            ring,
            direction,
            kinds,
            executable,
            egress,
            secrets,
            packages,
        } => {
            let direction = match direction.as_str() {
                "loosen" => "loosens",
                "tighten" => "tightens",
                "neutral" => "neither loosens nor tightens",
                other => other,
            };
            let executable = match executable {
                Some(true) => "executable content",
                Some(false) => "no executable content",
                None => "executable content: ?",
            };
            format!(
                "{ring} · {direction} · {} · {executable} · new egress: {} · new secret \
                 references: {} · packages: {}",
                or_none(kinds),
                or_none(egress),
                or_none(secrets),
                or_none(packages)
            )
        }
        ChangeMsg::NoClassification => "classification: not in andromedad's answer".to_owned(),
        ChangeMsg::Finding {
            severity,
            code,
            path,
            message,
        } => {
            let path = path
                .as_deref()
                .map(|path| format!(" {path}"))
                .unwrap_or_default();
            let message = message
                .as_deref()
                .map(|message| format!(": {message}"))
                .unwrap_or_default();
            format!("  {severity} {code}{path}{message}")
        }
        ChangeMsg::Decision { effect, reasons } => {
            if reasons.is_empty() {
                format!("policy: {effect}")
            } else {
                format!("policy: {effect} ({reasons})")
            }
        }
        ChangeMsg::Operation {
            op,
            domain,
            path,
            mode,
        } => match mode.as_deref() {
            Some("0755") => format!("  {op} {domain}/{path} 0755 (executable)"),
            Some(mode) => format!("  {op} {domain}/{path} {mode}"),
            None => format!("  {op} {domain}/{path}"),
        },
        ChangeMsg::Digest { digest } => format!("digest {digest}"),
        ChangeMsg::Outcome {
            generation,
            failure,
        } => match (generation, failure) {
            (Some(generation), _) => format!("result: generation {generation}"),
            (None, Some(failure)) => format!("result: failed: {failure}"),
            (None, None) => "result: not readable".to_owned(),
        },
        ChangeMsg::Effects {
            restarts,
            egress,
            secrets,
            install,
            remove,
        } => format!(
            "Effects: restarts {} · new egress {} · new secret references {} · installs {} · removes {}",
            or_none(restarts),
            or_none(egress),
            or_none(secrets),
            or_none(install),
            or_none(remove)
        ),
        ChangeMsg::Confirmation {
            needed: Some(true),
            why,
        } => {
            if why.is_empty() {
                "A person must approve it before it can be applied.".to_owned()
            } else {
                format!("A person must approve it before it can be applied: {why}")
            }
        }
        ChangeMsg::Confirmation {
            needed: Some(false),
            ..
        } => "No approval needed; `andromeda change apply` applies it.".to_owned(),
        ChangeMsg::Confirmation { needed: None, .. } => {
            "andromedad does not say whether a person must approve it.".to_owned()
        }
        ChangeMsg::ApplyTitle => {
            "This applies the change below; the digest sent back is the one shown.".to_owned()
        }
        ChangeMsg::ApplyNeedsYes => "applying a change needs a confirmation: pass --yes when \
                                     there is no terminal to confirm on"
            .to_owned(),
        ChangeMsg::ProposePlan { generation, count } => {
            let count = if *count == 1 {
                "1 operation".to_owned()
            } else {
                format!("{count} operations")
            };
            format!("This proposes {count} on generation {generation}:")
        }
        ChangeMsg::ProposeNeedsYes => "proposing a change needs a confirmation: pass --yes when \
                                       there is no terminal to confirm on"
            .to_owned(),
        ChangeMsg::BadEntry => "cannot read andromedad's answer: a manifest entry has no path, \
                                op, digest or mode"
            .to_owned(),
        ChangeMsg::BadRationale => "the rationale must be at most 2000 characters".to_owned(),
        ChangeMsg::Withdrawn { id } => format!("Change {id} is withdrawn."),
        ChangeMsg::Applied {
            id,
            state,
            generation,
        } => match (state, generation) {
            (_, Some(generation)) => format!("Change {id} is applied as generation {generation}."),
            (Some(state), None) => format!("Change {id}: {state}."),
            (None, None) => format!("Change {id} was sent for applying."),
        },
        ChangeMsg::NoDigest => {
            "andromedad gave no digest for this change, so it cannot be applied safely".to_owned()
        }
        ChangeMsg::NoCurrent => "andromedad reports no current generation".to_owned(),
        ChangeMsg::NoDomain => {
            "the directory has neither andromeda/ nor lisa/ (the scaffold's two domains)".to_owned()
        }
        ChangeMsg::NothingChanged => {
            "the directory has the content of the current generation: nothing to propose".to_owned()
        }
        ChangeMsg::TooManyOperations { count } => {
            format!("{count} operations; a change has at most 256")
        }
        ChangeMsg::TooLarge { bytes } => {
            format!(
                "the request would be {}; a change request has at most 8 MiB",
                bytes_text(*bytes)
            )
        }
        ChangeMsg::FileTooLarge { path } => format!("{path} is over 2 MiB, the limit for one file"),
        ChangeMsg::NotAFile { path } => {
            format!("{path} is not a regular file (symlinks are not followed)")
        }
        ChangeMsg::BadPath { path } => {
            format!("{path}: the path is not UTF-8 or is longer than 512 bytes")
        }
        ChangeMsg::BadTitle => "the title must be 1-120 characters".to_owned(),
        ChangeMsg::Unreadable { path, error } => format!("cannot read {path}: {error}"),
    }
}

fn bytes_text(value: u64) -> String {
    super::bytes(value)
}

/// `andromeda session` (T10-13).
#[allow(clippy::too_many_lines)] // One arm per message.
fn session(message: &SessionMsg) -> String {
    match message {
        SessionMsg::Head {
            id,
            state,
            created_by,
            origin,
            mode,
        } => {
            let mut line = format!("Session {id} · {state}");
            for (label, value) in [
                ("created by", created_by),
                ("origin", origin),
                ("mode", mode),
            ] {
                if let Some(value) = value {
                    let _ = write!(line, " · {label} {value}");
                }
            }
            line
        }
        SessionMsg::Times {
            created,
            expires,
            client_ref,
        } => {
            let mut line = format!("created {created}");
            if let Some(expires) = expires {
                let _ = write!(line, " · expires {expires}");
            }
            if let Some(client_ref) = client_ref {
                let _ = write!(line, " · client reference {client_ref}");
            }
            line
        }
        SessionMsg::Lineage {
            parent,
            children,
            predecessor,
            successor,
        } => {
            let shown = |value: &Option<String>| match value.as_deref() {
                None => "?".to_owned(),
                Some("") => "none".to_owned(),
                Some(value) => value.to_owned(),
            };
            format!(
                "parent {} · children {} · continues {} · continued by {}",
                shown(parent),
                shown(children),
                shown(predecessor),
                shown(successor)
            )
        }
        SessionMsg::Envelope {
            current: Some(true),
        } => "envelope: current".to_owned(),
        SessionMsg::Envelope {
            current: Some(false),
        } => "envelope: stale (the generation or the posture changed since it was made)".to_owned(),
        SessionMsg::Envelope { current: None } => "envelope: current?".to_owned(),
        SessionMsg::Taint { sources, dropped } => {
            let mut line = match sources.as_deref() {
                None => "taint: ?".to_owned(),
                Some("") => "taint: none".to_owned(),
                Some(sources) => format!("taint: {sources}"),
            };
            match dropped {
                Some(0) => {}
                Some(dropped) => {
                    let _ = write!(line, " (and {dropped} more, not kept)");
                }
                None => line.push_str(" (dropped: ?)"),
            }
            line
        }
        SessionMsg::Usage { line } => format!("use/budget: {line}"),
        SessionMsg::Closed {
            at,
            by,
            reason,
            message,
        } => match message {
            Some(message) => format!("closed {at} by {by} ({reason}): {message}"),
            None => format!("closed {at} by {by} ({reason})"),
        },
        SessionMsg::Calls {
            shown,
            total: Some(total),
        } => format!("last {shown} of {total} calls:"),
        SessionMsg::Calls { shown, total: None } => format!("last {shown} calls:"),
        SessionMsg::Call {
            at,
            tool,
            effect,
            outcome,
            call,
            risk,
            approval,
        } => {
            let mut line = match outcome {
                Some(outcome) => format!("  {at}  {call}  {tool}  {effect} → {outcome}"),
                None => format!("  {at}  {call}  {tool}  {effect}"),
            };
            if let Some(risk) = risk {
                let _ = write!(line, " · risk {risk}");
            }
            if let Some(approval) = approval {
                let _ = write!(line, " · approval {approval}");
            }
            line
        }
        SessionMsg::ClosedNow {
            id,
            again: Some(true),
            at,
            by,
            reason,
            ..
        } => format!(
            "Session {id} was closed already, at {} by {} ({}).",
            at.as_deref().unwrap_or("?"),
            by.as_deref().unwrap_or("?"),
            reason.as_deref().unwrap_or("?")
        ),
        SessionMsg::ClosedNow {
            id, again: None, ..
        } => format!(
            "Session {id} is closed; andromedad does not say whether this request closed it."
        ),
        SessionMsg::ClosedNow { id, cascade: 0, .. } => format!("Session {id} is closed."),
        SessionMsg::ClosedNow { id, cascade: 1, .. } => {
            format!("Session {id} is closed, with 1 subagent session.")
        }
        SessionMsg::ClosedNow { id, cascade, .. } => {
            format!("Session {id} is closed, with {cascade} subagent sessions.")
        }
        SessionMsg::MessageTooLong => "the message must be at most 200 characters".to_owned(),
        SessionMsg::NoSession => {
            "cannot read andromedad's answer: it has no `session` object".to_owned()
        }
        SessionMsg::ListHeader => {
            "SESSION\tORIGIN\tMODE\tTAINT\tPARENT\tGENERATION\tCREATED\tEXPIRES".to_owned()
        }
        SessionMsg::NoneOpen => "No session is open.".to_owned(),
        SessionMsg::NoSessionList => {
            "cannot read andromedad's answer: it has no `sessions` list".to_owned()
        }
        SessionMsg::TaintCell { tainted } => match tainted {
            Some(true) => "tainted",
            Some(false) => "clean",
            None => "?",
        }
        .to_owned(),
    }
}

#[allow(clippy::too_many_lines, reason = "one arm per catalog variant")]
fn rescue(message: &RescueMsg) -> String {
    let or_unknown =
        |value: Option<u64>| value.map_or_else(|| "unknown".to_owned(), |v| v.to_string());
    let yes_no = |value: Option<bool>| match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    };
    match message {
        RescueMsg::NeedsRoot => "rescue needs root for everything but `andromeda rescue status` \
                                 (read through andromedad): run it with sudo"
            .to_owned(),
        RescueMsg::Hung { pid } => format!(
            "andromedad (or another rescue) holds the state volume{} but andromedad does not \
             answer. Stop it first (restart the container, or `systemctl stop andromedad`), \
             then run rescue again; rescue never works past a running andromedad.",
            if pid.is_empty() {
                String::new()
            } else {
                format!(" (pid {pid})")
            }
        ),
        RescueMsg::CannotSwitch { account, error } => format!(
            "rescue works on the state volume as the kernel account {account}, never as root, \
             and cannot become it: {error}"
        ),
        RescueMsg::UnknownAccount { account } => format!(
            "the kernel account {account} ([accounts] kernel) is not in /etc/passwd: rescue \
             works on the state volume as that account, never as root"
        ),
        RescueMsg::RootAccount { account } => format!(
            "the kernel account {account} ([accounts] kernel) is root, but andromedad never runs \
             as root and rescue works on the state volume as that account, never as root: set \
             [accounts] kernel to the account andromedad runs as"
        ),
        RescueMsg::SafeModeNoService => "Safe mode is on, but andromedad does not say which \
                                         service it holds (its marker cannot be read): stop \
                                         andromedad and run `andromeda rescue clear-safe-mode` \
                                         in direct mode."
            .to_owned(),
        RescueMsg::PermsOwner { path, from, to } => {
            format!("  owner  {path}: uid {from} → {to}")
        }
        RescueMsg::PermsMode { path, from, to } => {
            format!("  mode   {path}: {from:04o} → {to:04o}")
        }
        RescueMsg::PermsRefused { path, why } => {
            format!("  left   {path}: {why}; remove it by hand if it does not belong")
        }
        RescueMsg::PermsNothing => "kernel/'s owners and modes are as andromedad expects: \
                                    nothing to fix."
            .to_owned(),
        RescueMsg::PermsPrompt { count } => format!("Make these {count} changes? [y/N] "),
        RescueMsg::PermsNeedsYes => "Without a terminal, fix-perms needs --yes (or --dry-run \
                                     to list the changes only)."
            .to_owned(),
        RescueMsg::PermsCancelled => "Nothing was changed.".to_owned(),
        RescueMsg::PermsApplied { count } => format!("{count} changes made."),
        RescueMsg::PermsRefusedLeft { count } => format!(
            "{count} entries were left as they are (listed above). Look at them and remove them \
             by hand if they do not belong, then run fix-perms again: andromedad's startup step 3 \
             refuses links and special files, and a file with other names is not the kernel's \
             alone."
        ),
        RescueMsg::PermsOnline => "andromedad is running, so kernel/ passed its own check: \
                                   nothing to fix while it runs."
            .to_owned(),
        RescueMsg::BackupListed {
            from,
            to,
            migration,
            committed,
            by,
            files,
        } => format!(
            "Backup: schema {from} → {to} ({migration}), committed {}, by {by}, {files} files",
            committed.as_deref().unwrap_or("not yet (unfinished)")
        ),
        RescueMsg::BackupUnfinished { from, to, phase } => format!(
            "An unfinished migration {from} → {to} (stopped in {phase}): the undo restores it \
             first"
        ),
        RescueMsg::NoBackups => "There is no migration to undo: it was never migrated, or the \
                                 backup is older than 7 days. Only a `state export` made \
                                 before the upgrade can help now."
            .to_owned(),
        RescueMsg::RestorePrompt { version, target } => {
            format!("Undo schema {version} back to {target}? Type restore to go on: ")
        }
        RescueMsg::RestoreNeedsYes => "Without a terminal, restore-backup needs --yes.".to_owned(),
        RescueMsg::Restored { from, to, undone } => format!(
            "Restored: schema {from} → {to} ({undone} steps undone; what they created is kept \
             in kernel/migrations/undone/)."
        ),
        RescueMsg::RestoreNext { schema } => format!(
            "Start with an image that supports schema {schema}: a newer image migrates again."
        ),
        RescueMsg::RestoreOnline => "restore-backup works only with andromedad stopped (direct \
                                     mode): stop it, then run it again."
            .to_owned(),
        RescueMsg::ResetImportPending { staging } => format!(
            "an import was cut short ({staging}); a reset now could clear what it already put in place: run `sudo andromeda state import --resume` first"
        ),
        RescueMsg::RestoreFailed { code, error } => format!(
            "The restore did not finish ({code}): {error}. A refused restore changes nothing; \
             one that stopped part way resumes when you run the same command again."
        ),
        RescueMsg::ResetEmpties { path } => format!("  empty  {path}"),
        RescueMsg::ResetKeeps { keep_workspace } => format!(
            "Kept: the audit log, kernel/.lock, VERSION and logs/rescue.log{}. The next start is \
             a first start: a new kernel signing key, generation 1, an empty lisa/; the audit \
             chain goes on.",
            if *keep_workspace {
                ", and the workspace"
            } else {
                ""
            }
        ),
        RescueMsg::ResetPrompt => {
            "Type factory-reset to delete all of this (anything else cancels): ".to_owned()
        }
        RescueMsg::ResetHarnessPrompt => "Make a new generation with the factory content \
                                          (generation 1's)? Keys, audit, history, LISA's \
                                          memory and the workspace stay. [y/N] "
            .to_owned(),
        RescueMsg::ResetNeedsYes => "Without a terminal, factory-reset needs --yes.".to_owned(),
        RescueMsg::ResetLeft { path, why } => format!("  left   {path}: {why}"),
        RescueMsg::ResetDone { removed, left: 0 } => {
            format!("Factory reset done: {removed} entries removed.")
        }
        RescueMsg::ResetDone { removed, left } => format!(
            "Factory reset done: {removed} entries removed, {left} left (listed above; remove \
             them by hand if they belong to the volume)."
        ),
        RescueMsg::ResetOnlineOnlyHarness { level } => format!(
            "factory-reset --level {level} works only with andromedad stopped (direct mode): stop \
             it, then run it again."
        ),
        RescueMsg::ResetHarnessDone {
            generation: Some(generation),
        } => format!(
            "Generation {generation} has the factory content (generation 1's); andromedad \
             verifies and activates it."
        ),
        RescueMsg::ResetHarnessDone { generation: None } => "A generation with the factory \
                                                             content (generation 1's) was made; \
                                                             andromedad verifies and activates it."
            .to_owned(),
        RescueMsg::ResetNeedsLinux => "factory-reset --level all runs as root only on Linux: \
                                       elsewhere nothing here tells a mount point from a \
                                       directory, so a host's files mounted in could be emptied \
                                       (T15 brings FreeBSD's way)"
            .to_owned(),
        RescueMsg::ResetRollbackNotServed => "This andromedad does not serve POST \
                                              /v2/generations/rollback yet (T08-11's route): \
                                              nothing was changed. Stop it and run \
                                              `factory-reset --level harness` in direct mode once \
                                              that is available."
            .to_owned(),
        RescueMsg::ResetKeepIgnored { level } => {
            format!("--keep-workspace applies only to --level all; ignored with --level {level}.")
        }
        RescueMsg::SafeModeUnknown => "andromedad's health answer does not say whether it is in \
                                       safe mode, so nothing was changed: see `andromeda rescue \
                                       status`, or stop andromedad and run `andromeda rescue \
                                       clear-safe-mode` in direct mode."
            .to_owned(),
        RescueMsg::LockUnreadable { path, error } => format!("cannot take {path}: {error}"),
        RescueMsg::Config { path, error } => {
            format!("cannot tell where the state volume is from {path}: {error}")
        }
        RescueMsg::Header {
            direct: true,
            locked: true,
            home,
        } => format!(
            "Andromeda rescue · direct mode (andromedad is not running; the state volume is \
             locked) · {home}"
        ),
        RescueMsg::Header {
            direct: true,
            locked: false,
            home,
        } => format!(
            "Andromeda rescue · direct mode (andromedad has never started here: no lock) · {home}"
        ),
        RescueMsg::Header {
            direct: false,
            home,
            ..
        } => {
            format!("Andromeda rescue · online mode (andromedad answers on {home})")
        }
        RescueMsg::Volume { version, free } => format!(
            "State volume schema {} · {} free",
            version.as_deref().unwrap_or("unknown"),
            free.map_or_else(|| "unknown".to_owned(), super::bytes)
        ),
        RescueMsg::Generations { current, good } => format!(
            "Current generation {} · last known good {}",
            or_unknown(*current),
            good.map_or_else(|| "none".to_owned(), |g| g.to_string())
        ),
        RescueMsg::Stopped { active } => {
            format!("Emergency stop: {}", if *active { "yes" } else { "no" })
        }
        RescueMsg::SafeMode {
            active: true,
            service: Some(service),
        } => {
            format!("Safe mode: yes (holding {service})")
        }
        RescueMsg::SafeMode { active, .. } => {
            format!("Safe mode: {}", if *active { "yes" } else { "no" })
        }
        RescueMsg::KernelDir { owner, mode } => format!(
            "kernel/: owner uid {}, mode {}",
            owner.map_or_else(|| "unknown".to_owned(), |o| o.to_string()),
            mode.map_or_else(|| "unknown".to_owned(), |m| format!("{m:04o}"))
        ),
        RescueMsg::StartupFailure {
            step,
            code,
            message,
        } => format!(
            "Last startup failure: step {} {code}: {message}",
            or_unknown(*step)
        ),
        RescueMsg::NoStartupFailure => "No startup failure recorded".to_owned(),
        RescueMsg::AuditRecord { seq, ts, kind } => format!("  audit #{seq} {ts} {kind}"),
        RescueMsg::AuditUnreadable { error } => format!("The audit log cannot be read: {error}"),
        RescueMsg::AuditIntact {
            first,
            last,
            segments,
            bridges,
        } => format!(
            "Audit chain intact: records {first}–{last} in {segments} segments, \
             {bridges} quarantine bridges"
        ),
        RescueMsg::AuditBroken { error } => {
            format!("The audit chain does not verify: {error}. Nothing was changed.")
        }
        RescueMsg::SessionsChecked {
            sessions,
            records,
            broken,
        } => {
            if *broken == 0 {
                format!("Session logs: {sessions} session(s), {records} record(s) verified: intact.")
            } else {
                format!(
                    "Session logs: {sessions} session(s), {records} record(s) verified; {broken} \
                     log(s) broken:"
                )
            }
        }
        RescueMsg::SessionBroken { session, code } => format!(
            "  session {session}: {} ({})",
            super::broken_log_code(*code),
            session_code_en(*code)
        ),
        RescueMsg::SessionsTorn { sessions } => format!(
            "{} log(s) end with an incomplete record, a write in progress or a torn tail startup \
             recovery cuts (not damage, not verified): {}",
            sessions.len(),
            sessions.join(", ")
        ),
        RescueMsg::SidecarsMissing { count } => format!(
            "{count} call-index file(s) missing (informational): an open session's are \
             rewritten at its next start or when a lookup falls back to a full scan; a closed \
             session's are not. Sessions closed before the call index never had them and are \
             not counted."
        ),
        RescueMsg::IndexMismatch {
            session,
            block,
            expected,
            found,
        } => {
            let found = found.map_or_else(
                || "the file holds no whole number of IDs or cannot be read".to_owned(),
                |f| format!("{f} found"),
            );
            format!(
                "The call index of session {session}, block {block}, does not match its log \
                 ({expected} ID(s) expected, {found}). Informational: the log is intact. An open \
                 session's file is rewritten at its next start or when a lookup falls back to a \
                 full scan; a closed session's is never rewritten, and a file for no block is \
                 never removed."
            )
        }
        RescueMsg::SessionsKeyUnreadable { error } => format!(
            "Cannot read the kernel's verifying key (kernel/keys/signing.key): {error}. No session \
             log was verified."
        ),
        RescueMsg::SessionsUnreadable { error } => {
            format!("Cannot list the session logs: {error}. No session log was verified.")
        }
        RescueMsg::SessionsNotIntact { broken, sessions } => {
            format!("{broken} of {sessions} session log(s) do not verify. Nothing was changed.")
        }
        RescueMsg::NothingToClear {
            target: RescueTarget::Stop,
        } => "There is no emergency stop to clear.".to_owned(),
        RescueMsg::NothingToClear {
            target: RescueTarget::SafeMode,
        } => "There is no safe-mode marker to clear.".to_owned(),
        RescueMsg::Cleared {
            target: RescueTarget::Stop,
        } => "Emergency stop cleared (kernel/stopped and kernel/stopped.resuming removed)."
            .to_owned(),
        RescueMsg::Cleared {
            target: RescueTarget::SafeMode,
        } => "Safe mode cleared (the marker is removed).".to_owned(),
        RescueMsg::FileFailed { path, error } => format!("cannot change {path}: {error}"),
        RescueMsg::NoLockFile { path } => format!(
            "{path} does not exist: andromedad has never started on this state volume. Rescue \
             does not create it (a root-owned lock would keep andromedad from starting)."
        ),
        RescueMsg::AuditRefused { error } => format!(
            "rescue.invoked could not be written to the audit log ({error}), so nothing was \
             changed. --without-audit goes on anyway and writes the record to logs/rescue.log."
        ),
        RescueMsg::WithoutAudit { log } => format!("Not audited: the record went to {log}."),
        RescueMsg::NextStep => "Rescue does not start andromedad: restart the container (or let \
                                andromeda-init start it again); on a VM, `systemctl start \
                                andromedad`."
            .to_owned(),
        RescueMsg::RollbackPrompt { current, to } => format!(
            "A new generation will have generation {to}'s content (the current one is {}). No \
             package step runs and nothing verifies it now or at the next start. Continue? [y/N] ",
            or_unknown(*current)
        ),
        RescueMsg::ResetRoutesPrompt { current } => format!(
            "A new generation will put models/providers.toml and models/routes.toml back to the \
             factory's (the current one is {}). Continue? [y/N] ",
            or_unknown(*current)
        ),
        RescueMsg::LisaPrompt { kept } => format!(
            "Everything under LISA_HOME that no generation tracks will be removed: LISA's memory, \
             SOUL, sessions and tasks. The {kept} tracked paths stay. Type lisa to continue: "
        ),
        RescueMsg::NoGood => {
            "No generation is marked good (generations/good is missing): name one \
                               with --to <N>."
                .to_owned()
        }
        RescueMsg::StoreRecoveryPending => {
            "An earlier apply was interrupted; andromedad finishes it at \
                                             its next start. Start andromedad once, then run this \
                                             again. Nothing was changed."
                .to_owned()
        }
        RescueMsg::StoreRefused { code, error } => {
            format!("The capability store refused this ({code}): {error}")
        }
        RescueMsg::DriftAdopted { generation, count } => format!(
            "Skill files LISA had changed, taken in by generation {generation} and marked \
             tainted (LISA wrote them): {count}."
        ),
        RescueMsg::DriftReverted { count } => {
            format!("Protected paths LISA had changed, put back: {count}.")
        }
        RescueMsg::DriftUnreverted { path, error, more } => format!(
            "{path} could not be put back ({error}){}: the rollback did not run.",
            if *more > 0 {
                format!(", nor {more} more")
            } else {
                String::new()
            }
        ),
        RescueMsg::NotRecorded { error } => format!(
            "Its audit record could not be written ({error}). What was done stays; a new \
             generation's journal stays too, and andromedad records it at its next start (marked \
             recovered)."
        ),
        RescueMsg::RolledBack { generation, to } => {
            format!("Generation {generation} is active, with generation {to}'s content.")
        }
        RescueMsg::StoreLeaves => {
            "No package step ran and nothing verified the new generation; the \
                                    next start does not either. Check it with `andromeda doctor` \
                                    once andromedad is up."
                .to_owned()
        }
        RescueMsg::RoutesReset { generation } => format!(
            "Generation {generation} is active: models/providers.toml and models/routes.toml are \
             the factory's again."
        ),
        RescueMsg::RoutesAlready => {
            "The model routes are already the factory's: nothing to reset.".to_owned()
        }
        RescueMsg::RollbackAlready => {
            "That generation's content is already active: nothing to roll back.".to_owned()
        }
        RescueMsg::LisaRemoved { path } => format!("Removed: {path}"),
        RescueMsg::LisaCleared { count } => {
            format!("{count} paths removed from LISA_HOME; what generations track stayed.")
        }
        RescueMsg::RoutesOnlinePrompt { current, files } => format!(
            "andromedad is running: a change will make {files} the factory's in a new generation \
             (the current one is {}), verified as for any activation; should andromedad ask for an \
             approval, the change is withdrawn and nothing is applied. Continue? [y/N] ",
            or_unknown(*current)
        ),
        RescueMsg::RoutesOnlineRefused { change, reasons } => format!(
            "andromedad refused change {change} ({reasons}): the model routes are unchanged."
        ),
        RescueMsg::RoutesOnlineApplied { generation, change } => format!(
            "Generation {} is active (change {change}): the model routes are the factory's again, \
             and the generation passed its verification.",
            or_unknown(*generation)
        ),
        RescueMsg::RoutesOnlineRolledBack { change, reason } => format!(
            "Change {change} was rolled back: the new generation failed its verification ({reason}). \
             The model routes are as they were."
        ),
        RescueMsg::RoutesOnlineSuperseded { change } => format!(
            "Another generation was activated while change {change} waited: it was not applied. \
             Run the command again."
        ),
        RescueMsg::RoutesOnlineUnknown { change, why } => format!(
            "Change {change} was submitted, but what became of it is not known ({why}): \
             `andromeda rescue status` shows the current generation."
        ),
        RescueMsg::RoutesOnlineUnverified {
            generation,
            change,
            code,
        } => format!(
            "Generation {} (change {change}) was applied, but its verification failed and it could \
             not be rolled back ({code}): the current generation needs a person. `andromeda doctor` \
             shows what fails; `sudo andromeda rescue rollback --last-good` returns to the last \
             good generation.",
            or_unknown(*generation)
        ),
        RescueMsg::RoutesOnlineNeedsApproval {
            change,
            reasons,
            approval,
            again,
        } => {
            let earlier = if *again {
                " The same change was already waiting from an earlier run, so this run's copy was \
                 withdrawn."
            } else {
                ""
            };
            let approve = approval.as_ref().map_or_else(
                || "the change's approval (`andromeda approvals list` shows it)".to_owned(),
                |approval| format!("it with `andromeda approvals approve {approval}`"),
            );
            format!(
                "andromedad asks for an approval of change {change} ({reasons}); the change is left \
                 waiting and nothing was applied.{earlier} Approve {approve}, then apply it with \
                 `andromeda change apply {change}`. Or stop andromedad (restart the container, or \
                 `systemctl stop andromedad`) and run `sudo andromeda rescue reset-routes`."
            )
        }
        RescueMsg::RoutesOnlineUnclear {
            field,
            change,
            submitted,
        } => match change {
            Some(change) => format!(
                "andromedad's answer about change {change} did not carry {field}: nothing was \
                 applied; `andromeda rescue status` shows the current generation."
            ),
            None if *submitted => format!(
                "andromedad answered the change without {field}: whether it was submitted is not \
                 known, and nothing was applied."
            ),
            None => format!("andromedad's answer did not carry {field}: nothing was submitted."),
        },
        RescueMsg::RoutesOnlineMoved { view, current } => format!(
            "The active view is generation {}, andromedad's current one is {current}: a \
             generation is being activated. Nothing was submitted; run the command again.",
            or_unknown(*view)
        ),
        RescueMsg::RoutesPinned => "Done online: the two files keep an overlay equal to today's \
                                     factory content, so a later image update that changes them keeps \
                                     this content (listed as a factory-update conflict). With \
                                     andromedad stopped, `andromeda rescue reset-routes` removes the \
                                     overlay instead."
            .to_owned(),
        RescueMsg::ChangesNotServed => {
            "This andromedad does not serve /v2/changes yet: nothing was changed.".to_owned()
        }
        RescueMsg::RollbackOnlinePrompt { current, to } => format!(
            "A new generation will have generation {to}'s content (the current one is {}); \
             andromedad verifies it as for any activation. Continue? [y/N] ",
            or_unknown(*current)
        ),
        RescueMsg::RollbackDone { generation } => format!(
            "Generation {} is active; andromedad verifies it as for any activation.",
            or_unknown(*generation)
        ),
        RescueMsg::GenerationUnknown { generation } => format!(
            "There is no generation {generation} (never made, or pruned): see `andromeda rescue status` for the current and good ones. Nothing was changed."
        ),
        RescueMsg::DriftNotRecorded { error } => format!(
            "drift.reverted could not be written ({error}): what LISA changed is put back, but the rollback did not run."
        ),
        RescueMsg::LisaLeft { path, why } => format!("Not removed: {path} ({why})"),
        RescueMsg::LisaNotCleared { left } => format!(
            "{left} of LISA's paths could not be removed (listed above): LISA_HOME is not back to its factory state. Run this again as root, or remove them by hand."
        ),
        RescueMsg::SafeModeStays => "Safe mode is still on (kernel/safe-mode): when andromedad starts it holds the service it names again. Once this generation is what you want, clear it with `andromeda rescue clear-safe-mode`."
            .to_owned(),
        RescueMsg::RollbackNeedsTarget => {
            "rescue rollback needs --last-good or --to <N>, N at least 1.".to_owned()
        }
        RescueMsg::RollbackNotServed => {
            "This andromedad does not serve POST /v2/generations/rollback \
                                          yet: nothing was changed. Stop it and run `rescue \
                                          rollback` in direct mode."
                .to_owned()
        }
        RescueMsg::Online {
            status,
            generation,
            stopped,
            safe_mode,
            tail_seq,
        } => format!(
            "andromedad {status} · generation {} · emergency stop {} · safe mode {} · audit tail {}",
            or_unknown(*generation),
            yes_no(*stopped),
            yes_no(*safe_mode),
            tail_seq.map_or_else(|| "unknown".to_owned(), |seq| format!("#{seq}"))
        ),
    }
}

/// GiB with one decimal, as the posture block shows memory.
fn gib(bytes: u64) -> String {
    #[allow(clippy::cast_precision_loss, reason = "a display value, one decimal")]
    let gib = bytes as f64 / f64::from(1u32 << 30);
    format!("{gib:.1} GiB")
}

/// A class of files left out of an export (`EXPORT.json`'s names).
fn excluded_class(class: &str) -> &str {
    match class {
        "lisa_secret_store" => "LISA's secret store",
        "lisa_pairing" => "LISA's pairing",
        "lisa_accounts" => "LISA's accounts",
        "lisa_push" => "LISA's push registrations",
        "lisa_tokens" => "LISA's connector tokens",
        "lisa_fleet" => "LISA's fleet identity",
        "lisa_config" => "LISA's config.env",
        "lisa_sessions" => "LISA's sessions",
        "audit_quarantine" => "the audit quarantine",
        "scratch" => "locks and interrupted writes",
        "ledger_folded" => "folded ledger files",
        "link" => "links in LISA's files and the workspace",
        other => other,
    }
}

fn lisa_class(class: &str) -> &str {
    match class {
        "pairing" => "pairing",
        "devices" => "devices",
        "warden_store" => "the Warden store",
        "accounts" => "accounts",
        "memory" => "memory",
        "sessions" => "sessions",
        "other_credentials" => "other credentials",
        "warden_rules" => "the Warden rules",
        "settings" => "settings",
        "plugins" => "andromedad's plugin and system skills",
        "other" => "other files",
        other => other,
    }
}

#[allow(clippy::too_many_lines)]
fn state(message: &StateMsg) -> String {
    let count = |n: Option<u64>| n.map_or_else(|| "none".to_owned(), |n| n.to_string());
    match message {
        StateMsg::NeedsRoot => "state export and state import need root: run them with sudo".to_owned(),
        StateMsg::Held { pid } => format!(
            "kernel/.lock is held by {pid}: andromedad, rescue or another state command is running; stop it first"
        ),
        StateMsg::NeverStarted { home } => {
            format!("andromedad has never started on {home}: there is no state to export")
        }
        StateMsg::Locked { home, created: false } => {
            format!("andromedad is not running; the state volume's lock is held ({home})")
        }
        StateMsg::Locked { home, created: true } => format!(
            "andromedad never started on {home}: kernel/ and its lock were made, the kernel account's"
        ),
        StateMsg::OutputExists { path } => {
            format!("{path} exists; give a new path (an export never overwrites a file)")
        }
        StateMsg::OutputInVolume { path } => {
            format!("{path} is on the state volume itself; write the export elsewhere")
        }
        StateMsg::StdoutTerminal => {
            "refusing to write archive contents to a terminal: give a path, or redirect stdout".to_owned()
        }
        StateMsg::StdoutJson => "--json cannot go with `-`: the archive itself goes to stdout".to_owned(),
        StateMsg::ArchiveMissing { path } => format!("{path} does not exist"),
        StateMsg::Exported { generations, current, audit, sessions, workspace } => format!(
            "Exported: {generations} generations (current {}) · {} · LISA's home{}{}",
            count(*current),
            audit.map_or_else(|| "audit log left out".to_owned(), |n| format!("audit {n} records")),
            if *sessions { " with its sessions" } else { "" },
            if *workspace { " · the workspace" } else { "" },
        ),
        StateMsg::LeftOut { workspace } => format!(
            "Not exported: secrets, the kernel's signing key, sessions, pending approvals and changes, {}logs",
            if *workspace { "" } else { "the workspace, " }
        ),
        StateMsg::Excluded { counts } => format!(
            "Left out: {}",
            counts
                .iter()
                .map(|(class, n)| format!("{} {n}", excluded_class(class)))
                .collect::<Vec<_>>()
                .join(" · ")
        ),
        StateMsg::Written { path, bytes, sha256 } => {
            format!("Written to {path}: {bytes} bytes, sha256 {sha256}")
        }
        StateMsg::WrittenStdout { bytes, sha256 } => {
            format!("Written to stdout: {bytes} bytes, sha256 {sha256}")
        }
        StateMsg::Posture { posture: Some(posture) } => format!(
            "The source's posture was {posture}; it is only recorded: andromedad determines the posture where the archive is imported"
        ),
        StateMsg::Posture { posture: None } => "No posture was recorded on the source".to_owned(),
        StateMsg::WorkspaceNotice => {
            "The workspace is exported as it is: it can hold anything, credentials included".to_owned()
        }
        StateMsg::Unaudited { error } => format!(
            "the audit record could not be written ({error}); with --without-audit it went to logs/rescue.log"
        ),
        StateMsg::AuditRefused { error } => format!(
            "the audit record cannot be written: {error}; nothing was done (--without-audit writes it to logs/rescue.log instead)"
        ),
        StateMsg::Refused { error } => format!("refused: {error}"),
        StateMsg::Unfinished { error } => format!("not finished: {error}"),
        StateMsg::Verify { error } => format!("verification failed: {error}"),
        StateMsg::Version { error } => format!("not an archive this release can import: {error}"),
        StateMsg::Target { error } => format!("this volume cannot take an import: {error}"),
        StateMsg::Pending { error } | StateMsg::Io { error } => error.clone(),
        StateMsg::Resumed { what, staging } => match what {
            StateResumed::RolledBack => {
                format!("an interrupted import that had not gone live was removed ({staging})")
            }
            StateResumed::Finished => format!("an interrupted import was finished ({staging})"),
            StateResumed::Cleaned => format!("a finished import's leftovers were removed ({staging})"),
        },
        StateMsg::Verified { export_id, created_at, version, generations, current, audit } => format!(
            "Verified: export {export_id} of {created_at} by andromeda {version} · {generations} generations (current {}) · audit {} records",
            count(*current),
            count(*audit)
        ),
        StateMsg::Replaces { never_started: false } => {
            "Importing replaces this volume's generations, usage, tasks and LISA's home; its audit log is kept".to_owned()
        }
        StateMsg::Replaces { never_started: true } => {
            "Importing gives this volume its state; it has none yet".to_owned()
        }
        StateMsg::Prompt => "Type `import` to go on: ".to_owned(),
        StateMsg::NeedsYes => {
            "importing needs a confirmation: run it on a terminal, or give --yes".to_owned()
        }
        StateMsg::NeedsYesStdin => {
            "with the archive on stdin there is no terminal to ask on: add --yes".to_owned()
        }
        StateMsg::Cancelled => "not imported; the staged copy was removed".to_owned(),
        StateMsg::Imported { current } => format!(
            "Imported. Generation {} is current and marked pending review: it was approved on another machine",
            count(*current)
        ),
        StateMsg::AuditArchive { path } => format!("The archive's audit log is kept apart in {path}"),
        StateMsg::ReenterKeys { names } => format!("Keys to enter again: {names} (andromeda keys add)"),
        StateMsg::NewSigningKey => "andromedad makes a new signing key at its next start".to_owned(),
        StateMsg::LisaInUse { classes } => format!(
            "the target's lisa/ is in use ({}); it must hold only what `sudo andromeda rescue factory-reset --level lisa` leaves (--yes does not override this)",
            classes
                .iter()
                .map(|(class, n)| format!("{} {n}", lisa_class(class)))
                .collect::<Vec<_>>()
                .join(" · ")
        ),
        StateMsg::UnknownGroup { group } => format!(
            "[accounts] workspace_group names {group}, which is no group on this host"
        ),
        StateMsg::CallTtl { error } => format!(
            "the deployment configuration is refused: {error} (andromedad refuses it too); nothing was read or changed"
        ),
        StateMsg::NothingToResume => "no import was cut short: nothing to resume".to_owned(),
        StateMsg::FinishedEarlier { staging } => format!(
            "an earlier import ({staging}) was finished and is now the volume's; this archive was not imported"
        ),
        StateMsg::ResumeFirst { staging } => format!(
            "an import was cut short ({staging}): run `sudo andromeda state import --resume` first, which finishes or rolls it back"
        ),
    }
}

fn console(message: &ConsoleMsg) -> String {
    match message {
        ConsoleMsg::NotOperator { principal } => format!(
            "the console is for the operator; this account is the {principal} principal \
             (see `andromeda whoami`)"
        ),
        ConsoleMsg::NotTerminal => "the console needs a terminal on stdin and stdout".to_owned(),
        ConsoleMsg::DumbTerminal => "the console cannot draw on TERM=dumb".to_owned(),
        ConsoleMsg::AgentEnvironment { evidence } => format!(
            "this is the agent's working environment ({evidence}): do not make approvals here"
        ),
        ConsoleMsg::TopBar { .. } | ConsoleMsg::Tabs { .. } => console_frame(message),
        ConsoleMsg::ListHeader => {
            "   ID        KIND    RISK  TAINT  LEFT     SESSION   SUMMARY".to_owned()
        }
        ConsoleMsg::ListRow { .. } | ConsoleMsg::HandledRow { .. } => console_row(message),
        ConsoleMsg::ListEmpty => "   Nothing is waiting for a person.".to_owned(),
        ConsoleMsg::ListNotServed => {
            "   This andromedad does not serve /v2/approvals yet.".to_owned()
        }
        ConsoleMsg::ListFilter {
            filter,
            shown,
            total,
        } => {
            format!("   Filter \"{filter}\": {shown} of {total}")
        }
        ConsoleMsg::ListKeys => {
            " Enter details   d deny   Space mark   D deny marked   / filter   \
                                  h handled   r refresh   q quit"
                .to_owned()
        }
        ConsoleMsg::HandledTitle => "   Recently handled".to_owned(),
        ConsoleMsg::HandledNone => "   Nothing handled yet.".to_owned(),
        ConsoleMsg::FileHeader { name, op, mode } => format!("── {op} {name} {mode} ──"),
        ConsoleMsg::FileBinary { size, sha256 } => format!(
            "   binary, {} bytes, sha256 {sha256}",
            size.map_or_else(|| "?".to_owned(), |s| s.to_string())
        ),
        ConsoleMsg::FileTruncated => "   (the diff is cut here at 64 KiB)".to_owned(),
        ConsoleMsg::DetailEnd => "── end ──".to_owned(),
        ConsoleMsg::DetailMore { from, to, total } => {
            format!("── lines {from}–{to} of {total} · PgDn for more ──")
        }
        ConsoleMsg::DetailKeys {
            can_approve,
            files,
            session,
        } => format!(
            " {}   d deny   x raw JSON{}   Esc back",
            match (can_approve, session) {
                (true, true) => "a approve once   s allow for this session",
                (true, false) => "a approve once",
                (false, _) => "(page through all of it before approving)",
            },
            if *files { "   Tab next file" } else { "" }
        ),
        ConsoleMsg::ApprovePrompt { .. }
        | ConsoleMsg::DenyPrompt
        | ConsoleMsg::DenyMarkedPrompt { .. }
        | ConsoleMsg::FilterPrompt { .. } => console_prompt(message),
        ConsoleMsg::Approved { scope, seq } => format!(" Approved ({scope}){}", audit_seq(*seq)),
        ConsoleMsg::Denied { seq } => format!(" Denied{}", audit_seq(*seq)),
        ConsoleMsg::BatchDenied { denied, refused } => {
            format!(" Denied {denied}; {refused} not denied")
        }
        ConsoleMsg::NothingMarked => " Mark items with Space first".to_owned(),
        ConsoleMsg::ReadToTheEnd => {
            " Page through all of it first (PgDn): only then can it be approved".to_owned()
        }
        ConsoleMsg::ScopeNotOffered { scope } => {
            format!(" This item does not offer the {scope} scope")
        }
        ConsoleMsg::Refused { reason } => format!(" Not done: {reason}"),
        ConsoleMsg::Help => "   1–7 Tab: screens · j k ↑ ↓ g G PgUp PgDn: move · Enter Esc: open, \
                             back · a s d: approve once, for the session, deny · Space D: mark, \
                             deny marked (there is no batch approval) · / filter · h handled · \
                             x raw JSON · c cancel a task · f follow the audit · = compare with \
                             the current generation · R roll back, restart · p pin · m mark good \
                             · S S stop · U resume · r refresh · q quit · any key closes this"
            .to_owned(),
        // The screens' lines (T10-16): each helper answers its own and
        // leaves the rest empty; `no_message_renders_empty` holds them to it.
        _ => [console_screen, console_state, console_act]
            .iter()
            .map(|render| render(message))
            .find(|text| !text.is_empty())
            .unwrap_or_default(),
    }
}

fn audit_seq(seq: Option<u64>) -> String {
    seq.map_or_else(String::new, |s| format!(", audit #{s}"))
}

fn console_frame(message: &ConsoleMsg) -> String {
    match message {
        ConsoleMsg::TopBar {
            operator,
            generation,
            posture,
            state,
            time,
        } => format!(
            " Andromeda console · operator {operator} · generation {} · {} · {}   {time}",
            generation.map_or_else(|| "?".to_owned(), |g| g.to_string()),
            posture.as_deref().unwrap_or("posture ?"),
            match state {
                ConsoleState::Running => "● running",
                ConsoleState::Stopped => "■ stopped",
                ConsoleState::Lost => "connection lost, retrying",
            }
        ),
        ConsoleMsg::Tabs { pending, active } => {
            let pending = pending.map_or_else(|| "?".to_owned(), |n| n.to_string());
            let names = [
                format!("1 Pending {pending}"),
                "2 Tasks".to_owned(),
                "3 Audit".to_owned(),
                "4 Budget".to_owned(),
                "5 Generations".to_owned(),
                "6 Services".to_owned(),
                "7 Stop".to_owned(),
            ];
            format!(" {}   ? help  q quit", super::tab_row(&names, *active))
        }
        _ => String::new(),
    }
}

fn console_row(message: &ConsoleMsg) -> String {
    match message {
        ConsoleMsg::ListRow {
            id,
            kind,
            risk,
            tainted,
            left,
            session,
            summary,
        } => format!(
            "{id:<9} {kind:<7} {risk:<5} {:<6} {:<8} {session:<9} {summary}",
            if *tainted { "yes" } else { "no" },
            left.as_deref().unwrap_or("-")
        ),
        ConsoleMsg::HandledRow {
            id,
            kind,
            risk,
            state,
            session,
            summary,
        } => format!("   {id:<9} {kind:<7} {risk:<5} {state:<10} {session:<9} {summary}"),
        _ => String::new(),
    }
}

fn console_prompt(message: &ConsoleMsg) -> String {
    match message {
        ConsoleMsg::ApprovePrompt {
            scope,
            code,
            typed,
            tainted,
        } => format!(
            " {}Approve ({scope}): type {code} and Enter, Esc cancels: {typed}",
            if *tainted {
                "The session is tainted. "
            } else {
                ""
            }
        ),
        ConsoleMsg::DenyPrompt => " Deny: Enter denies, Esc cancels".to_owned(),
        ConsoleMsg::DenyMarkedPrompt { count } => {
            format!(" Deny the {count} marked: Enter denies them, Esc cancels")
        }
        ConsoleMsg::FilterPrompt { typed } => {
            format!(" Filter (Enter applies, Esc clears): {typed}")
        }
        _ => String::new(),
    }
}

fn console_screen(message: &ConsoleMsg) -> String {
    match message {
        ConsoleMsg::NotServedRoute { route } => {
            format!("   This andromedad does not serve {route} yet.")
        }
        ConsoleMsg::Loading => "   Asking andromedad…".to_owned(),
        ConsoleMsg::RefreshKeys => " r refresh   q quit".to_owned(),
        ConsoleMsg::TasksHeader => {
            "   TASK      STATE               REV   ACTS  EVENTS UPDATED  INTENT".to_owned()
        }
        ConsoleMsg::TaskRow {
            id,
            state,
            revision,
            actions,
            events,
            updated,
            intent,
        } => format!(
            "{id:<9} {state:<19} {revision:<5} {actions:<5} {events:<6} {updated:<8} {intent}"
        ),
        ConsoleMsg::TasksEmpty => "   No tasks.".to_owned(),
        ConsoleMsg::TasksKeys => {
            " Enter details (last 50 events)   c cancel   r refresh".to_owned()
        }
        ConsoleMsg::AuditHeader { follow, filter } => format!(
            " Following {} · filter {}",
            if *follow { "●" } else { "○" },
            filter.as_deref().unwrap_or("none")
        ),
        ConsoleMsg::AuditRow {
            seq,
            ts,
            principal,
            kind,
            session,
            summary,
        } => format!("{seq:<7} {ts:<10} {principal:<9} {kind:<20} {session:<9} {summary}"),
        ConsoleMsg::AuditEmpty => "   No audit records yet.".to_owned(),
        ConsoleMsg::AuditKeys => {
            " f follow on/off   / filter   Enter record   g/G first/last".to_owned()
        }
        ConsoleMsg::BudgetHeader => {
            "   SCOPE              REQUESTS          TOKENS IN              \
                                     TOKENS OUT             COST"
                .to_owned()
        }
        ConsoleMsg::BudgetScope { scope, key } => match scope.as_str() {
            "day" => "Today".to_owned(),
            "month" => "This month".to_owned(),
            "session" => format!("Session {key}"),
            "source" => format!("Source {key}"),
            _ => format!("{scope} {key}"),
        },
        ConsoleMsg::BudgetRow {
            scope,
            requests,
            tokens_in,
            tokens_out,
            cost,
            exhausted,
        } => format!(
            "   {scope:<18} {requests:<17} {tokens_in:<22} {tokens_out:<22} {cost}{}",
            exhausted
                .as_ref()
                .map_or_else(String::new, |d| format!("   {d} used up"))
        ),
        ConsoleMsg::BudgetProviders { text } => format!("   By provider: {text}"),
        ConsoleMsg::BudgetNone => "   No budget has a limit.".to_owned(),
        _ => String::new(),
    }
}

fn console_state(message: &ConsoleMsg) -> String {
    match message {
        ConsoleMsg::GenerationsHeader => {
            "    GEN   TIME         SOURCE                          MARKS              TITLE"
                .to_owned()
        }
        ConsoleMsg::GenerationRow { .. } => generation_row(message),
        ConsoleMsg::GenerationsEmpty => "   No generations.".to_owned(),
        ConsoleMsg::GenerationsKeys => " Enter details   = compare with current   R roll back to \
                                         this   p pin/unpin   m mark good"
            .to_owned(),
        ConsoleMsg::ServicesHeader => {
            "   NAME      ACCOUNT  STATE      PID     UP       RESTARTS  MEMORY".to_owned()
        }
        ConsoleMsg::ServiceRow {
            name,
            account,
            state,
            pid,
            uptime,
            restarts,
            memory,
        } => format!(
            "{name:<9} {account:<8} {state:<10} {pid:<7} {uptime:<8} {restarts:<9} {memory}"
        ),
        ConsoleMsg::ServicesInternal { text } => format!("   Internal: {text}"),
        ConsoleMsg::ServicesEmpty => "   No services.".to_owned(),
        ConsoleMsg::ServicesKeys => {
            " R restart the selected one   l log tail   r refresh".to_owned()
        }
        ConsoleMsg::StopState { stopped, since, by } => match (stopped, since, by) {
            (false, ..) => " State: ● running".to_owned(),
            (true, since, by) => format!(
                " State: ■ stopped since {} by {}",
                since.as_deref().unwrap_or("?"),
                by.as_deref().unwrap_or("?")
            ),
        },
        ConsoleMsg::StopWill => " A stop kills every process of the agent account, stops lisa \
                                 and the resident services, makes the model gateway refuse every \
                                 request and pauses the schedules."
            .to_owned(),
        ConsoleMsg::StopWont => " It does not delete data, roll back a generation or take back \
                                 requests already sent. The stop holds across restarts."
            .to_owned(),
        ConsoleMsg::StopKeys { stopped } => if *stopped {
            " U resume (type the code)"
        } else {
            " S stop now (S again to confirm)"
        }
        .to_owned(),
        ConsoleMsg::OverlayKeys => " j/k PgUp/PgDn move   Esc back".to_owned(),
        ConsoleMsg::DiffNone => "   No differences.".to_owned(),
        _ => String::new(),
    }
}

fn generation_row(message: &ConsoleMsg) -> String {
    let ConsoleMsg::GenerationRow {
        generation,
        current,
        good,
        pinned,
        review,
        time,
        source,
        title,
    } = message
    else {
        return String::new();
    };
    let marks: Vec<&str> = [
        (*current, "current"),
        (*good, "good"),
        (*pinned, "pinned"),
        (*review, "review"),
    ]
    .into_iter()
    .filter_map(|(on, word)| on.then_some(word))
    .collect();
    let marks = if marks.is_empty() {
        "-".to_owned()
    } else {
        marks.join(", ")
    };
    let star = if *current { "*" } else { " " };
    format!("{star}{generation:<5} {time:<12} {source:<31} {marks:<18} {title}")
}

fn console_act(message: &ConsoleMsg) -> String {
    match message {
        ConsoleMsg::CancelPrompt { id, to } => {
            format!(" Move task {id} to {to}: Enter, Esc cancels")
        }
        ConsoleMsg::CannotCancel { state } => {
            format!(" A task that is {state} cannot be cancelled")
        }
        ConsoleMsg::RollbackPrompt {
            generation,
            code,
            typed,
        } => format!(
            " Roll back to generation {generation}: type {code} and Enter, Esc cancels: {typed}"
        ),
        ConsoleMsg::PinPrompt { generation, pin } => format!(
            " {} generation {generation}: Enter, Esc cancels",
            if *pin { "Pin" } else { "Unpin" }
        ),
        ConsoleMsg::MarkGoodPrompt { generation } => format!(
            " Mark generation {generation} good (clears the review mark): Enter, Esc cancels"
        ),
        ConsoleMsg::RestartPrompt {
            service,
            code,
            typed,
        } => format!(" Restart {service}: type {code} and Enter, Esc cancels: {typed}"),
        ConsoleMsg::StopPrompt => {
            " Press S again to stop everything now; any other key cancels".to_owned()
        }
        ConsoleMsg::ResumePrompt { code, typed } => {
            format!(" Resume: type {code} and Enter, Esc cancels: {typed}")
        }
        ConsoleMsg::AuditFilterPrompt { typed } => {
            format!(" Filter by kind (Enter applies, Esc clears): {typed}")
        }
        ConsoleMsg::TaskMoved { id, to } => format!(" Task {id} is now {to}"),
        ConsoleMsg::RolledBack { generation } => {
            format!(" Rolled back: a new generation with generation {generation}'s content")
        }
        ConsoleMsg::PinDone { generation, pin } => format!(
            " Generation {generation} {}",
            if *pin { "pinned" } else { "unpinned" }
        ),
        ConsoleMsg::MarkedGood { generation } => {
            format!(" Generation {generation} marked good")
        }
        ConsoleMsg::Restarting { service } => format!(" Restarting {service}"),
        ConsoleMsg::StoppedNow => " Stopped. U resumes.".to_owned(),
        ConsoleMsg::ResumedNow => " Resumed".to_owned(),
        ConsoleMsg::AlreadyStopped => " Already stopped".to_owned(),
        ConsoleMsg::NotStopped => " Nothing is stopped".to_owned(),
        ConsoleMsg::LogsLater => {
            " andromedad does not serve service logs yet: see logs/ on the volume".to_owned()
        }
        ConsoleMsg::StopUnknown => {
            " State: not known (no current answer from andromedad): S and U do nothing".to_owned()
        }
        ConsoleMsg::ScreenRefused { status, code } => {
            format!("   andromedad answered {status} {code}")
        }
        ConsoleMsg::TasksUnreadable { count } => {
            format!("   {count} task records could not be read (andromedad's warnings)")
        }
        ConsoleMsg::NotConfirmed => {
            " andromedad answered, but its answer does not say it was done".to_owned()
        }
        ConsoleMsg::ChangeBase {
            proposer,
            base_generation,
        } => format!("Proposed by {proposer}, on generation {base_generation}"),
        ConsoleMsg::ChangeClassification { text } => {
            format!("Classification (bound by the digest): {text}")
        }
        ConsoleMsg::ChangeEffects { text } => format!("Effects: {text}"),
        ConsoleMsg::ChangeWarning { text } => format!("Warning: {text}"),
        ConsoleMsg::DiffsByDaemon => "The files below are as andromedad draws them; the digest \
                                      binds each file's content by its sha256."
            .to_owned(),
        ConsoleMsg::PasteCancelled => " A paste cancels the prompt: type the code".to_owned(),
        ConsoleMsg::MesgFailed { error } => {
            format!(" Other users can still write to this terminal (mesg n failed: {error})")
        }
        ConsoleMsg::NoCode => {
            " No confirmation code could be made: nothing can be approved".to_owned()
        }
        _ => String::new(),
    }
}

pub(super) fn session_code_en(code: andromeda_runtime::sessions::BrokenLogCode) -> &'static str {
    use andromeda_runtime::sessions::BrokenLogCode as C;
    match code {
        C::ChainBreak => "a record does not hash the one before it",
        C::SeqGap => "records are missing, repeated or out of order",
        C::InvalidRecord => "a line continues the chain but is not a session record",
        C::UnreadableLine => "a line that is not JSON has records after it",
        C::FoldError => "the records do not make one session",
        C::MissingLog => "its checkpoint is there and its log is not",
        C::SetAside => "it was set aside as corrupt earlier (kept as events.corrupt.jsonl)",
        C::Unreadable => "the log could not be read",
        C::SignatureInvalid => "an envelope or grant does not carry this kernel's signature",
    }
}
