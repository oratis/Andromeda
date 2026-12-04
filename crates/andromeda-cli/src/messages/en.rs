//! English catalog. The default language (T10 §4.4).

use std::fmt::Write as _;

use super::{Msg, Who};

fn user_or_uid(who: &Who) -> String {
    who.user
        .clone()
        .or_else(|| who.uid.map(|uid| uid.to_string()))
        .unwrap_or_else(|| "<user>".to_owned())
}

pub(super) fn render(message: &Msg) -> String {
    match message {
        Msg::PrincipalUnknown { who } => format!(
            "andromedad does not recognize the current identity: {who} is not root and not in \
             the andromeda-operators group. Ask an administrator to run `usermod -aG \
             andromeda-operators {}` and log in again, or run this command with sudo.",
            user_or_uid(who)
        ),
        Msg::NeedsOperatorTool { who } => format!(
            "This command needs an operator. The current process is identified as tool ({who}) \
             — the agent's working identity, which by design cannot approve, enter keys, roll \
             back or stop the system. Run it as an operator in a separate terminal, an SSH \
             session or a container exec."
        ),
        Msg::NeedsOperatorHarness { who } => format!(
            "This command needs an operator. The current process is identified as harness \
             ({who}). LISA and its child processes may propose changes and read their own \
             sessions' records, but cannot decide."
        ),
        Msg::OperatorNotAllowed => {
            "Operators cannot call this endpoint (it belongs to the harness).".to_owned()
        }
        Msg::NeedsOperatorOther { principal, who } => format!(
            "This command is not available to the {principal} principal ({who}). Run it as an \
             operator."
        ),
        Msg::Ring0Immutable => "This change touches the trust kernel itself and cannot go \
                                through the change pipeline; it is only updated with a release."
            .to_owned(),
        Msg::Stopped => {
            "The system is in emergency stop. Resume it with: andromeda resume".to_owned()
        }
        Msg::DaemonSaid { message } => format!("andromedad said: {message}"),
        Msg::WhoamiLine {
            principal,
            uid,
            listener,
        } => {
            let mut line = principal.clone();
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
        Msg::VersionCli {
            version,
            commit,
            target,
        } => format!("andromeda {version} (commit {commit}, {target})"),
        Msg::VersionDaemon { version } => format!("andromedad {version}"),
        Msg::VersionDaemonUnreachable => "andromedad: not reachable".to_owned(),
    }
}
