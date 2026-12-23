//! v2 commands (T10 §4.5). One function per command; each returns a
//! [`CliError`] carrying its exit code.

pub(crate) mod approvals;
pub(crate) mod audit;
mod chain;
pub(crate) mod change;
pub(crate) mod chat;
pub(crate) mod completions;
pub(crate) mod control;
pub(crate) mod doctor;
pub(crate) mod exec;
mod footprint;
pub(crate) mod generation;
pub(crate) mod keys;
pub(crate) mod opchange;
pub(crate) mod rescue;
pub(crate) mod session;
pub(crate) mod setup;
pub(crate) mod state;
pub(crate) mod usage;

use std::path::PathBuf;

use serde_json::{Value, json};

use crate::client::{Client, ClientError, Method};
use crate::failure::CliError;
use crate::messages::Msg;
use crate::output::{Output, sanitize_line};

/// What every v2 command needs.
#[derive(Debug, Clone)]
pub(crate) struct Context {
    pub(crate) output: Output,
    pub(crate) socket: PathBuf,
    /// The global `--yes` (T10 §4.4): confirmations answered yes.
    pub(crate) yes: bool,
}

impl Context {
    pub(crate) fn client(&self) -> Client {
        Client::unix(&self.socket)
    }

    /// `send`, with failures turned into explained [`CliError`]s.
    pub(crate) fn request(
        &self,
        client: &Client,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, CliError> {
        client
            .send(method, path, body)
            .map_err(|error| CliError::from_client(&error, client, self.output))
    }

    /// `send_bytes`, with failures turned into explained [`CliError`]s.
    pub(crate) fn request_bytes(
        &self,
        client: &Client,
        method: Method,
        path: &str,
        body: &[u8],
    ) -> Result<Value, CliError> {
        client
            .send_bytes(method, path, body)
            .map_err(|error| CliError::from_client(&error, client, self.output))
    }

    /// `send_raw`, with failures turned into explained [`CliError`]s.
    pub(crate) fn request_raw(
        &self,
        client: &Client,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Vec<u8>, CliError> {
        client
            .send_raw(method, path, body)
            .map_err(|error| CliError::from_client(&error, client, self.output))
    }
}

/// `andromeda whoami` (`GET /v2/whoami`).
pub(crate) fn whoami(context: &Context) -> Result<(), CliError> {
    let client = context.client();
    if context.output.json {
        let body = context.request_raw(&client, Method::Get, "/v2/whoami", None)?;
        return Output::raw(&body);
    }
    let value = context.request(&client, Method::Get, "/v2/whoami", None)?;
    context.output.line(&Msg::WhoamiLine {
        principal: sanitize_line(
            value
                .get("principal")
                .and_then(Value::as_str)
                .unwrap_or("?"),
        ),
        uid: value
            .get("uid")
            .and_then(Value::as_u64)
            .and_then(|uid| u32::try_from(uid).ok()),
        listener: value
            .get("listener")
            .and_then(Value::as_str)
            .map(sanitize_line),
    })
}

/// Version facts compiled into this binary.
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const COMMIT: &str = match option_env!("ANDROMEDA_BUILD_COMMIT") {
    Some(commit) => commit,
    None => "unknown",
};
pub(crate) const TARGET: &str = env!("ANDROMEDA_TARGET");

/// `andromeda version`: the CLI's version, build commit and target triple,
/// plus what the daemon says. Succeeds whatever the daemon does, and tells
/// apart a daemon that cannot be reached, one that refuses, one that speaks
/// another API version and one whose answer has no version.
pub(crate) fn version(context: &Context) -> Result<(), CliError> {
    let (daemon, problem) = match context.client().send(Method::Get, "/v2/health", None) {
        Ok(health) => match health.get("version").and_then(Value::as_str) {
            Some(version) => (Some(sanitize_line(version)), None),
            None => (None, Some(("no_version", Msg::VersionDaemonFailed))),
        },
        Err(error) if error.may_be_restart() => {
            (None, Some(("unreachable", Msg::VersionDaemonUnreachable)))
        }
        Err(ClientError::VersionMismatch { found, .. }) => (
            None,
            Some((
                "api_version_mismatch",
                Msg::VersionDaemonMismatch {
                    found: found.as_deref().map(sanitize_line),
                },
            )),
        ),
        Err(error) => match error.status() {
            Some(status @ (401 | 403)) => (
                None,
                Some(("refused", Msg::VersionDaemonRefused { status })),
            ),
            _ => (None, Some(("error", Msg::VersionDaemonFailed))),
        },
    };
    if context.output.json {
        return Output::data(&json!({
            "cli_version": VERSION,
            "build_commit": COMMIT,
            "target": TARGET,
            "daemon_version": daemon,
            "daemon_error": problem.as_ref().map(|(code, _)| *code),
        }));
    }
    context.output.line(&Msg::VersionCli {
        version: VERSION,
        commit: COMMIT,
        target: TARGET,
    })?;
    context.output.line(&match (daemon, problem) {
        (Some(version), _) => Msg::VersionDaemon { version },
        (None, Some((_, message))) => message,
        (None, None) => Msg::VersionDaemonFailed,
    })
}
