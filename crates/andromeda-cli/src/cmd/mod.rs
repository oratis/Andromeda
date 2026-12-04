//! v2 commands (T10 §4.5). One function per command; each returns a
//! [`CliError`] carrying its exit code.

use std::path::PathBuf;

use serde_json::{Value, json};

use crate::client::{Client, Method};
use crate::failure::CliError;
use crate::messages::Msg;
use crate::output::{Output, sanitize};

/// What every v2 command needs.
#[derive(Debug, Clone)]
pub(crate) struct Context {
    pub(crate) output: Output,
    pub(crate) socket: PathBuf,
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
}

/// `andromeda whoami` (`GET /v2/whoami`).
pub(crate) fn whoami(context: &Context) -> Result<(), CliError> {
    let client = context.client();
    let value = context.request(&client, Method::Get, "/v2/whoami", None)?;
    if context.output.json {
        return Output::data(&value);
    }
    context.output.line(&Msg::WhoamiLine {
        principal: sanitize(
            value
                .get("principal")
                .and_then(Value::as_str)
                .unwrap_or("?"),
        ),
        uid: value
            .get("uid")
            .and_then(Value::as_u64)
            .and_then(|uid| u32::try_from(uid).ok()),
        listener: value.get("listener").and_then(Value::as_str).map(sanitize),
    });
    Ok(())
}

/// Version facts compiled into this binary.
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const COMMIT: &str = match option_env!("ANDROMEDA_BUILD_COMMIT") {
    Some(commit) => commit,
    None => "unknown",
};
pub(crate) const TARGET: &str = env!("ANDROMEDA_TARGET");

/// `andromeda version`: the CLI's version, build commit and target triple,
/// plus the daemon's version when it answers. Succeeds without a daemon.
pub(crate) fn version(context: &Context) -> Result<(), CliError> {
    let daemon = context
        .client()
        .send(Method::Get, "/v2/health", None)
        .ok()
        .and_then(|health| health.get("version").and_then(Value::as_str).map(sanitize));
    if context.output.json {
        return Output::data(&json!({
            "cli_version": VERSION,
            "build_commit": COMMIT,
            "target": TARGET,
            "daemon_version": daemon,
        }));
    }
    context.output.line(&Msg::VersionCli {
        version: VERSION,
        commit: COMMIT,
        target: TARGET,
    });
    context.output.line(&match daemon {
        Some(version) => Msg::VersionDaemon { version },
        None => Msg::VersionDaemonUnreachable,
    });
    Ok(())
}
