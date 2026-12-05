//! `andromeda mcp serve` (T10 §4.6.8, T10-10): the MCP server of T09 on
//! stdin and stdout, speaking to `andromedad` over the control socket.
//!
//! This module only wires things up: the server itself is
//! `andromeda_mcp::serve`, a blocking loop (T10 §9 item 1). Two properties
//! of T09 depend on the wiring and are tested here:
//!
//! - **Safe retries** (T09 §4.9): only a failure in which nothing was sent
//!   ([`ClientError::is_unreachable`]: no socket, nothing listening, the
//!   connect timed out) becomes `andromedad_unreachable`, the one code the
//!   server retries. A connection closed without an answer
//!   (`EmptyResponse`) may have delivered the request, so it is never
//!   mapped to it: an execution must not run twice.
//! - **Token redaction** (T09 §4.7, §5): the gateway token variables and
//!   `LISA_WEB_TOKEN` of the LISA process become `Config.tokens`, so their
//!   values never appear in a result.
//!
//! stdout carries protocol messages only; nothing else in this process
//! writes to it.

use std::ffi::OsString;
use std::path::Path;

use andromeda_mcp::{ApiError, Config, ControlApi};
use serde_json::Value;

use crate::client::{Client, ClientError, Method};
use crate::failure::CliError;
use crate::gate::hook::TOKEN_VARIABLES;

#[derive(Debug, clap::Subcommand)]
pub(crate) enum McpCommand {
    /// Serve the andromeda MCP tools on stdin/stdout (one JSON-RPC message
    /// per line).
    Serve,
}

/// The control interface over the CLI's UNIX-socket client.
struct SocketApi {
    client: Client,
}

impl ControlApi for SocketApi {
    fn request(
        &self,
        method: andromeda_mcp::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, ApiError> {
        let method = match method {
            andromeda_mcp::Method::Get => Method::Get,
            andromeda_mcp::Method::Post => Method::Post,
        };
        self.client
            .send(method, path, body)
            .map_err(|error| api_error(&error))
    }
}

/// A client failure as the MCP server sees it (T09 §4.4.4).
fn api_error(error: &ClientError) -> ApiError {
    let local = |code: Option<&str>| ApiError {
        status: None,
        code: code.map(str::to_owned),
        message: error.to_string(),
        details: None,
    };
    if error.is_unreachable() {
        return local(Some("andromedad_unreachable"));
    }
    match error {
        ClientError::Http(failure) => ApiError {
            status: Some(failure.status),
            code: failure.code.clone(),
            message: failure.message.clone().unwrap_or_else(|| error.to_string()),
            details: failure.details.clone(),
        },
        ClientError::VersionMismatch { .. } => local(Some("api_version_mismatch")),
        ClientError::Timeout { .. } => local(Some("timeout_local")),
        // The request may have reached the daemon: no code, so the server
        // reports "unavailable" without retrying.
        _ => local(None),
    }
}

/// The values to redact: the gateway token variables and `LISA_WEB_TOKEN`
/// of this process, at least 16 bytes long and valid UTF-8 (T09 §5).
fn tokens(vars: impl IntoIterator<Item = (OsString, OsString)>) -> Vec<String> {
    vars.into_iter()
        .filter(|(key, _)| {
            key.to_str()
                .is_some_and(|name| TOKEN_VARIABLES.contains(&name))
        })
        .filter_map(|(_, value)| value.into_string().ok())
        .filter(|token| token.len() >= 16)
        .collect()
}

/// The server configuration for this LISA process.
fn config(vars: impl IntoIterator<Item = (OsString, OsString)>) -> Config {
    let vars: Vec<(OsString, OsString)> = vars.into_iter().collect();
    let session = vars
        .iter()
        .find(|(key, _)| key == "ANDROMEDA_SESSION")
        .and_then(|(_, value)| value.to_str())
        .filter(|id| !id.is_empty())
        .map(str::to_owned);
    Config {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        session,
        tokens: tokens(vars),
        // The tools themselves arrive with T09-3 to T09-5.
        tools: Vec::new(),
    }
}

/// Runs `command` until stdin ends.
///
/// # Errors
/// A [`CliError`] (exit 1) when stdin cannot be read.
pub(crate) fn run(command: &McpCommand, socket: &Path) -> Result<(), CliError> {
    match command {
        McpCommand::Serve => {
            let api: std::sync::Arc<dyn ControlApi> = std::sync::Arc::new(SocketApi {
                client: Client::unix(socket),
            });
            andromeda_mcp::serve(
                std::io::stdin().lock(),
                std::io::stdout(),
                config(std::env::vars_os()),
                &api,
            )
            .map_err(|error| CliError::runtime(format!("mcp serve: cannot read stdin: {error}")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::HttpFailure;

    /// T09 §4.9: only "nothing was sent" is retryable.
    #[test]
    fn only_failures_before_sending_are_unreachable() {
        let unreachable = [
            ClientError::SocketMissing { path: "/x".into() },
            ClientError::NotListening { path: "/x".into() },
            ClientError::Timeout {
                target: "/x".into(),
                action: "connect to",
            },
        ];
        for error in &unreachable {
            assert_eq!(
                api_error(error).code.as_deref(),
                Some("andromedad_unreachable"),
                "{error:?}"
            );
        }
        // Adversarial (#143 review): the request may have been delivered.
        for error in [
            ClientError::EmptyResponse {
                target: "/x".into(),
            },
            ClientError::Response("garbage".into()),
            ClientError::Transport {
                target: "/x".into(),
                action: "read the response from",
                source: std::io::Error::other("reset"),
            },
        ] {
            let mapped = api_error(&error);
            assert_eq!((mapped.status, mapped.code), (None, None), "{error:?}");
        }
        assert_eq!(
            api_error(&ClientError::VersionMismatch {
                target: "/x".into(),
                found: None
            })
            .code
            .as_deref(),
            Some("api_version_mismatch")
        );
        assert_eq!(
            api_error(&ClientError::Timeout {
                target: "/x".into(),
                action: "read the response from"
            })
            .code
            .as_deref(),
            Some("timeout_local")
        );
    }

    #[test]
    fn http_failures_keep_the_daemons_envelope() {
        let error = ClientError::Http(Box::new(HttpFailure {
            target: "/x".into(),
            request: "POST /v2/exec".into(),
            status: 409,
            code: Some("generation_conflict".into()),
            message: Some("the system changed".into()),
            details: Some(serde_json::json!({"current": 7})),
        }));
        assert_eq!(
            api_error(&error),
            ApiError {
                status: Some(409),
                code: Some("generation_conflict".into()),
                message: "the system changed".into(),
                details: Some(serde_json::json!({"current": 7})),
            }
        );
    }

    /// T09 §5: every gateway token variable and the web token are redacted;
    /// nothing else is.
    #[test]
    fn the_token_list_comes_from_the_five_variables() {
        let pairs = [
            ("ANTHROPIC_API_KEY", "agw_aaaaaaaaaaaaaaaaaaaaaaaa"),
            ("OPENAI_API_KEY", "agw_bbbbbbbbbbbbbbbbbbbbbbbb"),
            ("GEMINI_API_KEY", "agw_cccccccccccccccccccccccc"),
            ("LISA_API_KEY", "agw_dddddddddddddddddddddddd"),
            ("LISA_WEB_TOKEN", "web-token-0123456789abcdef"),
            ("OTHER_API_KEY", "not-ours-0123456789abcdef"),
            ("OPENAI_BASE_URL", "http://127.0.0.1:7780/openai"),
            ("LISA_API_KEY_SHORT", "short"),
            ("ANDROMEDA_SESSION", "7979a783-3202-4c37-81e0-5504bb5f6049"),
        ];
        let config = config(
            pairs
                .iter()
                .map(|(key, value)| (OsString::from(key), OsString::from(value))),
        );
        assert_eq!(
            config.tokens,
            [
                "agw_aaaaaaaaaaaaaaaaaaaaaaaa",
                "agw_bbbbbbbbbbbbbbbbbbbbbbbb",
                "agw_cccccccccccccccccccccccc",
                "agw_dddddddddddddddddddddddd",
                "web-token-0123456789abcdef"
            ]
        );
        assert_eq!(
            config.session.as_deref(),
            Some("7979a783-3202-4c37-81e0-5504bb5f6049")
        );
        assert_eq!(config.version, env!("CARGO_PKG_VERSION"));
        let short = super::config([(OsString::from("LISA_WEB_TOKEN"), OsString::from("short"))]);
        assert!(short.tokens.is_empty(), "under 16 bytes is not a token");
    }
}
