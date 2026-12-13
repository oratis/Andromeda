//! `andromeda mcp serve` (T10 §4.6.8, T10-10): the MCP server of T09 on
//! stdin and stdout, speaking to `andromedad` over the control socket.
//!
//! The server itself is `andromeda_mcp::serve_with`, a blocking loop (T10
//! §9 item 1); this module owns the process around it (T09 §5, T10 §4.6.8).
//! The properties that depend on it are tested here:
//!
//! - **Safe retries** (T09 §4.9): only a failure in which nothing was sent
//!   ([`ClientError::is_unreachable`]: no socket, nothing listening, the
//!   connect failed or timed out) becomes `andromedad_unreachable`, the one
//!   code the server retries. A failure after sending may have delivered
//!   the request, so it is `internal_error` and reads "outcome unknown": an
//!   execution must not run twice.
//! - **Model-facing messages**: the client's own texts advise an operator
//!   (`sudo andromeda rescue`, "Retry"); the model gets a reason only.
//! - **Token redaction** (T09 §4.7, §5): the gateway token variables and
//!   `LISA_WEB_TOKEN` of the LISA process become `Config.tokens`, so their
//!   values never appear in a result. A missing `LISA_WEB_TOKEN` is warned
//!   about on stderr.
//! - **Quiet panics**: the panic hook prints the location only, since a
//!   panic message can quote output, and stderr reaches the `lisa` service
//!   log unredacted.
//! - **Signals**: SIGTERM, SIGINT and SIGHUP cancel the running calls and
//!   give them [`SIGNAL_GRACE`], then send TERM to every process the
//!   execution tools still run, before the process exits with 128 + n, as
//!   the end of input does.
//! - **Execution** (T09-5): `andromeda_exec` sends the action the gate's own
//!   translation builds ([`exec_action`]), so `/v2/exec` gets exactly what
//!   the hook authorized, and a self-authorized call records the hook's
//!   taint ([`exec_taint`]).
//! - **Generation tools** (T09 §4.6, T09-7): the current generation's
//!   exposed command tools are listed after T09's own, read once at start
//!   through the `harness` link ([`harness_tools`]); a manifest or schema
//!   that does not pass is left out with a line on stderr. A call sends the
//!   gate's own translation ([`tool_action`]) and records the taint its
//!   manifest declares ([`tool_taint`]).
//!
//! stdout carries protocol messages only; nothing else in this process
//! writes to it.

use std::ffi::OsString;
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use andromeda_core::paths::Paths;
use andromeda_core::{Action, CallId};
use andromeda_mcp::exec::{ExecSupport, ExecTable};
use andromeda_mcp::{ApiError, Config, ControlApi, Frames, Shutdown, Tool};
use serde_json::Value;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use crate::client::{Client, ClientError, Method};
use crate::failure::CliError;
use crate::gate::hook::TOKEN_VARIABLES;
use crate::gate::{taint, translate};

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

fn method(method: andromeda_mcp::Method) -> Method {
    match method {
        andromeda_mcp::Method::Get => Method::Get,
        andromeda_mcp::Method::Post => Method::Post,
    }
}

impl ControlApi for SocketApi {
    fn request(
        &self,
        method: andromeda_mcp::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, ApiError> {
        self.client
            .send(self::method(method), path, body)
            .map_err(|error| api_error(&error))
    }

    /// [`Client::send_within`]: the answer may be silent until `deadline`.
    fn request_within(
        &self,
        method: andromeda_mcp::Method,
        path: &str,
        body: Option<&Value>,
        deadline: std::time::Duration,
    ) -> Result<Value, ApiError> {
        self.client
            .send_within(self::method(method), path, body, deadline)
            .map_err(|error| api_error(&error))
    }

    /// The client's NDJSON reader (T10-2): a stream silent for 120 s, cut
    /// off, or ending inside a line yields an error as its last item.
    fn stream(
        &self,
        method: andromeda_mcp::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Frames, ApiError> {
        let lines = self
            .client
            .stream(self::method(method), path, body)
            .map_err(|error| api_error(&error))?;
        Ok(Box::new(
            lines.map(|line| line.map_err(|error| api_error(&error))),
        ))
    }
}

/// The tool's name as the hook sees it.
const EXEC_TOOL: &str = "mcp__andromeda__andromeda_exec";

/// The action of an `andromeda_exec` input: the gate's own translation
/// (T09 §4.5.1), from this process's directory as the hook's is LISA's.
/// The tool takes absolute directories only, so the two cannot differ.
fn exec_action(input: &Value) -> Result<Action, String> {
    let cwd = std::env::current_dir().map_err(|error| format!("no current directory: {error}"))?;
    let mut actions = translate::actions(EXEC_TOOL, input, &cwd).map_err(|(_, message)| message)?;
    match (actions.pop(), actions.is_empty()) {
        (Some(action @ Action::Execute { .. }), true) => Ok(action),
        _ => Err("the input does not describe one program to run".to_owned()),
    }
}

/// The taint the hook records after allowing `input` (T11 §4.10): a
/// networked command brings outside content.
fn exec_taint(input: &Value, call: CallId) -> Option<Value> {
    let (kind, reference) = taint::hook_source(EXEC_TOOL, input)?;
    Some(taint::body(kind, &reference, Some(&call.to_string())))
}

/// The action of a call of generation tool `name` (T09 §4.6): the gate's own
/// translation of `mcp__andromeda__<name>`, so `/v2/exec` gets exactly what
/// the hook authorized. Anything but one `Execute` (a name the generation
/// has no tool for) is refused.
fn tool_action(name: &str, input: &Value) -> Result<Action, String> {
    let cwd = std::env::current_dir().map_err(|error| format!("no current directory: {error}"))?;
    let mut actions = translate::actions(&format!("mcp__andromeda__{name}"), input, &cwd)
        .map_err(|(_, message)| message)?;
    match (actions.pop(), actions.is_empty()) {
        (Some(action @ Action::Execute { .. }), true) => Ok(action),
        _ => Err(format!("{name} is not a tool of the current generation")),
    }
}

/// The taint the hook records after allowing a call of generation tool
/// `name`: what its manifest's `taint_output` declares (T11 §4.10).
fn tool_taint(name: &str, input: &Value, call: CallId) -> Option<Value> {
    let (kind, reference) = taint::hook_source(&format!("mcp__andromeda__{name}"), input)?;
    Some(taint::body(kind, &reference, Some(&call.to_string())))
}

/// The current generation's tools for `tools/list` (T09 §4.6), read through
/// `paths`' `harness` link, and a line for each one left out. A tool whose
/// name Warden reads as anything but a plain write is left out too: LISA
/// would hand every call to the person (`purchase`, `credential`) or ask
/// each time (#392 review), so the tool could not serve its purpose. They
/// are read once per process, so their names and descriptions live as long
/// as it.
fn harness_tools(paths: &Paths) -> (Vec<Tool>, Vec<String>) {
    let (listed, mut skipped) = andromeda_harness::tool_call::listed(paths);
    let tools = listed
        .into_iter()
        .filter(|tool| {
            let category = crate::gate::warden::category(&tool.name);
            let plain = category == "write";
            if !plain {
                skipped.push(format!(
                    "tools/{}: Warden reads the name as {category}, not as a plain write, so \
                     LISA would not let it run unasked; rename the tool",
                    tool.name
                ));
            }
            plain
        })
        .map(|tool| {
            andromeda_mcp::exec::harness_tool(
                Box::leak(tool.name.into_boxed_str()),
                Box::leak(tool.description.into_boxed_str()),
                tool.input_schema,
            )
        })
        .collect();
    (tools, skipped)
}

/// How long a signal waits for the running calls to end: the grace of the
/// end of input (T09 §4.8).
const SIGNAL_GRACE: Duration = Duration::from_secs(5);

/// Model-facing reasons for local failures (T09 §4.4.4).
const UNREACHABLE: &str = "andromedad is not reachable; nothing was sent";
const OUTCOME_UNKNOWN: &str = "the request may have reached andromedad, but no complete answer \
                               came back, so its outcome is unknown; check the status before \
                               trying again";
const NO_ANSWER_IN_TIME: &str = "andromedad did not answer in time, so the outcome is unknown; \
                                 check the status before trying again";
const VERSION_MISMATCH: &str = "this andromeda and andromedad are different versions";
const NOT_BUILT: &str = "the request could not be built; nothing was sent";

/// A client failure as the MCP server sees it (T09 §4.4.4). The message is
/// written for the model: never the client's own text, which advises an
/// operator (#154 review).
fn api_error(error: &ClientError) -> ApiError {
    let local = |code: &str, message: &str| ApiError {
        status: None,
        code: Some(code.to_owned()),
        message: message.to_owned(),
        details: None,
    };
    if error.is_unreachable() {
        return local("andromedad_unreachable", UNREACHABLE);
    }
    match error {
        ClientError::Http(failure) => ApiError {
            status: Some(failure.status),
            code: failure.code.clone(),
            message: failure
                .message
                .clone()
                .unwrap_or_else(|| format!("andromedad answered HTTP {}", failure.status)),
            details: failure.details.clone(),
        },
        ClientError::VersionMismatch { .. } => local("api_version_mismatch", VERSION_MISMATCH),
        // Local validation of the request path: nothing left the process.
        ClientError::Request(_) => local("internal_error", NOT_BUILT),
        ClientError::Timeout { .. } => local("timeout_local", NO_ANSWER_IN_TIME),
        // The request may have reached the daemon and run: not retried, and
        // not called "unreachable".
        _ => local("internal_error", OUTCOME_UNKNOWN),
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

/// The stderr warning when `LISA_WEB_TOKEN` cannot be redacted (T09 §4.1
/// allows warnings): after LISA's L2 change drops it from `childEnv()`, the
/// server would otherwise run with only the `agw_` pattern, silently.
fn token_warning(config: &Config, vars: &[(OsString, OsString)]) -> Option<&'static str> {
    let web = tokens(
        vars.iter()
            .filter(|(key, _)| key == "LISA_WEB_TOKEN")
            .cloned(),
    );
    if config.tokens.is_empty() {
        Some(
            "andromeda mcp serve: warning: no gateway token variable and no LISA_WEB_TOKEN of \
             16 bytes or more is set; only tokens shaped like agw_… are redacted from results",
        )
    } else if web.is_empty() {
        Some(
            "andromeda mcp serve: warning: LISA_WEB_TOKEN is not set or is shorter than 16 \
             bytes; the web token cannot be redacted from results",
        )
    } else {
        None
    }
}

/// Whether this is LISA's multi-session web service.
fn web_surface(vars: &[(OsString, OsString)]) -> bool {
    vars.iter()
        .any(|(key, value)| key == "ANDROMEDA_LISA_SURFACE" && value == "web")
}

/// The stderr warning when `ANDROMEDA_SESSION` is ignored on the web surface.
fn session_warning(vars: &[(OsString, OsString)]) -> Option<&'static str> {
    let named = vars
        .iter()
        .any(|(key, value)| key == "ANDROMEDA_SESSION" && !value.is_empty());
    (named && web_surface(vars)).then_some(
        "andromeda mcp serve: warning: ANDROMEDA_SESSION is ignored with \
         ANDROMEDA_LISA_SURFACE=web; calls the hook did not authorize stay unresolved",
    )
}

/// The server configuration for this LISA process.
///
/// `ANDROMEDA_SESSION` is ignored under `ANDROMEDA_LISA_SURFACE=web`: `serve
/// --web` is a multi-session process and never gets one (T11 §4.2.3), and a
/// sub-agent there must not authorize itself in a configured session (#162
/// review).
fn config(vars: impl IntoIterator<Item = (OsString, OsString)>) -> Config {
    let vars: Vec<(OsString, OsString)> = vars.into_iter().collect();
    let session = vars
        .iter()
        .find(|(key, _)| key == "ANDROMEDA_SESSION")
        .and_then(|(_, value)| value.to_str())
        .filter(|id| !id.is_empty() && !web_surface(&vars))
        .map(str::to_owned);
    Config {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        session,
        tokens: tokens(vars),
        tools: andromeda_mcp::tools(),
        exec: Some(ExecSupport::new(exec_action, exec_taint).with_tools(tool_action, tool_taint)),
    }
}

/// Reports a panic by its location only: the message can quote command
/// output or a token, and stderr reaches the `lisa` service log without
/// redaction (#154 review). The call's thread still unwinds, and the server
/// answers the call with -32603.
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let place = info.location().map_or_else(
            || "an unknown place".to_owned(),
            |location| format!("{}:{}", location.file(), location.line()),
        );
        let _ = writeln!(
            std::io::stderr(),
            "andromeda mcp serve: internal error at {place}; details withheld"
        );
    }));
}

/// On SIGTERM, SIGINT or SIGHUP, cancels the running calls, gives them
/// [`SIGNAL_GRACE`], sends TERM to the processes still running, and exits
/// with 128 + n. Without this the process dies at once (LISA's SDK and
/// `systemctl stop` signal it), and no process gets its TERM (#154 review).
fn watch_signals(
    shutdown: Shutdown,
    exec: Option<Arc<ExecTable>>,
    api: Arc<dyn ControlApi>,
) -> std::io::Result<()> {
    let mut signals = Signals::new([SIGTERM, SIGINT, SIGHUP])?;
    std::thread::Builder::new()
        .name("mcp-signals".to_owned())
        .spawn(move || {
            if let Some(signal) = signals.forever().next() {
                let _ = shutdown.cancel_all(SIGNAL_GRACE);
                if let Some(exec) = &exec {
                    exec.terminate_all(&*api);
                }
                let _ = std::io::stdout().flush();
                std::process::exit(128 + signal);
            }
        })?;
    Ok(())
}

/// Runs `command` until stdin ends or a signal arrives.
///
/// # Errors
/// A [`CliError`] (exit 1) when stdin cannot be read or the signal handlers
/// cannot be set up.
pub(crate) fn run(command: &McpCommand, socket: &Path) -> Result<(), CliError> {
    match command {
        McpCommand::Serve => {
            install_panic_hook();
            let vars: Vec<(OsString, OsString)> = std::env::vars_os().collect();
            let mut config = config(vars.iter().cloned());
            let (harness, skipped) = harness_tools(&translate::layout_paths());
            config.tools.extend(harness);
            for line in skipped {
                let _ = writeln!(
                    std::io::stderr(),
                    "andromeda mcp serve: warning: a harness tool is not offered: {line}"
                );
            }
            let api: Arc<dyn ControlApi> = Arc::new(SocketApi {
                client: Client::unix(socket),
            });
            let shutdown = Shutdown::new();
            let table = config.exec.as_ref().map(|exec| Arc::clone(&exec.table));
            watch_signals(shutdown.clone(), table, Arc::clone(&api)).map_err(|error| {
                CliError::runtime(format!("mcp serve: cannot handle signals: {error}"))
            })?;
            for warning in [token_warning(&config, &vars), session_warning(&vars)]
                .into_iter()
                .flatten()
            {
                let _ = writeln!(std::io::stderr(), "{warning}");
            }
            andromeda_mcp::serve_with(
                std::io::stdin().lock(),
                std::io::stdout(),
                config,
                &api,
                &shutdown,
            )
            .map_err(|error| CliError::runtime(format!("mcp serve: cannot read stdin: {error}")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::HttpFailure;

    /// T09 §4.6: `mcp serve` offers the current generation's exposed
    /// command tools, read through the `harness` link, not read-only; one
    /// whose manifest does not validate is left out with a line for stderr.
    /// A name the gate does not translate to one program is refused.
    #[test]
    fn the_generations_tools_are_offered() {
        let (_volume, paths) = translate::generation(translate::REPO_DIGEST);
        let (tools, skipped) = harness_tools(&paths);
        assert_eq!(
            tools.iter().map(|tool| tool.name).collect::<Vec<_>>(),
            ["repo_digest"]
        );
        assert_eq!(
            tools[0].description,
            "[harness tool] a digest of a repository"
        );
        assert!(!tools[0].read_only);
        assert!(skipped.is_empty(), "{skipped:?}");
        let (_broken, broken) =
            translate::generation(&translate::REPO_DIGEST.replace("[limits]", "[limitz]"));
        let (tools, skipped) = harness_tools(&broken);
        assert!(tools.is_empty());
        assert_eq!(skipped.len(), 1);
        assert!(skipped[0].starts_with("tools/repo_digest:"), "{skipped:?}");
        let refused = tool_action("delete_everything", &serde_json::json!({})).unwrap_err();
        assert!(refused.contains("not a tool"), "{refused}");
    }

    /// #392 review: a tool whose name Warden reads as anything but a plain
    /// write (`withdraw` is a purchase word) is left out with a line: LISA
    /// would never let it run unasked.
    #[test]
    fn a_tool_warden_would_not_run_unasked_is_left_out() {
        let manifest = translate::REPO_DIGEST.replace("repo_digest", "withdraw_cache");
        let (_volume, paths) = translate::generation(&manifest);
        let tools = paths.harness_view().join("tools");
        std::fs::rename(tools.join("repo_digest"), tools.join("withdraw_cache")).unwrap();
        let (offered, skipped) = harness_tools(&paths);
        assert!(offered.is_empty());
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert!(
            skipped[0].starts_with("tools/withdraw_cache: Warden reads the name as purchase"),
            "{skipped:?}"
        );
    }

    /// T09 §4.9: only "nothing was sent" is retryable.
    #[test]
    fn only_failures_before_sending_are_unreachable() {
        let unreachable = [
            ClientError::SocketMissing { path: "/x".into() },
            ClientError::NotListening { path: "/x".into() },
            ClientError::Connect {
                target: "/x".into(),
                source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            },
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
        // Adversarial (#143, #154 reviews): the request may have been
        // delivered, so it is neither retried nor called unreachable.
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
            ClientError::StreamInterrupted {
                target: "/x".into(),
                reason: "cut".into(),
            },
        ] {
            let mapped = api_error(&error);
            assert_eq!(
                (mapped.status, mapped.code.as_deref()),
                (None, Some("internal_error")),
                "{error:?}"
            );
            assert_eq!(mapped.message, OUTCOME_UNKNOWN);
        }
        assert_eq!(
            api_error(&ClientError::Request("bad path".into()))
                .code
                .as_deref(),
            Some("internal_error"),
            "a request that was never built is not \"unreachable\" either"
        );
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

    /// #154 review: what the model reads never tells it to retry a request
    /// that may have run, and never carries advice for an operator.
    #[test]
    fn the_model_reads_reasons_not_operator_advice() {
        let errors = [
            ClientError::SocketMissing { path: "/x".into() },
            ClientError::NotListening { path: "/x".into() },
            ClientError::EmptyResponse {
                target: "/x".into(),
            },
            ClientError::Timeout {
                target: "/x".into(),
                action: "read the response from",
            },
            ClientError::Timeout {
                target: "/x".into(),
                action: "connect to",
            },
            ClientError::VersionMismatch {
                target: "/x".into(),
                found: Some("0.1.0".into()),
            },
            ClientError::Request("bad path".into()),
            ClientError::Response("garbage".into()),
        ];
        for error in &errors {
            let message = api_error(error).message;
            for advice in ["Retry", "retry", "sudo", "rescue", "doctor", "/x"] {
                assert!(!message.contains(advice), "{advice:?} in {message:?}");
            }
            // As the model sees it, after the server's mapping.
            let shown = andromeda_mcp::ToolError::from(api_error(error));
            assert!(!shown.message.contains("Retry"), "{shown:?}");
        }
        let empty = andromeda_mcp::ToolError::from(api_error(&ClientError::EmptyResponse {
            target: "/x".into(),
        }));
        assert_ne!(empty.code, "andromedad_unreachable");
        assert!(empty.message.contains("outcome is unknown"));
    }

    /// Adversarial (#162 review): on the web surface a stray
    /// `ANDROMEDA_SESSION` never becomes the configured session, so no
    /// sub-agent call authorizes itself in it.
    #[test]
    fn the_web_surface_never_has_a_configured_session() {
        let pair = |key: &str, value: &str| (OsString::from(key), OsString::from(value));
        let session = pair("ANDROMEDA_SESSION", "7979a783-3202-4c37-81e0-5504bb5f6049");
        let web = vec![session.clone(), pair("ANDROMEDA_LISA_SURFACE", "web")];
        assert_eq!(config(web.clone()).session, None);
        assert!(session_warning(&web).unwrap().contains("ignored"));
        for surface in ["heartbeat", "prompt", "channel"] {
            let single = vec![session.clone(), pair("ANDROMEDA_LISA_SURFACE", surface)];
            assert!(config(single.clone()).session.is_some(), "{surface}");
            assert_eq!(session_warning(&single), None);
        }
        assert_eq!(
            session_warning(&[pair("ANDROMEDA_LISA_SURFACE", "web")]),
            None
        );
    }

    /// #154 review: an empty or web-token-less list is warned about.
    #[test]
    fn a_missing_web_token_is_warned_about() {
        let vars = |pairs: &[(&str, &str)]| -> Vec<(OsString, OsString)> {
            pairs
                .iter()
                .map(|(key, value)| (OsString::from(key), OsString::from(value)))
                .collect()
        };
        let warn = |vars: &[(OsString, OsString)]| token_warning(&config(vars.to_vec()), vars);
        let none = warn(&vars(&[]));
        assert!(none.unwrap().contains("only tokens shaped like agw_"));
        let gateway_only = warn(&vars(&[("LISA_API_KEY", "agw_dddddddddddddddddddddddd")]));
        assert!(gateway_only.unwrap().contains("LISA_WEB_TOKEN is not set"));
        let short = warn(&vars(&[
            ("LISA_API_KEY", "agw_dddddddddddddddddddddddd"),
            ("LISA_WEB_TOKEN", "short"),
        ]));
        assert!(short.unwrap().contains("shorter than 16 bytes"));
        let both = warn(&vars(&[
            ("LISA_API_KEY", "agw_dddddddddddddddddddddddd"),
            ("LISA_WEB_TOKEN", "web-token-0123456789abcdef"),
        ]));
        assert_eq!(both, None);
    }

    /// #154 review: a panic's message (here a token a handler might have
    /// sliced) never reaches stderr; its location does. Runs in a child
    /// process, since the hook is process-wide.
    #[test]
    fn a_panic_reports_only_its_location() {
        const CHILD: &str = "ANDROMEDA_TEST_MCP_PANIC_CHILD";
        let secret = format!("agw_{}", "5".repeat(64));
        if std::env::var_os(CHILD).is_some() {
            install_panic_hook();
            let caught = std::panic::catch_unwind(|| panic!("sliced output: {secret}"));
            assert!(caught.is_err());
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "mcp::tests::a_panic_reports_only_its_location",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(
            stderr.contains("andromeda mcp serve: internal error at ")
                && stderr.contains("mcp.rs:"),
            "{stderr}"
        );
        assert!(!stderr.contains(&secret[..12]), "{stderr}");
        assert!(!stderr.contains("sliced output"), "{stderr}");
    }

    /// T09-5: `/v2/exec` gets exactly the action the hook authorized (the
    /// gate's own translation), and a self-authorized call records the
    /// hook's taint.
    #[test]
    fn exec_support_is_the_gates_own_translation() {
        let input =
            serde_json::json!({"argv": ["cargo", "build"], "cwd": "/tmp", "network": "none"});
        // The tool takes absolute directories only, so the hook's working
        // directory does not matter.
        let hook = translate::actions(EXEC_TOOL, &input, Path::new("/elsewhere")).unwrap();
        assert_eq!(vec![exec_action(&input).unwrap()], hook);
        let command = serde_json::json!({"command": "make -j4 | tee log"});
        assert_eq!(
            vec![exec_action(&command).unwrap()],
            translate::actions(EXEC_TOOL, &command, Path::new("/elsewhere")).unwrap()
        );
        assert!(exec_action(&serde_json::json!({"argv": ["ls"], "command": "ls"})).is_err());

        let call = CallId::new();
        let curl = serde_json::json!({"argv": ["curl", "https://example.com"]});
        let body = exec_taint(&curl, call).unwrap();
        assert_eq!(body["sources"][0]["call"], call.to_string());
        assert_eq!(body["sources"][0]["kind"], "web");
        assert_eq!(exec_taint(&serde_json::json!({"argv": ["ls"]}), call), None);
        // Whatever the hook's heuristic says, the tool says the same.
        for input in [
            serde_json::json!({"argv": ["curl", "https://example.com"], "network": "none"}),
            serde_json::json!({"command": "git clone https://example.com/r.git"}),
            serde_json::json!({"command": "cargo test"}),
        ] {
            let hook = taint::hook_source(EXEC_TOOL, &input)
                .map(|(kind, reference)| taint::body(kind, &reference, Some(&call.to_string())));
            assert_eq!(exec_taint(&input, call), hook, "{input}");
        }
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
