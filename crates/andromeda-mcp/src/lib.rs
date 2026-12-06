//! The `andromeda` MCP server (T09).
//!
//! `andromeda mcp serve` runs [`serve`] on its stdin and stdout. LISA starts
//! one server per LISA process (as `lisa`) and talks MCP over stdio: one
//! JSON-RPC 2.0 message per line. The server only translates: every
//! decision is made by the trust kernel behind the control interface, which
//! the caller provides as a [`ControlApi`] (the CLI's UNIX-socket client), so
//! this crate has no transport and no HTTP dependency of its own.
//!
//! The server is a blocking loop with one thread per `tools/call` rather than
//! an async runtime (T10 §9 Q1): the `andromeda` binary stays free of a
//! runtime, and the server never handles more than a few calls at once.

pub mod change;
pub mod exec;
#[cfg(test)]
mod golden;
mod protocol;
pub mod query;
mod result;
mod server;
mod session;
#[cfg(test)]
mod tests;

pub use protocol::{PROTOCOL_VERSIONS, negotiate};
pub use result::{
    DIFF_BYTES, LIST_ITEMS, MAX_TEXT_BYTES, Output, STDERR_BYTES, STDOUT_BYTES, ToolError,
    cap_diffs, failure, redact,
};
pub use server::{CallContext, Config, Handler, Shutdown, Tool, refer, serve, serve_with};
pub use session::{CALL_REUSE, Resolution, input_digest};

use serde_json::Value;

/// Every tool this server offers, in T09 §4.5.1's order: changes and
/// generations (T09-6), execution (T09-5) and the queries (T09-4). Their
/// names, descriptions and schemas are what the model reads, so
/// `golden/tools-list.json` locks them (T09 §6).
#[must_use]
pub fn tools() -> Vec<Tool> {
    let mut tools = change::tools();
    tools.extend(exec::tools());
    tools.extend(query::tools());
    tools
}

/// HTTP methods of the control interface the tools use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

/// A failed control-interface request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    /// HTTP status, or `None` when the daemon could not be reached or
    /// answered with something that is not HTTP.
    pub status: Option<u16>,
    /// The daemon's error code (00 §4.4), when it gave one. Without a
    /// status, the implementation sets a local code from T09 §4.4.4:
    /// `andromedad_unreachable` only when nothing was sent (no socket, or
    /// nothing listening), which the server then retries once;
    /// `api_version_mismatch`, `timeout_local`, or `internal_error` for a
    /// broken exchange, which are not retried. With neither a status nor a
    /// code the server reports `internal_error`.
    pub code: Option<String>,
    /// Shown to the model: a reason, not advice for an operator (no
    /// `sudo …`, no "retry").
    pub message: String,
    pub details: Option<Value>,
}

/// The control interface as the MCP server sees it.
pub trait ControlApi: Send + Sync {
    /// Sends one request and returns the JSON body of a 2xx answer.
    ///
    /// # Errors
    /// Returns an [`ApiError`] for any failure; the server maps it to a tool
    /// error (T09 §4.4.4).
    fn request(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value, ApiError>;

    /// [`ControlApi::request`] for a request the daemon may take long to
    /// answer (a change's apply, T09 §4.5.2): the whole exchange may last
    /// `deadline`, silent in between. Required, with no default: a client
    /// that fell back to [`ControlApi::request`] would give up on a long
    /// apply after the ordinary limit, and every test would stay green
    /// (#306 re-review).
    ///
    /// # Errors
    /// As [`ControlApi::request`].
    fn request_within(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        deadline: std::time::Duration,
    ) -> Result<Value, ApiError>;

    /// Sends one request whose 2xx answer is NDJSON (`POST /v2/exec`, T06
    /// §4.12.6) and returns its lines as they arrive. A stream that breaks
    /// off, or ends inside a line, yields an error as its last item; a
    /// clean end is just the end (the caller knows its final event). The
    /// failures before the answer are those of [`ControlApi::request`].
    ///
    /// The default refuses: an interface without streams offers no
    /// execution tools.
    ///
    /// # Errors
    /// Returns an [`ApiError`] when the request fails or is answered with
    /// an error.
    fn stream(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Frames, ApiError> {
        let _ = (method, path, body);
        Err(ApiError {
            status: None,
            code: Some("internal_error".to_owned()),
            message: "this control interface cannot stream".to_owned(),
            details: None,
        })
    }
}

/// The lines of an NDJSON answer ([`ControlApi::stream`]).
pub type Frames = Box<dyn Iterator<Item = Result<Value, ApiError>> + Send>;
