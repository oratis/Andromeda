//! The stdio loop (T09 §4.1, §4.8).

use std::collections::HashMap;
use std::io::{BufRead, Read as _, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::exec::ExecSupport;
use crate::protocol::{
    INTERNAL_ERROR, INVALID_PARAMS, INVALID_REQUEST, Incoming, METHOD_NOT_FOUND, NOT_INITIALIZED,
    UNREACHABLE, error, negotiate, parse, result,
};
use crate::result::{ToolError, failure, redact_value};
use crate::session::CallTable;
use crate::{ApiError, ControlApi, Frames, Method};

/// What one tool call can see.
pub struct CallContext<'a> {
    /// Private to this module: tools reach the daemon only through
    /// [`CallContext::request`].
    api: &'a dyn ControlApi,
    pub config: &'a Config,
    /// The negotiated protocol version (`structuredContent` only with
    /// `2025-06-18`).
    pub protocol: &'static str,
    /// Set when the client cancelled the call; long-running tools poll it.
    pub cancelled: &'a AtomicBool,
    /// The name of the tool called: one handler serves every generation
    /// tool (T09 §4.6). Empty in tests that build a context by hand.
    pub tool: &'static str,
    /// Calls remembered per input, shared by every call of this server.
    calls: &'a CallTable,
    /// The same interface, owned, for a request that may outlive the call
    /// ([`CallContext::request_detached`]); `None` in tests that build a
    /// context by hand.
    owned: Option<Arc<dyn ControlApi>>,
}

/// Wait before the one retry of a daemon that could not be reached (T09
/// §4.9).
const RETRY_DELAY: Duration = Duration::from_secs(1);

impl<'a> CallContext<'a> {
    pub(crate) fn new(
        api: &'a dyn ControlApi,
        config: &'a Config,
        protocol: &'static str,
        cancelled: &'a AtomicBool,
        calls: &'a CallTable,
    ) -> Self {
        Self {
            api,
            config,
            protocol,
            cancelled,
            tool: "",
            calls,
            owned: None,
        }
    }

    /// Names the tool the context calls.
    #[must_use]
    pub(crate) fn naming(mut self, tool: &'static str) -> Self {
        self.tool = tool;
        self
    }

    /// Gives the context an owned handle on its interface, for
    /// [`CallContext::request_detached`].
    #[must_use]
    pub(crate) fn owning(mut self, api: Arc<dyn ControlApi>) -> Self {
        self.owned = Some(api);
        self
    }

    /// Sends a request that keeps going after `wait` (T09 §4.5.2's apply):
    /// `Some` with its outcome when it answered in time, `None` when it is
    /// still running, in the background, or the call was cancelled (T09
    /// §4.8: the wait stops; the request goes on). The request itself may
    /// take `deadline` ([`ControlApi::request_within`]); a daemon that could
    /// not be reached is tried once more after 1 s, as
    /// [`CallContext::request`] does. Without an owned handle it waits for
    /// the answer.
    ///
    /// # Errors
    /// The [`ToolError`] for a failure that came in time.
    pub fn request_detached(
        &self,
        method: Method,
        path: &str,
        body: Value,
        wait: Duration,
        deadline: Duration,
    ) -> Option<Result<Value, ToolError>> {
        let Some(api) = self.owned.clone() else {
            return Some(
                self.retrying(|| self.api.request_within(method, path, Some(&body), deadline)),
            );
        };
        let (sender, receiver) = std::sync::mpsc::channel();
        let path = path.to_owned();
        let spawned = std::thread::Builder::new()
            .name("mcp-detached".to_owned())
            .spawn(move || {
                let send = || api.request_within(method, &path, Some(&body), deadline);
                let outcome = match send() {
                    Err(error) if error.code.as_deref() == Some(UNREACHABLE) => {
                        std::thread::sleep(RETRY_DELAY);
                        send()
                    }
                    outcome => outcome,
                };
                let _ = sender.send(outcome);
            });
        if spawned.is_err() {
            return Some(Err(ToolError::new(
                "internal",
                "could not start the background request",
            )));
        }
        let started = Instant::now();
        loop {
            let left = wait.saturating_sub(started.elapsed());
            if left.is_zero() || self.cancelled.load(Ordering::SeqCst) {
                return None;
            }
            match receiver.recv_timeout(left.min(Duration::from_millis(50))) {
                Ok(outcome) => return Some(outcome.map_err(ToolError::from)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Some(Err(ToolError::new(
                        "internal",
                        "the background request ended without an answer",
                    )));
                }
            }
        }
    }

    /// The call a self-authorizing `tool` uses for `arguments` in
    /// `session`: the remembered one if the same tool got `ask` for the same
    /// input within [`crate::CALL_REUSE`], so a retry finds its approval
    /// (T09 §4.3); otherwise a new one. Keyed by tool too: two generation
    /// tools called with `{}` must not take each other's call (#392 review).
    #[must_use]
    pub fn call_for(
        &self,
        session: andromeda_core::SessionId,
        tool: &str,
        arguments: &Value,
    ) -> andromeda_core::CallId {
        self.calls.call_for(
            session,
            tool,
            &crate::input_digest(arguments),
            Instant::now(),
        )
    }

    /// Remembers `call` for `tool` and `arguments` in `session`: the kernel
    /// answered `ask`, so the model's retry of the same input must send it
    /// again. Never for an allowed call, whose stored Allow would be
    /// replayed.
    pub fn remember_call(
        &self,
        session: andromeda_core::SessionId,
        tool: &str,
        arguments: &Value,
        call: andromeda_core::CallId,
    ) {
        self.calls.remember(
            session,
            tool,
            &crate::input_digest(arguments),
            call,
            Instant::now(),
        );
    }

    /// Forgets the call for `tool` and `arguments` in `session` once it has
    /// run: the next identical input is a new call.
    pub fn forget_call(&self, session: andromeda_core::SessionId, tool: &str, arguments: &Value) {
        self.calls
            .forget(session, tool, &crate::input_digest(arguments));
    }

    /// Sends one control request for a tool. A daemon that could not be
    /// reached (nothing was sent) is tried once more after 1 s; any other
    /// failure is returned at once, so a request is never sent twice.
    ///
    /// # Errors
    /// The [`ToolError`] for the failure (T09 §4.4.4).
    pub fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, ToolError> {
        self.retrying(|| self.api.request(method, path, body))
    }

    /// [`CallContext::request`] for an NDJSON answer ([`ControlApi::stream`]),
    /// with the same single retry when nothing was sent.
    ///
    /// # Errors
    /// The [`ToolError`] for the failure (T09 §4.4.4).
    pub fn stream(&self, method: Method, path: &str, body: &Value) -> Result<Frames, ToolError> {
        self.retrying(|| self.api.stream(method, path, Some(body)))
    }

    /// Sends once, and once more after [`RETRY_DELAY`] only when nothing
    /// was sent the first time; a cancellation meanwhile ends the wait.
    fn retrying<T>(&self, send: impl Fn() -> Result<T, ApiError>) -> Result<T, ToolError> {
        match send() {
            Err(error) if error.code.as_deref() == Some(UNREACHABLE) => {
                let deadline = Instant::now() + RETRY_DELAY;
                while Instant::now() < deadline {
                    if self.cancelled.load(Ordering::SeqCst) {
                        return Err(error.into());
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                send().map_err(ToolError::from)
            }
            outcome => outcome.map_err(ToolError::from),
        }
    }
}

/// The `whoami` self-check (T09 §4.2): before its first tool runs, the
/// server asks the daemon who it is. Anything but `harness` (a missing or
/// non-string principal included) is final: every tool from then on
/// answers `principal_mismatch`, so an operator who runs `mcp serve` by
/// hand does not lend operator rights to an MCP client. Failures to ask
/// (daemon down, wrong API version) are not remembered.
#[derive(Debug, Default)]
pub(crate) struct HarnessCheck(Mutex<Option<Result<(), ToolError>>>);

impl HarnessCheck {
    fn verify(&self, context: &CallContext<'_>) -> Result<(), ToolError> {
        // Wait for a check in progress without losing cancellation: a
        // cancelled call stops waiting.
        let mut known = loop {
            match self.0.try_lock() {
                Ok(guard) => break guard,
                Err(std::sync::TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    if context.cancelled.load(Ordering::SeqCst) {
                        return Err(ToolError::new("timeout_local", "cancelled"));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        };
        if let Some(outcome) = known.as_ref() {
            return outcome.clone();
        }
        let whoami = context.request(Method::Get, "/v2/whoami", None)?;
        let outcome = match whoami.get("principal").and_then(Value::as_str) {
            Some("harness") => Ok(()),
            found => Err(ToolError::new(
                "principal_mismatch",
                format!(
                    "this MCP server is connected as {}, not as the harness",
                    found.unwrap_or("an unknown principal")
                ),
            )),
        };
        *known = Some(outcome.clone());
        outcome
    }
}

/// A tool's handler: arguments (always a JSON object) to an MCP
/// `CallToolResult`.
pub type Handler = fn(&CallContext<'_>, &Value) -> Value;

/// One tool the server offers.
#[derive(Clone)]
pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
    pub read_only: bool,
    pub handler: Handler,
}

impl std::fmt::Debug for Tool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Tool")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Tool {
    /// The `tools/list` entry. No `outputSchema`: LISA validates
    /// `structuredContent` against it and fails the call on any mismatch
    /// (T09 §3).
    fn listing(&self, offered: &[&str]) -> Value {
        json!({
            "name": self.name,
            "description": refer(self.description, offered),
            "inputSchema": self.input_schema,
            "annotations": {"readOnlyHint": self.read_only},
        })
    }
}

/// A text with its references to other tools rendered for the tools this
/// server offers: `{andromeda_x|text}` is `text` when `andromeda_x` is
/// offered and nothing otherwise; `{andromeda_x|text|other}` is `other`
/// otherwise. A description names another tool only this way, so the
/// model is never pointed at a tool it cannot call (T09 §4.5.1). Braces
/// that do not start with a tool name stay as written.
#[must_use]
pub fn refer(text: &str, offered: &[&str]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        let Some(length) = rest[open..].find('}') else {
            break;
        };
        let inner = &rest[open + 1..open + length];
        let mut parts = inner.splitn(3, '|');
        let name = parts.next().unwrap_or_default();
        let after = &rest[open + length + 1..];
        if !name.starts_with("andromeda_") || !inner.contains('|') {
            out.push_str(&rest[..=open + length]);
            rest = after;
            continue;
        }
        out.push_str(&rest[..open]);
        let with = parts.next().unwrap_or_default();
        let without = parts.next().unwrap_or_default();
        out.push_str(if offered.contains(&name) {
            with
        } else {
            without
        });
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Server configuration.
#[derive(Clone)]
pub struct Config {
    /// `serverInfo.version`.
    pub version: String,
    /// `ANDROMEDA_SESSION` of the LISA process, when it is a single-session
    /// process (heartbeat, prompt, channel).
    pub session: Option<String>,
    /// Gateway and web token values to redact from every result (T09 §4.7).
    pub tokens: Vec<String>,
    /// The tools offered.
    pub tools: Vec<Tool>,
    /// What the execution tools need from the binary; `None` in a server
    /// that offers none (T09-5).
    pub exec: Option<ExecSupport>,
}

/// Never prints the token values, only how many there are.
impl std::fmt::Debug for Config {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Config")
            .field("version", &self.version)
            .field("session", &self.session)
            .field("tokens", &format_args!("<{} redacted>", self.tokens.len()))
            .field("tools", &self.tools)
            .field("exec", &self.exec)
            .finish()
    }
}

/// What LISA's MCP client is told at `initialize`. The last sentence is
/// release item 52's known limitation: LISA's own `web_fetch` resolves names
/// itself and connects directly, which LISA's tier refuses, so it fails in
/// every posture; the note keeps the model from futile calls (LISA 0.34.0
/// cannot disable one tool), until a LISA with L13 is pinned.
const INSTRUCTIONS: &str = "Andromeda system tools. Read the andromeda-system skill before changing \
the system. Human confirmation happens only in the Andromeda console or the host app, never in chat. \
LISA's web_fetch does not work under Andromeda v0.2.0 (LISA has no name resolution here): use \
web_search, or curl through bash.";

/// Longest accepted message line (T09 §4.4.3); a longer one is skipped and
/// answered with -32600.
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
/// Most `tools/call` requests running at once; more are answered -32603.
pub const MAX_IN_FLIGHT: usize = 16;
/// How long the end of input waits for cancelled calls to finish.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

type Writer = Arc<Mutex<Box<dyn Write + Send>>>;
type InFlight = Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>;

fn send(writer: &Writer, message: &Value) {
    let mut line = message.to_string();
    line.push('\n');
    let mut out = writer.lock().unwrap_or_else(PoisonError::into_inner);
    let _ = out.write_all(line.as_bytes());
    let _ = out.flush();
}

/// Cancels the calls of a [`serve_with`] loop from outside it.
///
/// A process that ends on a signal never runs the loop's own end-of-input
/// cleanup, so its signal handler calls [`Shutdown::cancel_all`] before it
/// exits (T10 §4.6.8): execution tools then still send TERM to their
/// process (T09-5) instead of leaving it running.
#[derive(Clone, Default)]
pub struct Shutdown {
    in_flight: InFlight,
    /// Set once shutting down: later calls are refused.
    closed: Arc<AtomicBool>,
}

impl Shutdown {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels every running call and refuses every later one, then waits
    /// up to `grace` for the running calls to end. Returns whether they all
    /// ended in time.
    #[must_use]
    pub fn cancel_all(&self, grace: Duration) -> bool {
        self.close();
        let deadline = Instant::now() + grace;
        loop {
            if self
                .in_flight
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty()
            {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Refuses later calls and flags every running one as cancelled.
    fn close(&self) {
        // Before taking the lock: `reserve` checks `closed` under it, so a
        // call is either flagged below or refused there.
        self.closed.store(true, Ordering::SeqCst);
        for flag in self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
        {
            flag.store(true, Ordering::SeqCst);
        }
    }
}

/// What the read loop shares with the call threads.
struct Shared {
    writer: Writer,
    config: Arc<Config>,
    api: Arc<dyn ControlApi>,
    harness: Arc<HarnessCheck>,
    calls: Arc<CallTable>,
    shutdown: Shutdown,
    handles: Vec<JoinHandle<()>>,
}

/// Runs when `serve` returns for any reason (end of input, a read error):
/// every running call is cancelled, then given [`SHUTDOWN_GRACE`] to finish
/// (execution tools send TERM to their process on cancellation, T09-5).
/// Then every process still running gets TERM, waited on by a call or not
/// (T09 §4.8).
impl Drop for Shared {
    fn drop(&mut self) {
        self.shutdown.close();
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        while Instant::now() < deadline && self.handles.iter().any(|handle| !handle.is_finished()) {
            std::thread::sleep(Duration::from_millis(10));
        }
        for handle in std::mem::take(&mut self.handles) {
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
        if let Some(exec) = &self.config.exec {
            exec.table.terminate_all(&*self.api);
        }
    }
}

/// Serves MCP on `input`/`output` until `input` ends.
///
/// Lines are read up to [`MAX_MESSAGE_BYTES`]; a longer line is skipped and
/// answered with -32600, a line that is not UTF-8 or not JSON with -32700,
/// and the server keeps going (T09 §4.9). When input ends, or reading fails,
/// running calls are cancelled and given 5 seconds to finish.
///
/// # Errors
/// Returns the I/O error when `input` cannot be read.
pub fn serve(
    input: impl BufRead,
    output: impl Write + Send + 'static,
    config: Config,
    api: &Arc<dyn ControlApi>,
) -> std::io::Result<()> {
    serve_with(input, output, config, api, &Shutdown::new())
}

/// [`serve`], with a [`Shutdown`] handle that cancels its calls from
/// another thread (a signal handler).
///
/// # Errors
/// Returns the I/O error when `input` cannot be read.
pub fn serve_with(
    mut input: impl BufRead,
    output: impl Write + Send + 'static,
    config: Config,
    api: &Arc<dyn ControlApi>,
    shutdown: &Shutdown,
) -> std::io::Result<()> {
    let mut shared = Shared {
        writer: Arc::new(Mutex::new(Box::new(output))),
        config: Arc::new(config),
        api: Arc::clone(api),
        harness: Arc::default(),
        calls: Arc::default(),
        shutdown: shutdown.clone(),
        handles: Vec::new(),
    };
    let mut protocol: Option<&'static str> = None;
    loop {
        let mut line = Vec::new();
        let read = match (&mut input)
            .take(MAX_MESSAGE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
        {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if read == 0 {
            return Ok(());
        }
        if !line.ends_with(b"\n") && line.len() > MAX_MESSAGE_BYTES {
            skip_line(&mut input)?;
            send(
                &shared.writer,
                &error(
                    &Value::Null,
                    INVALID_REQUEST,
                    "a message may be at most 4 MiB",
                ),
            );
            continue;
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        shared.handles.retain(|handle| !handle.is_finished());
        dispatch(&mut shared, &mut protocol, parse(&line));
    }
}

/// Discards input up to and including the next newline.
fn skip_line(input: &mut impl BufRead) -> std::io::Result<()> {
    loop {
        let mut chunk = Vec::new();
        let read = input
            .take(MAX_MESSAGE_BYTES as u64)
            .read_until(b'\n', &mut chunk)?;
        if read == 0 || chunk.ends_with(b"\n") {
            return Ok(());
        }
    }
}

fn dispatch(shared: &mut Shared, protocol: &mut Option<&'static str>, incoming: Incoming) {
    let writer = &shared.writer;
    match incoming {
        Incoming::Response => {}
        Incoming::Invalid { id, code, message } => send(writer, &error(&id, code, &message)),
        Incoming::Notification { method, params } => {
            if method == "notifications/cancelled"
                && let Some(id) = params.get("requestId")
                && let Some(flag) = shared
                    .shutdown
                    .in_flight
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&id.to_string())
            {
                flag.store(true, Ordering::SeqCst);
            }
        }
        Incoming::Request { id, method, params } => match method.as_str() {
            "initialize" => {
                let version = negotiate(params.get("protocolVersion").and_then(Value::as_str));
                *protocol = Some(version);
                send(
                    writer,
                    &result(
                        &id,
                        &json!({
                            "protocolVersion": version,
                            "capabilities": {"tools": {"listChanged": false}},
                            "serverInfo": {"name": "andromeda", "version": shared.config.version},
                            "instructions": INSTRUCTIONS,
                        }),
                    ),
                );
            }
            "ping" => send(writer, &result(&id, &json!({}))),
            _ if protocol.is_none() => send(
                writer,
                &error(&id, NOT_INITIALIZED, "the server has not been initialized"),
            ),
            "tools/list" => {
                let offered: Vec<&str> = shared.config.tools.iter().map(|tool| tool.name).collect();
                let tools: Vec<Value> = shared
                    .config
                    .tools
                    .iter()
                    .map(|tool| tool.listing(&offered))
                    .collect();
                send(writer, &result(&id, &json!({"tools": tools})));
            }
            "tools/call" => call(
                shared,
                protocol.unwrap_or(crate::PROTOCOL_VERSIONS[0]),
                &id,
                &params,
            ),
            _ => send(writer, &error(&id, METHOD_NOT_FOUND, "method not found")),
        },
    }
}

/// Removes a call's entry when its thread ends, however it ends, and only
/// if the entry is still this call's.
struct Entry {
    in_flight: InFlight,
    key: String,
    flag: Arc<AtomicBool>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if in_flight
            .get(&self.key)
            .is_some_and(|flag| Arc::ptr_eq(flag, &self.flag))
        {
            in_flight.remove(&self.key);
        }
    }
}

/// Registers a call as in flight, or says why it cannot run: its id is
/// already running (-32600), too many calls are, or the server is shutting
/// down (-32603).
fn reserve(shutdown: &Shutdown, id: &Value) -> Result<Entry, Value> {
    let key = id.to_string();
    let in_flight = &shutdown.in_flight;
    let mut calls = in_flight.lock().unwrap_or_else(PoisonError::into_inner);
    if shutdown.closed.load(Ordering::SeqCst) {
        return Err(error(id, INTERNAL_ERROR, "the server is shutting down"));
    }
    if calls.contains_key(&key) {
        return Err(error(
            id,
            INVALID_REQUEST,
            "a request with this id is still running",
        ));
    }
    if calls.len() >= MAX_IN_FLIGHT {
        return Err(error(id, INTERNAL_ERROR, "too many tool calls are running"));
    }
    let flag = Arc::new(AtomicBool::new(false));
    calls.insert(key.clone(), Arc::clone(&flag));
    Ok(Entry {
        in_flight: Arc::clone(in_flight),
        key,
        flag,
    })
}

fn call(shared: &mut Shared, protocol: &'static str, id: &Value, params: &Value) {
    let writer = &shared.writer;
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        send(
            writer,
            &error(id, INVALID_PARAMS, "tools/call needs a tool name"),
        );
        return;
    };
    let arguments = match params.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(value @ Value::Object(_)) => value.clone(),
        Some(_) => {
            send(
                writer,
                &error(id, INVALID_PARAMS, "arguments must be an object"),
            );
            return;
        }
    };
    let Some(tool) = shared
        .config
        .tools
        .iter()
        .find(|tool| tool.name == name)
        .cloned()
    else {
        send(
            writer,
            &error(id, INVALID_PARAMS, &format!("unknown tool {name:?}")),
        );
        return;
    };
    let entry = match reserve(&shared.shutdown, id) {
        Ok(entry) => entry,
        Err(refusal) => {
            send(writer, &refusal);
            return;
        }
    };
    let flag = Arc::clone(&entry.flag);
    let thread_writer = Arc::clone(writer);
    let config = Arc::clone(&shared.config);
    let api = Arc::clone(&shared.api);
    let harness = Arc::clone(&shared.harness);
    let calls = Arc::clone(&shared.calls);
    let thread_id = id.clone();
    let spawned = std::thread::Builder::new()
        .name(format!("mcp-call-{}", tool.name))
        .spawn(move || {
            let _entry = entry;
            let context = CallContext::new(api.as_ref(), &config, protocol, &flag, &calls)
                .owning(Arc::clone(&api))
                .naming(tool.name);
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                // Every tool, whatever it does, runs only as the harness.
                match harness.verify(&context) {
                    Ok(()) => (tool.handler)(&context, &arguments),
                    Err(error) => failure(&context, &error),
                }
            }));
            // A cancelled request gets no response (MCP cancellation rules).
            if flag.load(Ordering::SeqCst) {
                return;
            }
            let message = match outcome {
                // The token scan is enforced here, for every result, whatever
                // the tool built it with (T09 §4.7).
                Ok(outcome) => result(&thread_id, &redact_value(&outcome, &config.tokens)),
                Err(_) => error(
                    &thread_id,
                    INTERNAL_ERROR,
                    "the tool failed (internal error)",
                ),
            };
            send(&thread_writer, &message);
        });
    match spawned {
        Ok(handle) => shared.handles.push(handle),
        // The closure (and its entry guard) was dropped: the entry is gone.
        Err(_) => send(
            writer,
            &error(id, INTERNAL_ERROR, "cannot start a thread for the call"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::time::Duration;

    use std::collections::VecDeque;

    use super::*;
    use crate::ApiError;

    /// A daemon that knows the caller as `principal` (a JSON value, so that
    /// a missing or non-string principal can be tested), logs every request
    /// and fails the next requests with `failures` first.
    struct FakeApi {
        principal: Value,
        failures: Mutex<VecDeque<ApiError>>,
        log: Mutex<Vec<String>>,
    }

    impl FakeApi {
        fn new(principal: Value, failures: Vec<ApiError>) -> Arc<Self> {
            Arc::new(Self {
                principal,
                failures: Mutex::new(failures.into()),
                log: Mutex::default(),
            })
        }

        fn harness() -> Arc<dyn ControlApi> {
            Self::new(json!("harness"), Vec::new())
        }

        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    impl ControlApi for FakeApi {
        fn request_within(
            &self,
            method: Method,
            path: &str,
            body: Option<&Value>,
            _: std::time::Duration,
        ) -> Result<Value, ApiError> {
            self.request(method, path, body)
        }

        fn request(
            &self,
            method: Method,
            path: &str,
            _: Option<&Value>,
        ) -> Result<Value, ApiError> {
            self.log.lock().unwrap().push(format!("{method:?} {path}"));
            if let Some(failure) = self.failures.lock().unwrap().pop_front() {
                return Err(failure);
            }
            Ok(match path {
                "/v2/whoami" => {
                    let mut body = json!({"uid": 1000, "listener": "control"});
                    if !self.principal.is_null() {
                        body["principal"] = self.principal.clone();
                    }
                    body
                }
                "/v2/leak" => {
                    json!({"echo": "agw_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"})
                }
                _ => json!({"path": path}),
            })
        }
    }

    fn api_failure(code: &str) -> ApiError {
        ApiError {
            status: None,
            code: Some(code.into()),
            message: format!("{code} in this test"),
            details: None,
        }
    }

    fn fetch(context: &CallContext<'_>, arguments: &Value) -> Value {
        let path = arguments
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("/v2/thing");
        match context.request(Method::Get, path, None) {
            Ok(body) => {
                json!({"content": [{"type": "text", "text": body.to_string()}], "isError": false})
            }
            Err(error) => failure(context, &error),
        }
    }

    /// Shared output buffer.
    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Sink {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }

        fn messages(&self) -> Vec<Value> {
            self.text()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    fn echo(context: &CallContext<'_>, arguments: &Value) -> Value {
        json!({"content": [{"type": "text", "text": arguments.to_string()}], "isError": false, "protocol": context.protocol})
    }

    /// Tags of the calls that saw their cancellation, recorded by `slow`.
    static SAW_CANCEL: Mutex<Vec<String>> = Mutex::new(Vec::new());
    /// Tags of the `slow` calls whose handler has started.
    static STARTED: Mutex<Vec<String>> = Mutex::new(Vec::new());

    fn slow(context: &CallContext<'_>, arguments: &Value) -> Value {
        if let Some(tag) = arguments.get("tag").and_then(Value::as_str) {
            STARTED.lock().unwrap().push(tag.to_owned());
        }
        while !context.cancelled.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        if let Some(tag) = arguments.get("tag").and_then(Value::as_str) {
            SAW_CANCEL.lock().unwrap().push(tag.to_owned());
        }
        json!({"content": [], "isError": false})
    }

    fn panics(_: &CallContext<'_>, _: &Value) -> Value {
        panic!("a tool bug")
    }

    fn config(tools: Vec<Tool>) -> Config {
        Config {
            version: "0.2.0".into(),
            session: None,
            tokens: Vec::new(),
            tools,
            exec: None,
        }
    }

    fn tool(name: &'static str, handler: Handler) -> Tool {
        Tool {
            name,
            description: "test",
            input_schema: json!({"type": "object", "additionalProperties": false, "properties": {}}),
            read_only: true,
            handler,
        }
    }

    /// Input that pauses before reporting end of file, the way LISA keeps
    /// stdin open while calls run.
    struct DelayedEof {
        inner: Cursor<Vec<u8>>,
        pause: Option<Duration>,
    }

    impl std::io::Read for DelayedEof {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let read = self.inner.read(buf)?;
            if read == 0
                && let Some(pause) = self.pause.take()
            {
                std::thread::sleep(pause);
            }
            Ok(read)
        }
    }

    fn run(lines: &[&str], tools: Vec<Tool>) -> Vec<Value> {
        run_sink(lines, tools).messages()
    }

    fn run_sink(lines: &[&str], tools: Vec<Tool>) -> Sink {
        run_bytes(format!("{}\n", lines.join("\n")).into_bytes(), tools)
    }

    /// `serve` returns only after the call threads ended (or the grace
    /// period passed), so the output is complete when this returns.
    fn run_bytes(bytes: Vec<u8>, tools: Vec<Tool>) -> Sink {
        run_with(
            bytes,
            tools,
            &FakeApi::harness(),
            Duration::from_millis(200),
        )
    }

    fn run_with(
        bytes: Vec<u8>,
        tools: Vec<Tool>,
        api: &Arc<dyn ControlApi>,
        pause: Duration,
    ) -> Sink {
        let sink = Sink::default();
        let input = std::io::BufReader::new(DelayedEof {
            inner: Cursor::new(bytes),
            pause: Some(pause),
        });
        let mut config = config(tools);
        config.tokens =
            vec!["agw_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff".to_owned()];
        serve(input, sink.clone(), config, api).unwrap();
        sink
    }

    fn input(lines: &[&str]) -> Vec<u8> {
        format!("{}\n", lines.join("\n")).into_bytes()
    }

    fn call_line(id: u32, name: &str) -> String {
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{name}","arguments":{{}}}}}}"#
        )
    }

    fn text_of(messages: &[Value], id: u32) -> String {
        let answer = messages
            .iter()
            .find(|m| m["id"] == id)
            .unwrap_or_else(|| panic!("no answer to {id}: {messages:?}"));
        answer["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"lisa","version":"0.1.0"}}}"#;

    /// T09 §4.1, the `initialize` response, locked.
    #[test]
    fn initialize_answers_as_documented() {
        let messages = run(&[INIT], vec![]);
        assert_eq!(
            messages[0],
            json!({"jsonrpc":"2.0","id":1,"result":{
                "protocolVersion":"2025-06-18",
                "capabilities":{"tools":{"listChanged":false}},
                "serverInfo":{"name":"andromeda","version":"0.2.0"},
                "instructions":"Andromeda system tools. Read the andromeda-system skill before changing the system. Human confirmation happens only in the Andromeda console or the host app, never in chat. LISA's web_fetch does not work under Andromeda v0.2.0 (LISA has no name resolution here): use web_search, or curl through bash."}})
        );
        let older = run(
            &[
                r#"{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            ],
            vec![],
        );
        assert_eq!(older[0]["result"]["protocolVersion"], "2025-03-26");
        let unknown = run(
            &[
                r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
            ],
            vec![],
        );
        assert_eq!(unknown[0]["result"]["protocolVersion"], "2025-06-18");
    }

    #[test]
    fn the_protocol_surface_is_small_and_strict() {
        let messages = run(
            &[
                r#"{"jsonrpc":"2.0","id":0,"method":"tools/list"}"#,
                r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
                INIT,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                "{garbage",
                r#"[{"jsonrpc":"2.0","id":3,"method":"ping"}]"#,
                r#"{"jsonrpc":"2.0","id":4,"method":"resources/list"}"#,
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/list"}"#,
                r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"nope"}}"#,
                r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","arguments":[1]}}"#,
            ],
            vec![tool("echo", echo)],
        );
        let by_id = |id: Value| messages.iter().find(|m| m["id"] == id).cloned().unwrap();
        assert_eq!(
            by_id(json!(0))["error"]["code"],
            -32002,
            "nothing but ping before initialize"
        );
        assert_eq!(by_id(json!(1))["result"], json!({}));
        assert_eq!(
            messages
                .iter()
                .filter(|m| m["id"].is_null())
                .map(|m| m["error"]["code"].clone())
                .collect::<Vec<_>>(),
            [json!(-32700), json!(-32600)],
            "a parse error and a batch are answered, the server keeps going"
        );
        assert_eq!(by_id(json!(4))["error"]["code"], -32601);
        assert_eq!(
            by_id(json!(5))["result"]["tools"],
            json!([{"name":"echo","description":"test","inputSchema":{"type":"object","additionalProperties":false,"properties":{}},"annotations":{"readOnlyHint":true}}])
        );
        assert!(
            by_id(json!(5))["result"]["tools"][0]
                .get("outputSchema")
                .is_none()
        );
        assert_eq!(by_id(json!(6))["error"]["code"], -32602);
        assert_eq!(by_id(json!(7))["error"]["code"], -32602);
    }

    #[test]
    fn calls_run_and_answer_with_the_same_id() {
        let messages = run(
            &[
                INIT,
                r#"{"jsonrpc":"2.0","id":"x-9","method":"tools/call","params":{"name":"echo","arguments":{"a":1}}}"#,
            ],
            vec![tool("echo", echo)],
        );
        let answer = messages.iter().find(|m| m["id"] == "x-9").unwrap();
        assert_eq!(answer["result"]["content"][0]["text"], "{\"a\":1}");
        assert_eq!(answer["result"]["protocol"], "2025-06-18");
    }

    #[test]
    fn a_cancelled_call_gets_no_response_and_eof_cancels_the_rest() {
        // Each step waits for the previous one through a pipe: with all the
        // input at once, call 11's thread could run the harness check while
        // call 10 waited for it, and call 10 would then stop before its tool
        // started (correct, but not what this test is about).
        let started = |tag: &str| {
            let since = Instant::now();
            while !STARTED.lock().unwrap().iter().any(|seen| seen == tag) {
                assert!(
                    since.elapsed() < Duration::from_secs(10),
                    "{tag} never started"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let sink = Sink::default();
        let (input, mut feed) = std::io::pipe().unwrap();
        let server = {
            let sink = sink.clone();
            std::thread::spawn(move || {
                let api = FakeApi::harness();
                serve(
                    std::io::BufReader::new(input),
                    sink,
                    config(vec![tool("slow", slow), tool("echo", echo)]),
                    &api,
                )
                .unwrap();
            })
        };
        let mut send = |line: &str| writeln!(feed, "{line}").unwrap();
        send(INIT);
        send(
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"slow","arguments":{"tag":"t10"}}}"#,
        );
        started("t10");
        send(r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":10}}"#);
        send(
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"slow","arguments":{"tag":"t11"}}}"#,
        );
        send(
            r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"echo","arguments":{"n":12}}}"#,
        );
        started("t11");
        let since = Instant::now();
        while !sink.messages().iter().any(|m| m["id"] == 12) {
            assert!(
                since.elapsed() < Duration::from_secs(10),
                "12 never answered"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(feed);
        server.join().unwrap();
        let messages = sink.messages();
        assert!(
            messages.iter().all(|m| m["id"] != 10 && m["id"] != 11),
            "{messages:?}"
        );
        // The tools themselves saw the cancellation: call 10 from the
        // notification, call 11 from the end of input, before `serve`
        // returned.
        let saw = SAW_CANCEL.lock().unwrap().clone();
        assert!(saw.contains(&"t10".to_owned()), "{saw:?}");
        assert!(saw.contains(&"t11".to_owned()), "{saw:?}");
        // A call that ends by itself is answered.
        let answered = messages.iter().find(|m| m["id"] == 12).unwrap();
        assert_eq!(answered["result"]["content"][0]["text"], "{\"n\":12}");
    }

    fn call_tagged(id: u32) -> String {
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"slow","arguments":{{"tag":"t{id}"}}}}}}"#
        )
    }

    /// #154 review: a signal handler cancels running calls through the
    /// shutdown handle, waits for them, and later calls are refused.
    #[test]
    fn the_shutdown_handle_cancels_running_calls_and_refuses_new_ones() {
        let shutdown = Shutdown::new();
        let sink = Sink::default();
        let (input, mut feed) = std::io::pipe().unwrap();
        let server = {
            let shutdown = shutdown.clone();
            let sink = sink.clone();
            std::thread::spawn(move || {
                let api = FakeApi::harness();
                serve_with(
                    std::io::BufReader::new(input),
                    sink,
                    config(vec![tool("slow", slow)]),
                    &api,
                    &shutdown,
                )
                .unwrap();
            })
        };
        writeln!(feed, "{INIT}").unwrap();
        writeln!(feed, "{}", call_tagged(20)).unwrap();
        let started = Instant::now();
        while shutdown.in_flight.lock().unwrap().is_empty() {
            assert!(started.elapsed() < Duration::from_secs(5), "never started");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(shutdown.cancel_all(Duration::from_secs(5)), "ended in time");
        assert!(SAW_CANCEL.lock().unwrap().contains(&"t20".to_owned()));
        writeln!(feed, "{}", call_tagged(21)).unwrap();
        drop(feed);
        server.join().unwrap();
        let messages = sink.messages();
        assert!(messages.iter().all(|m| m["id"] != 20), "{messages:?}");
        let refused = messages.iter().find(|m| m["id"] == 21).unwrap();
        assert_eq!(refused["error"]["code"], -32603);
        assert_eq!(refused["error"]["message"], "the server is shutting down");
        assert!(!SAW_CANCEL.lock().unwrap().contains(&"t21".to_owned()));
    }

    /// #137 review: framing errors are answered and the server goes on.
    #[test]
    fn framing_errors_do_not_stop_the_server() {
        let mut input = Vec::new();
        input.extend(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"pi\xffng\"}\n");
        input.extend(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"");
        input.extend(vec![b'x'; MAX_MESSAGE_BYTES + 10]);
        input.extend(b"\"}\n");
        input.extend(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"}\n");
        input.extend(b"{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{}}\n");
        let sink = run_bytes(input, vec![]);
        assert_eq!(
            sink.text(),
            concat!(
                r#"{"error":{"code":-32700,"message":"parse error: invalid unicode code point at line 1 column 37"},"id":null,"jsonrpc":"2.0"}"#,
                "\n",
                r#"{"error":{"code":-32600,"message":"a message may be at most 4 MiB"},"id":null,"jsonrpc":"2.0"}"#,
                "\n",
                r#"{"id":3,"jsonrpc":"2.0","result":{}}"#,
                "\n",
            ),
            "a JSON-RPC response (id 4) is never answered"
        );
    }

    /// #137 review: a tool that panics is answered -32603, and its entry is
    /// gone, so the same id can be used again.
    #[test]
    fn a_panicking_tool_is_an_internal_error() {
        let sink = run_sink(
            &[
                INIT,
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"panics"}}"#,
            ],
            vec![tool("panics", panics)],
        );
        let messages = sink.messages();
        let answer = messages.iter().find(|m| m["id"] == 5).unwrap();
        assert_eq!(
            answer,
            &json!({"jsonrpc":"2.0","id":5,"error":{"code":-32603,"message":"the tool failed (internal error)"}})
        );
    }

    #[test]
    fn duplicate_ids_and_too_many_calls_are_refused() {
        let mut lines = vec![INIT.to_owned()];
        for id in 100..=100 + MAX_IN_FLIGHT {
            lines.push(format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"slow"}}}}"#
            ));
        }
        lines.push(
            r#"{"jsonrpc":"2.0","id":100,"method":"tools/call","params":{"name":"slow"}}"#
                .to_owned(),
        );
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let messages = run(&refs, vec![tool("slow", slow)]);
        let errors: Vec<(Value, Value)> = messages
            .iter()
            .filter(|m| m.get("error").is_some())
            .map(|m| (m["id"].clone(), m["error"]["code"].clone()))
            .collect();
        assert_eq!(
            errors,
            [
                (json!(100 + MAX_IN_FLIGHT), json!(-32603)),
                (json!(100), json!(-32600)),
            ]
        );
    }

    /// Tokens never reach a log through `Debug`.
    #[test]
    fn config_debug_hides_the_tokens() {
        let mut config = config(vec![]);
        config.tokens = vec!["agw_secret_value_0123456789".into()];
        let text = format!("{config:?}");
        assert!(!text.contains("secret"), "{text}");
        assert!(text.contains("<1 redacted>"), "{text}");
    }

    /// 00 §8, T09 §6: the exact lines, for both protocol versions and for
    /// every protocol error code.
    #[test]
    fn exact_output_lines_are_locked() {
        let sink = run_sink(
            &[
                r#"{"jsonrpc":"2.0","id":0,"method":"tools/list"}"#,
                INIT,
                r#"{"jsonrpc":"2.0","id":"b","method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
                "{garbage",
                "[]",
                r#"{"jsonrpc":"2.0","id":4,"method":"resources/list"}"#,
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nope"}}"#,
            ],
            vec![],
        );
        let expected = [
            r#"{"error":{"code":-32002,"message":"the server has not been initialized"},"id":0,"jsonrpc":"2.0"}"#,
            r#"{"id":1,"jsonrpc":"2.0","result":{"capabilities":{"tools":{"listChanged":false}},"instructions":"Andromeda system tools. Read the andromeda-system skill before changing the system. Human confirmation happens only in the Andromeda console or the host app, never in chat. LISA's web_fetch does not work under Andromeda v0.2.0 (LISA has no name resolution here): use web_search, or curl through bash.","protocolVersion":"2025-06-18","serverInfo":{"name":"andromeda","version":"0.2.0"}}}"#,
            r#"{"id":"b","jsonrpc":"2.0","result":{"capabilities":{"tools":{"listChanged":false}},"instructions":"Andromeda system tools. Read the andromeda-system skill before changing the system. Human confirmation happens only in the Andromeda console or the host app, never in chat. LISA's web_fetch does not work under Andromeda v0.2.0 (LISA has no name resolution here): use web_search, or curl through bash.","protocolVersion":"2025-03-26","serverInfo":{"name":"andromeda","version":"0.2.0"}}}"#,
            r#"{"error":{"code":-32700,"message":"parse error: key must be a string at line 1 column 2"},"id":null,"jsonrpc":"2.0"}"#,
            r#"{"error":{"code":-32600,"message":"batch requests are not supported"},"id":null,"jsonrpc":"2.0"}"#,
            r#"{"error":{"code":-32601,"message":"method not found"},"id":4,"jsonrpc":"2.0"}"#,
            r#"{"error":{"code":-32602,"message":"unknown tool \"nope\""},"id":5,"jsonrpc":"2.0"}"#,
        ];
        assert_eq!(sink.text(), format!("{}\n", expected.join("\n")));
    }

    /// Adversarial (T09 §4.2): connected as the operator, or with no usable
    /// principal, the server runs no tool. `whoami` is asked once, and no
    /// tool's request reaches the daemon.
    #[test]
    fn a_connection_that_is_not_the_harness_runs_no_tool() {
        for (principal, shown) in [
            (json!("operator"), "operator"),
            (Value::Null, "an unknown principal"),
            (json!(7), "an unknown principal"),
        ] {
            let api = FakeApi::new(principal, Vec::new());
            let dynamic: Arc<dyn ControlApi> = api.clone();
            let (one, two, three) = (
                call_line(2, "echo"),
                call_line(3, "fetch"),
                call_line(4, "fetch"),
            );
            let sink = run_with(
                input(&[INIT, &one, &two, &three]),
                vec![tool("echo", echo), tool("fetch", fetch)],
                &dynamic,
                Duration::from_millis(200),
            );
            let messages = sink.messages();
            for id in [2, 3, 4] {
                let text = text_of(&messages, id);
                assert!(
                    text.starts_with(&format!(
                        "[andromeda:principal_mismatch] this MCP server is connected as {shown}, \
                         not as the harness\nAndromeda refused this tool for the harness."
                    )),
                    "{text}"
                );
            }
            assert_eq!(api.log(), ["Get /v2/whoami"]);
        }
    }

    #[test]
    fn a_harness_connection_asks_whoami_once() {
        let api = FakeApi::new(json!("harness"), Vec::new());
        let dynamic: Arc<dyn ControlApi> = api.clone();
        let (one, two) = (call_line(2, "fetch"), call_line(3, "fetch"));
        let messages = run_with(
            input(&[INIT, &one, &two]),
            vec![tool("fetch", fetch)],
            &dynamic,
            Duration::from_millis(200),
        )
        .messages();
        assert_eq!(text_of(&messages, 2), r#"{"path":"/v2/thing"}"#);
        assert_eq!(text_of(&messages, 3), r#"{"path":"/v2/thing"}"#);
        assert_eq!(
            api.log(),
            ["Get /v2/whoami", "Get /v2/thing", "Get /v2/thing"]
        );
    }

    /// T09 §4.9 and #143 review: an unreachable daemon is tried once more
    /// after 1 s; a failed check is not remembered, so the next call on the
    /// *same server* asks again and succeeds.
    #[test]
    fn an_unreachable_daemon_is_retried_once_and_not_remembered() {
        let api = FakeApi::new(
            json!("harness"),
            vec![
                api_failure("andromedad_unreachable"),
                api_failure("andromedad_unreachable"),
                api_failure("andromedad_unreachable"),
            ],
        );
        let dynamic: Arc<dyn ControlApi> = api.clone();
        let started = Instant::now();
        let (one, two) = (call_line(2, "fetch"), call_line(3, "fetch"));
        let messages = run_with(
            input(&[INIT, &one, &two]),
            vec![tool("fetch", fetch)],
            &dynamic,
            Duration::from_secs(4),
        )
        .messages();
        assert!(started.elapsed() >= RETRY_DELAY * 2);
        let texts = [text_of(&messages, 2), text_of(&messages, 3)];
        let failed = texts
            .iter()
            .filter(|text| text.starts_with("[andromeda:andromedad_unreachable]"))
            .count();
        let passed = texts
            .iter()
            .filter(|text| *text == r#"{"path":"/v2/thing"}"#)
            .count();
        assert_eq!((failed, passed), (1, 1), "{texts:?}");
        assert_eq!(
            api.log(),
            [
                "Get /v2/whoami",
                "Get /v2/whoami",
                "Get /v2/whoami",
                "Get /v2/whoami",
                "Get /v2/thing"
            ]
        );
    }

    /// A failure after the request may have been sent is never retried:
    /// the daemon must not see a request twice.
    #[test]
    fn other_failures_are_not_retried() {
        for code in ["api_version_mismatch", "timeout_local"] {
            let api = FakeApi::new(json!("harness"), vec![api_failure(code)]);
            let dynamic: Arc<dyn ControlApi> = api.clone();
            let line = call_line(2, "fetch");
            let messages = run_with(
                input(&[INIT, &line]),
                vec![tool("fetch", fetch)],
                &dynamic,
                Duration::from_millis(200),
            )
            .messages();
            assert!(text_of(&messages, 2).starts_with(&format!("[andromeda:{code}]")));
            assert_eq!(api.log(), ["Get /v2/whoami"]);
        }
        let api = FakeApi::new(
            json!("harness"),
            vec![api_failure("andromedad_unreachable")],
        );
        let config = config(Vec::new());
        let cancelled = AtomicBool::new(true);
        let calls = CallTable::default();
        let context = CallContext::new(api.as_ref(), &config, "2025-06-18", &cancelled, &calls);
        let started = Instant::now();
        let error = context.request(Method::Post, "/v2/exec", None).unwrap_err();
        assert_eq!(error.code, "andromedad_unreachable");
        assert!(
            started.elapsed() < RETRY_DELAY,
            "a cancelled call does not wait to retry"
        );
        assert_eq!(api.log(), ["Post /v2/exec"]);
    }

    /// #143 review: the token scan is enforced for every result, even one a
    /// tool built without `Output`.
    #[test]
    fn every_result_is_scanned_for_tokens() {
        let line = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch","arguments":{"path":"/v2/leak"}}}"#;
        let sink = run_with(
            input(&[INIT, line]),
            vec![tool("fetch", fetch)],
            &FakeApi::harness(),
            Duration::from_millis(200),
        );
        let text = sink.text();
        assert!(!text.contains("agw_0011"), "{text}");
        assert!(text.contains("[REDACTED:andromeda]"), "{text}");
    }
}
