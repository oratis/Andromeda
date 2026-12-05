//! Scenario files (T17 §4.3): a provider-neutral script of turns that each
//! family renderer translates into its own wire format.

use std::collections::BTreeMap;
use std::path::Path;

use axum::http::{HeaderName, HeaderValue};
use serde::Deserialize;

use crate::families::Family;

/// The largest body `body_bytes` may ask for.
pub const MAX_BODY_BYTES: usize = 256 << 20;

/// Why a turn stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stop {
    EndTurn,
    ToolUse,
    MaxTokens,
}

/// Fault injected instead of (or in the middle of) a normal response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fault {
    /// Close the connection after `fault_bytes` bytes of the body.
    DisconnectAfterBytes,
    /// Wait `stall_ms` before sending anything.
    Stall,
    /// End a stream with the family's in-stream error instead of its finish
    /// events (Anthropic `event: error`). A request that is not streamed gets
    /// the same error as an HTTP 500 body.
    ErrorEvent,
}

/// Where `body_bytes` puts its padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Padding {
    /// JSON: after the opening `{`; streams: in the first event.
    Leading,
    /// JSON: before the closing `}`; streams: in the last event carrying usage.
    #[default]
    Trailing,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub input: toml::Value,
}

/// Token counts in T05 §4.8.1's normalised terms; each family renders them
/// in its own fields so that the gateway's normalisation gets them back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Usage {
    /// Uncached input.
    pub input_tokens: u64,
    /// Visible output.
    pub output_tokens: u64,
    /// Input read from the provider's cache.
    pub cache_read_tokens: u64,
    /// Input written to the provider's cache.
    pub cache_write_tokens: u64,
    /// Reasoning output (Gemini `thoughtsTokenCount`, `OpenAI`
    /// `reasoning_tokens`; inside Anthropic's `output_tokens`).
    pub thoughts_tokens: u64,
}

impl Usage {
    /// All input: uncached, cache reads and cache writes.
    #[must_use]
    pub const fn prompt(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.cache_write_tokens)
    }

    /// All output: visible and reasoning.
    #[must_use]
    pub const fn completion(&self) -> u64 {
        self.output_tokens.saturating_add(self.thoughts_tokens)
    }
}

/// One response header value or several (repeated headers).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum HeaderValues {
    One(String),
    Many(Vec<String>),
}

impl HeaderValues {
    #[must_use]
    pub fn values(&self) -> &[String] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        }
    }
}

/// What a turn checks in the request. Unmet expectations answer 500 and
/// are recorded as a mismatch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    pub last_user_contains: Option<String>,
    #[serde(default)]
    pub tools_include: Vec<String>,
    pub tool_result_for: Option<String>,
    pub tool_result_contains: Option<String>,
}

/// What a turn answers.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Respond {
    #[serde(default = "yes")]
    pub stream: bool,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    #[serde(default = "end_turn")]
    pub stop: Stop,
    /// Token counts; zero when absent.
    pub usage: Option<Usage>,
    /// Leave every usage field out of the response.
    #[serde(default)]
    pub omit_usage: bool,
    #[serde(default = "default_chunk")]
    pub chunk_chars: usize,
    #[serde(default)]
    pub chunk_delay_ms: u64,
    /// An HTTP status (300–599) instead of a completion: 3xx with an empty
    /// body, 4xx and 5xx with the family's error body.
    pub status: Option<u16>,
    /// The error type in the body (the family's default for the status
    /// otherwise): Anthropic `error.type`, `OpenAI` `error.type`, Gemini
    /// `error.status`.
    pub error_type: Option<String>,
    /// Put the credential header the mock received into the error message.
    #[serde(default)]
    pub echo_auth: bool,
    pub retry_after_seconds: Option<u64>,
    /// Response headers, replacing the mock's own of the same name.
    #[serde(default)]
    pub headers: BTreeMap<String, HeaderValues>,
    /// Pad the body to this many bytes with JSON whitespace or an SSE
    /// comment line, keeping its meaning.
    pub body_bytes: Option<usize>,
    pub padding: Option<Padding>,
    pub fault: Option<Fault>,
    pub fault_bytes: Option<usize>,
    pub stall_ms: Option<u64>,
    /// Apply `status` or `fault` to the first N requests for this turn only;
    /// later ones get the normal response. Counted per scenario and turn
    /// until `/_mock/reset`.
    pub fail_times: Option<u32>,
}

impl Respond {
    /// The usage to render; `None` when it is left out.
    #[must_use]
    pub fn usage(&self) -> Option<Usage> {
        (!self.omit_usage).then(|| self.usage.unwrap_or_default())
    }

    /// The scripted response headers, already checked by [`Scenario::parse`].
    #[must_use]
    pub fn header_pairs(&self) -> Vec<(HeaderName, HeaderValue)> {
        self.headers
            .iter()
            .flat_map(|(name, values)| values.values().iter().map(move |v| (name, v)))
            .filter_map(|(name, value)| {
                Some((
                    HeaderName::from_bytes(name.as_bytes()).ok()?,
                    HeaderValue::from_str(value).ok()?,
                ))
            })
            .collect()
    }
}

const fn yes() -> bool {
    true
}
const fn end_turn() -> Stop {
    Stop::EndTurn
}
const fn default_chunk() -> usize {
    16
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Turn {
    #[serde(default)]
    pub expect: Expect,
    pub respond: Respond,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub schema: u32,
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// `None` means every family.
    pub families: Option<Vec<Family>>,
    #[serde(rename = "turn")]
    pub turns: Vec<Turn>,
}

/// Headers whose value the HTTP server derives from the body.
const FRAMING_HEADERS: &[&str] = &["content-length", "transfer-encoding"];

fn check_headers(headers: &BTreeMap<String, HeaderValues>) -> Result<(), String> {
    for (name, values) in headers {
        if HeaderName::from_bytes(name.as_bytes()).is_err() {
            return Err(format!("header name {name:?} is not valid"));
        }
        if FRAMING_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
            return Err(format!("header {name:?} is set by the server"));
        }
        if values.values().is_empty() {
            return Err(format!("header {name:?} has no value"));
        }
        if let Some(bad) = values
            .values()
            .iter()
            .find(|v| HeaderValue::from_str(v).is_err())
        {
            return Err(format!("header {name:?} has an invalid value {bad:?}"));
        }
    }
    Ok(())
}

fn check_turn(turn: &Turn) -> Result<(), String> {
    let r = &turn.respond;
    let e = &turn.expect;
    if e.tool_result_contains.is_some() && e.tool_result_for.is_none() {
        return Err("tool_result_contains needs tool_result_for".into());
    }
    if r.chunk_chars == 0 {
        return Err("chunk_chars must be positive".into());
    }
    if r.status.is_some_and(|s| !(300..=599).contains(&s)) {
        return Err("status must be between 300 and 599".into());
    }
    if r.status.is_some() && r.fault.is_some() {
        return Err("status and fault cannot be combined".into());
    }
    if r.retry_after_seconds.is_some() && r.status.is_none() {
        return Err("retry_after_seconds needs status".into());
    }
    if r.echo_auth && r.status.is_none_or(|s| s < 400) {
        return Err("echo_auth needs a 4xx or 5xx status".into());
    }
    if r.error_type.is_some()
        && r.status.is_none_or(|s| s < 400)
        && r.fault != Some(Fault::ErrorEvent)
    {
        return Err("error_type needs a 4xx or 5xx status or fault = \"error_event\"".into());
    }
    match r.fault {
        Some(Fault::DisconnectAfterBytes) if r.fault_bytes.is_none() => {
            return Err("disconnect_after_bytes needs fault_bytes".into());
        }
        Some(Fault::Stall) if r.stall_ms.is_none() => return Err("stall needs stall_ms".into()),
        _ => {}
    }
    if r.fault_bytes.is_some() && r.fault != Some(Fault::DisconnectAfterBytes) {
        return Err("fault_bytes needs fault = \"disconnect_after_bytes\"".into());
    }
    if r.stall_ms.is_some() && r.fault != Some(Fault::Stall) {
        return Err("stall_ms needs fault = \"stall\"".into());
    }
    if r.fail_times == Some(0) {
        return Err("fail_times must be positive".into());
    }
    if r.fail_times.is_some() && r.status.is_none() && r.fault.is_none() {
        return Err("fail_times needs status or fault".into());
    }
    if r.omit_usage && r.usage.is_some() {
        return Err("usage and omit_usage cannot be combined".into());
    }
    if r.body_bytes == Some(0) || r.body_bytes.is_some_and(|n| n > MAX_BODY_BYTES) {
        return Err(format!("body_bytes must be between 1 and {MAX_BODY_BYTES}"));
    }
    if r.padding.is_some() && r.body_bytes.is_none() {
        return Err("padding needs body_bytes".into());
    }
    if r.stop == Stop::ToolUse && r.tool_calls.is_empty() {
        return Err("stop = tool_use needs tool_calls".into());
    }
    check_headers(&r.headers)
}

impl Scenario {
    /// Parse and check one scenario.
    ///
    /// # Errors
    /// Malformed TOML, an unsupported schema, a name that is not
    /// `[a-z0-9_]+`, no turns, or a turn whose fields contradict each other
    /// or would be silently ignored.
    pub fn parse(text: &str) -> Result<Self, String> {
        let scenario: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        if scenario.schema != 1 {
            return Err(format!("unsupported schema {}", scenario.schema));
        }
        let name_ok = !scenario.name.is_empty()
            && scenario
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !name_ok {
            return Err(format!(
                "scenario name {:?} must match [a-z0-9_]+",
                scenario.name
            ));
        }
        if scenario.turns.is_empty() {
            return Err("a scenario needs at least one turn".into());
        }
        if scenario.families.as_ref().is_some_and(Vec::is_empty) {
            return Err("families must not be empty; leave it out for every family".into());
        }
        for (i, turn) in scenario.turns.iter().enumerate() {
            check_turn(turn).map_err(|e| format!("turn {}: {e}", i + 1))?;
        }
        Ok(scenario)
    }

    /// Whether `family` may use this scenario.
    #[must_use]
    pub fn allows(&self, family: Family) -> bool {
        self.families.as_ref().is_none_or(|f| f.contains(&family))
    }
}

/// The scenario a model name selects: the part after the first `mock-` that
/// starts the name or follows a non-alphanumeric character, so that
/// `claude-mock-smoke`, `gemini-mock-smoke`, `gpt-mock-smoke` and
/// `mock-smoke` all select `smoke`.
#[must_use]
pub fn scenario_name(model: &str) -> Option<&str> {
    let bytes = model.as_bytes();
    let mut from = 0;
    while let Some(found) = model.get(from..)?.find("mock-") {
        let at = from + found;
        if at == 0 || !bytes[at - 1].is_ascii_alphanumeric() {
            return model.get(at + "mock-".len()..).filter(|s| !s.is_empty());
        }
        from = at + 1;
    }
    None
}

/// Load every `*.toml` in `dir`, keyed by scenario name.
///
/// # Errors
/// An unreadable directory or file, an invalid scenario, a name that does
/// not match its file, or a duplicate name.
pub fn load_dir(dir: &Path) -> Result<BTreeMap<String, Scenario>, String> {
    let mut out = BTreeMap::new();
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "toml"))
        .collect();
    entries.sort();
    for path in entries {
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let scenario = Scenario::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if path.file_stem().and_then(|s| s.to_str()) != Some(scenario.name.as_str()) {
            return Err(format!("{}: name must match the file name", path.display()));
        }
        if out.insert(scenario.name.clone(), scenario).is_some() {
            return Err(format!("{}: duplicate scenario", path.display()));
        }
    }
    Ok(out)
}

/// Convert a TOML value to JSON for tool arguments.
#[must_use]
pub fn to_json(value: &toml::Value) -> serde_json::Value {
    match value {
        toml::Value::String(s) => serde_json::Value::String(s.clone()),
        toml::Value::Integer(i) => serde_json::Value::from(*i),
        toml::Value::Float(f) => serde_json::Number::from_f64(*f)
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        toml::Value::Boolean(b) => serde_json::Value::Bool(*b),
        toml::Value::Datetime(d) => serde_json::Value::String(d.to_string()),
        toml::Value::Array(items) => items.iter().map(to_json).collect(),
        toml::Value::Table(table) => table.iter().map(|(k, v)| (k.clone(), to_json(v))).collect(),
    }
}
