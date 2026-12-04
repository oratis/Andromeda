//! Scenario files (T17 §4.3): a provider-neutral script of turns that each
//! family renderer translates into its own wire format.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Deserialize;

use crate::families::Family;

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
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub input: toml::Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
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
    #[serde(default)]
    pub usage: Usage,
    #[serde(default = "default_chunk")]
    pub chunk_chars: usize,
    #[serde(default)]
    pub chunk_delay_ms: u64,
    /// An HTTP error status instead of a completion (429 or 500).
    pub status: Option<u16>,
    pub retry_after_seconds: Option<u64>,
    pub fault: Option<Fault>,
    pub fault_bytes: Option<usize>,
    pub stall_ms: Option<u64>,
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

impl Scenario {
    /// Parse and check one scenario.
    ///
    /// # Errors
    /// Malformed TOML, an unsupported schema, a name that is not
    /// `[a-z0-9_]+`, no turns, a zero chunk size, or an inconsistent fault.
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
        for (i, turn) in scenario.turns.iter().enumerate() {
            let r = &turn.respond;
            if r.chunk_chars == 0 {
                return Err(format!("turn {}: chunk_chars must be positive", i + 1));
            }
            if r.status.is_some_and(|s| !matches!(s, 429 | 500 | 503)) {
                return Err(format!("turn {}: status must be 429, 500 or 503", i + 1));
            }
            match r.fault {
                Some(Fault::DisconnectAfterBytes) if r.fault_bytes.is_none() => {
                    return Err(format!(
                        "turn {}: disconnect_after_bytes needs fault_bytes",
                        i + 1
                    ));
                }
                Some(Fault::Stall) if r.stall_ms.is_none() => {
                    return Err(format!("turn {}: stall needs stall_ms", i + 1));
                }
                _ => {}
            }
            if r.stop == Stop::ToolUse && r.tool_calls.is_empty() {
                return Err(format!("turn {}: stop = tool_use needs tool_calls", i + 1));
            }
        }
        Ok(scenario)
    }

    /// Whether `family` may use this scenario.
    #[must_use]
    pub fn allows(&self, family: Family) -> bool {
        self.families.as_ref().is_none_or(|f| f.contains(&family))
    }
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
