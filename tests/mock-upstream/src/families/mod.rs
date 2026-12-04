//! The three protocol families (T17 §4.3), named as in T05's provider
//! registry: request parsing and response rendering, streamed or not.

mod anthropic;
mod gemini;
mod openai;

use serde::Deserialize;
use serde_json::Value;

use crate::scenario::Respond;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Anthropic,
    Openai,
    Gemini,
}

/// A tool result found in the request history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolResult {
    /// The call id (`anthropic`, `openai`, newer `gemini`).
    pub id: Option<String>,
    /// The function name (Gemini).
    pub name: Option<String>,
    pub content: String,
}

/// The parts of a request a scenario looks at.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Parsed {
    pub model: String,
    /// Assistant (`model` for Gemini) messages in the history: the turn index.
    pub assistant_turns: usize,
    pub last_user_text: String,
    pub tools: Vec<String>,
    pub tool_results: Vec<ToolResult>,
    pub stream: bool,
    /// `stream_options.include_usage` of the `openai` family.
    pub include_usage: bool,
}

/// A rendered response.
#[derive(Debug, Clone, PartialEq)]
pub enum Rendered {
    Json(Value),
    /// Server-sent event frames, each ending in a blank line.
    Events(Vec<String>),
}

/// Split `text` into pieces of at most `size` characters.
#[must_use]
pub fn chunks(text: &str, size: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    chars
        .chunks(size.max(1))
        .map(|c| c.iter().collect())
        .collect()
}

pub(crate) fn text_of(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|p| match p {
                Value::String(s) => Some(s.clone()),
                Value::Object(o) => o.get("text").and_then(Value::as_str).map(str::to_owned),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

impl Family {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
            Self::Gemini => "gemini",
        }
    }

    /// The credential header (lowercase) the provider registry injects.
    #[must_use]
    pub const fn auth_header(self) -> &'static str {
        match self {
            Self::Anthropic => "x-api-key",
            Self::Openai => "authorization",
            Self::Gemini => "x-goog-api-key",
        }
    }

    /// The key inside the header value.
    #[must_use]
    pub fn key_from_header(self, value: &str) -> Option<String> {
        match self {
            Self::Openai => value.strip_prefix("Bearer ").map(str::to_owned),
            _ => Some(value.to_owned()),
        }
    }

    /// Parse a request body. `path_model` is the model from a Gemini URL.
    ///
    /// # Errors
    /// The body lacks the fields the family requires.
    pub fn parse(
        self,
        body: &Value,
        path_model: Option<&str>,
        path_stream: bool,
    ) -> Result<Parsed, String> {
        match self {
            Self::Anthropic => anthropic::parse(body),
            Self::Openai => openai::parse(body),
            Self::Gemini => gemini::parse(body, path_model.unwrap_or_default(), path_stream),
        }
    }

    /// Render a scripted turn. `seq` makes response ids unique.
    #[must_use]
    pub fn render(self, parsed: &Parsed, respond: &Respond, stream: bool, seq: u64) -> Rendered {
        match (self, stream) {
            (Self::Anthropic, false) => Rendered::Json(anthropic::message(parsed, respond, seq)),
            (Self::Anthropic, true) => Rendered::Events(anthropic::events(parsed, respond, seq)),
            (Self::Openai, false) => Rendered::Json(openai::completion(parsed, respond, seq)),
            (Self::Openai, true) => Rendered::Events(openai::stream_chunks(parsed, respond, seq)),
            (Self::Gemini, false) => Rendered::Json(gemini::response(parsed, respond, None)),
            (Self::Gemini, true) => Rendered::Events(gemini::events(parsed, respond)),
        }
    }

    /// The family's error body.
    #[must_use]
    pub fn error(self, status: u16, kind: &str, message: &str) -> Value {
        match self {
            Self::Anthropic => serde_json::json!({
                "type": "error",
                "error": {"type": anthropic::error_type(status), "message": format!("{kind}: {message}")}
            }),
            Self::Openai => serde_json::json!({
                "error": {"message": format!("{kind}: {message}"), "type": kind, "code": kind}
            }),
            Self::Gemini => serde_json::json!({
                "error": {"code": status, "message": format!("{kind}: {message}"), "status": gemini::error_status(status)}
            }),
        }
    }

    /// The model list in the family's format.
    #[must_use]
    pub fn models(self, names: &[String]) -> Value {
        match self {
            Self::Anthropic => serde_json::json!({
                "data": names.iter().map(|n| serde_json::json!({"type": "model", "id": n, "display_name": n, "created_at": "2026-01-01T00:00:00Z"})).collect::<Vec<_>>(),
                "has_more": false, "first_id": names.first(), "last_id": names.last()
            }),
            Self::Openai => serde_json::json!({
                "object": "list",
                "data": names.iter().map(|n| serde_json::json!({"id": n, "object": "model", "created": 0, "owned_by": "andromeda-mock"})).collect::<Vec<_>>()
            }),
            Self::Gemini => serde_json::json!({
                "models": names.iter().map(|n| serde_json::json!({"name": format!("models/{n}"), "displayName": n, "supportedGenerationMethods": ["generateContent", "streamGenerateContent"]})).collect::<Vec<_>>()
            }),
        }
    }
}
