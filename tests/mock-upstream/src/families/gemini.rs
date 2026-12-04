//! Gemini (`POST /v1beta/models/{model}:generateContent` and
//! `:streamGenerateContent?alt=sse`).

use serde_json::{Value, json};

use super::{Parsed, ToolResult, chunks};
use crate::scenario::{Respond, Stop, to_json};

pub(super) fn parse(body: &Value, model: &str, stream: bool) -> Result<Parsed, String> {
    let contents = body["contents"].as_array().ok_or("missing contents")?;
    let mut parsed = Parsed {
        model: model.to_owned(),
        stream,
        ..Parsed::default()
    };
    for content in contents {
        let parts = content["parts"].as_array().cloned().unwrap_or_default();
        match content["role"].as_str() {
            Some("model") => parsed.assistant_turns += 1,
            Some("user") | None => {
                let text: Vec<String> = parts
                    .iter()
                    .filter_map(|p| p["text"].as_str().map(str::to_owned))
                    .collect();
                if !text.is_empty() {
                    parsed.last_user_text = text.join("\n");
                }
                for part in &parts {
                    let response = &part["functionResponse"];
                    if response.is_object() {
                        parsed.tool_results.push(ToolResult {
                            id: response["id"].as_str().map(str::to_owned),
                            name: response["name"].as_str().map(str::to_owned),
                            content: response["response"].to_string(),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(tools) = body["tools"].as_array() {
        parsed.tools = tools
            .iter()
            .flat_map(|t| {
                t["functionDeclarations"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .filter_map(|f| f["name"].as_str().map(str::to_owned))
            .collect();
    }
    Ok(parsed)
}

fn finish_reason(stop: Stop) -> &'static str {
    match stop {
        Stop::EndTurn | Stop::ToolUse => "STOP",
        Stop::MaxTokens => "MAX_TOKENS",
    }
}

pub(super) fn error_status(status: u16) -> &'static str {
    match status {
        400 => "INVALID_ARGUMENT",
        401 => "UNAUTHENTICATED",
        429 => "RESOURCE_EXHAUSTED",
        503 => "UNAVAILABLE",
        _ => "INTERNAL",
    }
}

fn usage(respond: &Respond) -> Value {
    let u = respond.usage;
    json!({"promptTokenCount": u.input_tokens, "candidatesTokenCount": u.output_tokens,
           "totalTokenCount": u.input_tokens + u.output_tokens})
}

/// One response object. `text` overrides the scripted text (for chunks);
/// `None` renders the whole turn.
pub(super) fn response(parsed: &Parsed, respond: &Respond, text: Option<&str>) -> Value {
    let mut parts = Vec::new();
    let text = text.unwrap_or(&respond.text);
    if !text.is_empty() {
        parts.push(json!({"text": text}));
    }
    for call in &respond.tool_calls {
        parts.push(json!({"functionCall": {"name": call.name, "args": to_json(&call.input)}}));
    }
    json!({
        "candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": finish_reason(respond.stop), "index": 0}],
        "usageMetadata": usage(respond),
        "modelVersion": parsed.model
    })
}

pub(super) fn events(parsed: &Parsed, respond: &Respond) -> Vec<String> {
    let pieces = chunks(&respond.text, respond.chunk_chars);
    let mut out = Vec::new();
    let last = pieces.len().saturating_sub(1);
    for piece in pieces.iter().take(last) {
        let data = json!({"candidates": [{"content": {"role": "model", "parts": [{"text": piece}]}, "index": 0}],
                          "modelVersion": parsed.model});
        out.push(format!("data: {data}\n\n"));
    }
    // The final chunk carries the tool calls, the finish reason and usage.
    let tail = pieces.last().map_or("", String::as_str);
    out.push(format!(
        "data: {}\n\n",
        response(parsed, respond, Some(tail))
    ));
    out
}
