//! Gemini (`POST /v1beta/models/{model}:generateContent`,
//! `:streamGenerateContent?alt=sse` and `:countTokens`).

use serde_json::{Value, json};

use super::{Parsed, ToolResult, chunks};
use crate::scenario::{Fault, Respond, Stop, Usage, to_json};

pub(super) fn parse(body: &Value, model: &str, stream: bool) -> Result<Parsed, String> {
    // `:countTokens` may wrap the request in `generateContentRequest`.
    let contents = body["contents"]
        .as_array()
        .or_else(|| body["generateContentRequest"]["contents"].as_array())
        .ok_or("missing contents")?;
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
        403 => "PERMISSION_DENIED",
        404 => "NOT_FOUND",
        409 => "ABORTED",
        429 => "RESOURCE_EXHAUSTED",
        499 => "CANCELLED",
        501 => "UNIMPLEMENTED",
        503 => "UNAVAILABLE",
        504 => "DEADLINE_EXCEEDED",
        500..=599 => "INTERNAL",
        _ => "FAILED_PRECONDITION",
    }
}

/// `usageMetadata` with `candidates` output tokens so far. Cache and
/// thought counts appear only when non-zero, as the API sends them.
fn usage(u: &Usage, candidates: u64, last: bool) -> Value {
    let thoughts = if last { u.thoughts_tokens } else { 0 };
    let mut out = json!({
        "promptTokenCount": u.prompt(), "candidatesTokenCount": candidates,
        "totalTokenCount": u.prompt().saturating_add(candidates).saturating_add(thoughts)
    });
    if u.cache_read_tokens > 0 {
        out["cachedContentTokenCount"] = json!(u.cache_read_tokens);
    }
    if thoughts > 0 {
        out["thoughtsTokenCount"] = json!(thoughts);
    }
    out
}

fn chunk(
    parsed: &Parsed,
    parts: &[Value],
    finish: Option<&str>,
    usage_metadata: Option<Value>,
) -> Value {
    let mut candidate = json!({"content": {"role": "model", "parts": parts}, "index": 0});
    if let Some(finish) = finish {
        candidate["finishReason"] = json!(finish);
    }
    let mut out = json!({"candidates": [candidate], "modelVersion": parsed.model});
    if let Some(usage_metadata) = usage_metadata {
        out["usageMetadata"] = usage_metadata;
    }
    out
}

fn final_parts(respond: &Respond, text: &str) -> Vec<Value> {
    let mut parts = Vec::new();
    if !text.is_empty() {
        parts.push(json!({"text": text}));
    }
    for call in &respond.tool_calls {
        parts.push(json!({"functionCall": {"name": call.name, "args": to_json(&call.input)}}));
    }
    parts
}

/// The whole turn as one response object.
pub(super) fn response(parsed: &Parsed, respond: &Respond) -> Value {
    chunk(
        parsed,
        &final_parts(respond, &respond.text),
        Some(finish_reason(respond.stop)),
        respond.usage().map(|u| usage(&u, u.output_tokens, true)),
    )
}

/// The stream: one chunk per text piece, each with `usageMetadata` counting
/// the output so far, so only the last chunk's counts are the totals; the
/// last chunk also carries the tool calls and the finish reason.
pub(super) fn events(parsed: &Parsed, respond: &Respond) -> Vec<String> {
    let frame = |value: &Value| format!("data: {value}\n\n");
    let pieces = chunks(&respond.text, respond.chunk_chars);
    let u = respond.usage();
    let n = pieces.len().max(1) as u128;
    let so_far = |i: usize| {
        u.map(|u| {
            let partial = u128::from(u.output_tokens) * (i as u128 + 1) / n;
            usage(&u, u64::try_from(partial).unwrap_or(u.output_tokens), false)
        })
    };
    let error_event = respond.fault == Some(Fault::ErrorEvent);
    let intermediate = if error_event {
        pieces.len()
    } else {
        pieces.len().saturating_sub(1)
    };
    let mut out: Vec<String> = pieces
        .iter()
        .take(intermediate)
        .enumerate()
        .map(|(i, piece)| frame(&chunk(parsed, &[json!({"text": piece})], None, so_far(i))))
        .collect();
    if error_event {
        let kind = respond.error_type.as_deref().unwrap_or("INTERNAL");
        out.push(frame(
            &json!({"error": {"code": 500, "message": "scripted error event", "status": kind}}),
        ));
        return out;
    }
    let tail = pieces.last().map_or("", String::as_str);
    out.push(frame(&chunk(
        parsed,
        &final_parts(respond, tail),
        Some(finish_reason(respond.stop)),
        u.map(|u| usage(&u, u.output_tokens, true)),
    )));
    out
}
