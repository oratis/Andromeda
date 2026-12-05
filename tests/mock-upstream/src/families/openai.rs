//! The `openai` family's Chat Completions (`POST …/chat/completions`), used by
//! the `openai`, `xai`, `moonshot`, `openrouter`, `deepseek` and `local` providers.

use serde_json::{Value, json};

use super::{Parsed, ToolResult, chunks, text_of};
use crate::scenario::{Fault, Respond, Stop, to_json};

pub(super) fn parse(body: &Value) -> Result<Parsed, String> {
    let model = body["model"].as_str().ok_or("missing model")?.to_owned();
    let messages = body["messages"].as_array().ok_or("missing messages")?;
    let mut parsed = Parsed {
        model,
        stream: body["stream"].as_bool().unwrap_or(false),
        include_usage: body["stream_options"]["include_usage"]
            .as_bool()
            .unwrap_or(false),
        ..Parsed::default()
    };
    for message in messages {
        match message["role"].as_str() {
            Some("assistant") => parsed.assistant_turns += 1,
            Some("user") => parsed.last_user_text = text_of(&message["content"]),
            Some("tool") => parsed.tool_results.push(ToolResult {
                id: message["tool_call_id"].as_str().map(str::to_owned),
                name: None,
                content: text_of(&message["content"]),
            }),
            _ => {}
        }
    }
    if let Some(tools) = body["tools"].as_array() {
        parsed.tools = tools
            .iter()
            .filter_map(|t| t["function"]["name"].as_str().map(str::to_owned))
            .collect();
    }
    Ok(parsed)
}

fn finish_reason(stop: Stop) -> &'static str {
    match stop {
        Stop::EndTurn => "stop",
        Stop::ToolUse => "tool_calls",
        Stop::MaxTokens => "length",
    }
}

pub(super) fn error_type(status: u16) -> &'static str {
    match status {
        429 => "requests",
        500..=599 => "server_error",
        _ => "invalid_request_error",
    }
}

pub(super) fn error_code(status: u16) -> Option<&'static str> {
    match status {
        401 => Some("invalid_api_key"),
        404 => Some("model_not_found"),
        429 => Some("rate_limit_exceeded"),
        _ => None,
    }
}

/// `prompt_tokens` counts cached input too; `completion_tokens` counts
/// reasoning too (as T05 §4.8.1 expects when it subtracts them again).
fn usage(respond: &Respond) -> Option<Value> {
    let u = respond.usage()?;
    Some(json!({
        "prompt_tokens": u.prompt(), "completion_tokens": u.completion(),
        "total_tokens": u.prompt().saturating_add(u.completion()),
        "prompt_tokens_details": {"cached_tokens": u.cache_read_tokens},
        "completion_tokens_details": {"reasoning_tokens": u.thoughts_tokens}
    }))
}

pub(super) fn completion(parsed: &Parsed, respond: &Respond, seq: u64) -> Value {
    let mut message = json!({
        "role": "assistant",
        "content": if respond.text.is_empty() { Value::Null } else { Value::String(respond.text.clone()) }
    });
    if !respond.tool_calls.is_empty() {
        message["tool_calls"] = respond
            .tool_calls
            .iter()
            .map(|c| json!({"id": c.id, "type": "function",
                            "function": {"name": c.name, "arguments": to_json(&c.input).to_string()}}))
            .collect();
    }
    let mut body = json!({
        "id": format!("chatcmpl-mock-{seq}"),
        "object": "chat.completion",
        "created": 0,
        "model": parsed.model,
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason(respond.stop)}]
    });
    if let Some(usage) = usage(respond) {
        body["usage"] = usage;
    }
    body
}

/// One chunk. Under `include_usage` every chunk has a `usage` field: `null`
/// except on the last one, as the API sends it.
fn chunk(parsed: &Parsed, seq: u64, choices: &Value, usage: Option<Value>) -> String {
    let mut data = json!({"id": format!("chatcmpl-mock-{seq}"), "object": "chat.completion.chunk",
                          "created": 0, "model": parsed.model, "choices": choices});
    if parsed.include_usage {
        data["usage"] = usage.unwrap_or(Value::Null);
    }
    format!("data: {data}\n\n")
}

pub(super) fn stream_chunks(parsed: &Parsed, respond: &Respond, seq: u64) -> Vec<String> {
    let delta = |d: Value| json!([{"index": 0, "delta": d, "finish_reason": null}]);
    let mut out = vec![chunk(
        parsed,
        seq,
        &delta(json!({"role": "assistant", "content": ""})),
        None,
    )];
    for piece in chunks(&respond.text, respond.chunk_chars) {
        out.push(chunk(parsed, seq, &delta(json!({"content": piece})), None));
    }
    for (i, call) in respond.tool_calls.iter().enumerate() {
        out.push(chunk(
            parsed,
            seq,
            &delta(
                json!({"tool_calls": [{"index": i, "id": call.id, "type": "function",
                                          "function": {"name": call.name, "arguments": ""}}]}),
            ),
            None,
        ));
        for piece in chunks(&to_json(&call.input).to_string(), respond.chunk_chars) {
            out.push(chunk(
                parsed,
                seq,
                &delta(json!({"tool_calls": [{"index": i, "function": {"arguments": piece}}]})),
                None,
            ));
        }
    }
    if respond.fault == Some(Fault::ErrorEvent) {
        let kind = respond.error_type.as_deref().unwrap_or("server_error");
        let data = json!({"error": {"message": "scripted error event", "type": kind, "param": null, "code": null}});
        out.push(format!("data: {data}\n\n"));
        return out;
    }
    out.push(chunk(
        parsed,
        seq,
        &json!([{"index": 0, "delta": {}, "finish_reason": finish_reason(respond.stop)}]),
        None,
    ));
    if parsed.include_usage
        && let Some(usage) = usage(respond)
    {
        out.push(chunk(parsed, seq, &json!([]), Some(usage)));
    }
    out.push("data: [DONE]\n\n".to_owned());
    out
}
