//! The `openai` family's Chat Completions (`POST …/chat/completions`), used by
//! the `openai`, `xai`, `moonshot`, `openrouter`, `deepseek` and `local` providers.

use serde_json::{Value, json};

use super::{Parsed, ToolResult, chunks, text_of};
use crate::scenario::{Respond, Stop, to_json};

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

fn usage(respond: &Respond) -> Value {
    let u = respond.usage;
    json!({"prompt_tokens": u.input_tokens, "completion_tokens": u.output_tokens,
           "total_tokens": u.input_tokens + u.output_tokens})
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
    json!({
        "id": format!("chatcmpl-mock-{seq}"),
        "object": "chat.completion",
        "created": 0,
        "model": parsed.model,
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason(respond.stop)}],
        "usage": usage(respond)
    })
}

fn chunk(parsed: &Parsed, seq: u64, choices: &Value) -> String {
    let data = json!({"id": format!("chatcmpl-mock-{seq}"), "object": "chat.completion.chunk",
                      "created": 0, "model": parsed.model, "choices": choices});
    format!("data: {data}\n\n")
}

pub(super) fn stream_chunks(parsed: &Parsed, respond: &Respond, seq: u64) -> Vec<String> {
    let delta = |d: Value| json!([{"index": 0, "delta": d, "finish_reason": null}]);
    let mut out = vec![chunk(
        parsed,
        seq,
        &delta(json!({"role": "assistant", "content": ""})),
    )];
    for piece in chunks(&respond.text, respond.chunk_chars) {
        out.push(chunk(parsed, seq, &delta(json!({"content": piece}))));
    }
    for (i, call) in respond.tool_calls.iter().enumerate() {
        out.push(chunk(
            parsed,
            seq,
            &delta(
                json!({"tool_calls": [{"index": i, "id": call.id, "type": "function",
                                          "function": {"name": call.name, "arguments": ""}}]}),
            ),
        ));
        for piece in chunks(&to_json(&call.input).to_string(), respond.chunk_chars) {
            out.push(chunk(
                parsed,
                seq,
                &delta(json!({"tool_calls": [{"index": i, "function": {"arguments": piece}}]})),
            ));
        }
    }
    out.push(chunk(
        parsed,
        seq,
        &json!([{"index": 0, "delta": {}, "finish_reason": finish_reason(respond.stop)}]),
    ));
    if parsed.include_usage {
        let data = json!({"id": format!("chatcmpl-mock-{seq}"), "object": "chat.completion.chunk",
                          "created": 0, "model": parsed.model, "choices": [], "usage": usage(respond)});
        out.push(format!("data: {data}\n\n"));
    }
    out.push("data: [DONE]\n\n".to_owned());
    out
}
