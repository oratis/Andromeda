//! Anthropic Messages API (`POST /v1/messages`).

use serde_json::{Value, json};

use super::{Parsed, ToolResult, chunks, text_of};
use crate::scenario::{Respond, Stop, to_json};

pub(super) fn parse(body: &Value) -> Result<Parsed, String> {
    let model = body["model"].as_str().ok_or("missing model")?.to_owned();
    let messages = body["messages"].as_array().ok_or("missing messages")?;
    let mut parsed = Parsed {
        model,
        stream: body["stream"].as_bool().unwrap_or(false),
        ..Parsed::default()
    };
    for message in messages {
        match message["role"].as_str() {
            Some("assistant") => parsed.assistant_turns += 1,
            Some("user") => {
                let content = &message["content"];
                if let Some(blocks) = content.as_array() {
                    for block in blocks {
                        if block["type"] == "tool_result" {
                            parsed.tool_results.push(ToolResult {
                                id: block["tool_use_id"].as_str().map(str::to_owned),
                                name: None,
                                content: text_of(&block["content"]),
                            });
                        }
                    }
                    let text: Vec<String> = blocks
                        .iter()
                        .filter(|b| b["type"] == "text")
                        .filter_map(|b| b["text"].as_str().map(str::to_owned))
                        .collect();
                    if !text.is_empty() {
                        parsed.last_user_text = text.join("\n");
                    }
                } else {
                    parsed.last_user_text = text_of(content);
                }
            }
            _ => {}
        }
    }
    if let Some(tools) = body["tools"].as_array() {
        parsed.tools = tools
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_owned))
            .collect();
    }
    Ok(parsed)
}

fn stop_reason(stop: Stop) -> &'static str {
    match stop {
        Stop::EndTurn => "end_turn",
        Stop::ToolUse => "tool_use",
        Stop::MaxTokens => "max_tokens",
    }
}

pub(super) fn error_type(status: u16) -> &'static str {
    match status {
        401 => "authentication_error",
        429 => "rate_limit_error",
        503 | 529 => "overloaded_error",
        400 => "invalid_request_error",
        _ => "api_error",
    }
}

pub(super) fn message(parsed: &Parsed, respond: &Respond, seq: u64) -> Value {
    let mut content = Vec::new();
    if !respond.text.is_empty() {
        content.push(json!({"type": "text", "text": respond.text}));
    }
    for call in &respond.tool_calls {
        content.push(json!({"type": "tool_use", "id": call.id, "name": call.name, "input": to_json(&call.input)}));
    }
    json!({
        "id": format!("msg_mock_{seq}"),
        "type": "message",
        "role": "assistant",
        "model": parsed.model,
        "content": content,
        "stop_reason": stop_reason(respond.stop),
        "stop_sequence": null,
        "usage": {"input_tokens": respond.usage.input_tokens, "output_tokens": respond.usage.output_tokens}
    })
}

fn event(kind: &str, data: &Value) -> String {
    format!("event: {kind}\ndata: {data}\n\n")
}

pub(super) fn events(parsed: &Parsed, respond: &Respond, seq: u64) -> Vec<String> {
    let mut out = vec![event(
        "message_start",
        &json!({"type": "message_start", "message": {
            "id": format!("msg_mock_{seq}"), "type": "message", "role": "assistant", "model": parsed.model,
            "content": [], "stop_reason": null, "stop_sequence": null,
            "usage": {"input_tokens": respond.usage.input_tokens, "output_tokens": 0}
        }}),
    )];
    let mut index = 0;
    if !respond.text.is_empty() {
        out.push(event(
            "content_block_start",
            &json!({"type": "content_block_start", "index": index, "content_block": {"type": "text", "text": ""}}),
        ));
        for piece in chunks(&respond.text, respond.chunk_chars) {
            out.push(event(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": piece}}),
            ));
        }
        out.push(event(
            "content_block_stop",
            &json!({"type": "content_block_stop", "index": index}),
        ));
        index += 1;
    }
    for call in &respond.tool_calls {
        out.push(event(
            "content_block_start",
            &json!({"type": "content_block_start", "index": index,
                    "content_block": {"type": "tool_use", "id": call.id, "name": call.name, "input": {}}}),
        ));
        for piece in chunks(&to_json(&call.input).to_string(), respond.chunk_chars) {
            out.push(event(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": index,
                        "delta": {"type": "input_json_delta", "partial_json": piece}}),
            ));
        }
        out.push(event(
            "content_block_stop",
            &json!({"type": "content_block_stop", "index": index}),
        ));
        index += 1;
    }
    out.push(event(
        "message_delta",
        &json!({"type": "message_delta", "delta": {"stop_reason": stop_reason(respond.stop), "stop_sequence": null},
                "usage": {"output_tokens": respond.usage.output_tokens}}),
    ));
    out.push(event("message_stop", &json!({"type": "message_stop"})));
    out
}
