//! Field-path shapes for drift detection (T17 §4.3). The mock's unit tests
//! check its own events against `shapes/<family>.json`; `providers-live`
//! extracts the same sets from real responses (structure only, never
//! content) and compares.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

/// Fields whose contents are caller data (tool arguments and results),
/// not protocol structure: their own path counts, their children do not.
pub const FREE_FORM: &[&str] = &["input", "args", "response", "input_schema", "parameters"];

/// Every field path in `value`: object keys joined by `.`, arrays as `[]`.
#[must_use]
pub fn paths(value: &Value) -> BTreeSet<String> {
    fn walk(value: &Value, prefix: &str, out: &mut BTreeSet<String>) {
        match value {
            Value::Object(map) => {
                for (key, child) in map {
                    if FREE_FORM.contains(&key.as_str()) {
                        let path = if prefix.is_empty() {
                            key.clone()
                        } else {
                            format!("{prefix}.{key}")
                        };
                        out.insert(path);
                        continue;
                    }
                    let path = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    out.insert(path.clone());
                    walk(child, &path, out);
                }
            }
            Value::Array(items) => {
                let path = format!("{prefix}[]");
                for item in items {
                    walk(item, &path, out);
                }
            }
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    walk(value, "", &mut out);
    out
}

/// The event type a shape is filed under: `error` for an error body or
/// in-stream error of any family (an `error` object, or a bare message
/// string as some OpenAI-compatible providers send), else `type`
/// (`anthropic`), `object` (`openai`), or `response` (`gemini` and
/// non-streamed bodies).
#[must_use]
pub fn kind(value: &Value) -> String {
    if value["error"].is_object() || value["error"].is_string() {
        return "error".to_owned();
    }
    value["type"]
        .as_str()
        .or_else(|| value["object"].as_str())
        .unwrap_or("response")
        .to_owned()
}

/// Shapes of a sequence of JSON events, merged per kind.
#[must_use]
pub fn of_events<'a>(
    events: impl IntoIterator<Item = &'a Value>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for event in events {
        out.entry(kind(event)).or_default().extend(paths(event));
    }
    out
}

/// The JSON payloads of server-sent event frames, skipping `[DONE]`.
#[must_use]
pub fn sse_payloads(frames: &[String]) -> Vec<Value> {
    frames
        .iter()
        .flat_map(|frame| frame.lines())
        .filter_map(|line| line.strip_prefix("data: "))
        .filter(|data| *data != "[DONE]")
        .filter_map(|data| serde_json::from_str(data).ok())
        .collect()
}

/// The JSON events in a captured response body: one JSON value (an array
/// of events for Gemini's non-SSE stream, else a single body), or a
/// server-sent event stream. SSE events may span several `data:` lines and
/// use CRLF; `[DONE]` and comments are skipped.
///
/// # Errors
/// The body is neither JSON nor an SSE stream holding a JSON event, or an
/// SSE event's data is not JSON.
pub fn of_capture(body: &str) -> Result<Vec<Value>, String> {
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        return Ok(match value {
            Value::Array(items) => items,
            other => vec![other],
        });
    }
    let mut events = Vec::new();
    let mut data: Vec<&str> = Vec::new();
    let mut flush = |data: &mut Vec<&str>| -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        let joined = data.join("\n");
        data.clear();
        if joined == "[DONE]" {
            return Ok(());
        }
        let value = serde_json::from_str(&joined)
            .map_err(|e| format!("an event's data is not JSON ({e})"))?;
        events.push(value);
        Ok(())
    };
    for line in body.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)) {
        if line.is_empty() {
            flush(&mut data)?;
        } else if let Some(rest) = line.strip_prefix("data:") {
            data.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    flush(&mut data)?;
    if events.is_empty() {
        return Err("no JSON body and no server-sent events".into());
    }
    Ok(events)
}

/// How observed shapes differ from the recorded ones (paths only, never
/// values).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ShapeDiff {
    /// Event kinds observed, in order of name.
    pub kinds: Vec<String>,
    /// Observed kinds the recording does not know.
    pub unknown_kinds: Vec<String>,
    /// Per known kind: paths observed but not recorded. The provider sends
    /// something the mock does not render.
    pub extra: BTreeMap<String, BTreeSet<String>>,
    /// Per known kind: paths recorded but not observed. Informational: the
    /// recording is the union over every scenario, which one run need not
    /// exercise.
    pub missing: BTreeMap<String, BTreeSet<String>>,
}

impl ShapeDiff {
    /// Whether the provider sent anything the recording lacks.
    #[must_use]
    pub fn drifted(&self) -> bool {
        !self.unknown_kinds.is_empty() || !self.extra.is_empty()
    }
}

/// Compare observed shapes with a recording (`shapes/<family>.json`).
#[must_use]
pub fn diff(
    recorded: &BTreeMap<String, BTreeSet<String>>,
    observed: &BTreeMap<String, BTreeSet<String>>,
) -> ShapeDiff {
    let mut out = ShapeDiff {
        kinds: observed.keys().cloned().collect(),
        ..ShapeDiff::default()
    };
    for (kind, paths) in observed {
        let Some(known) = recorded.get(kind) else {
            out.unknown_kinds.push(kind.clone());
            continue;
        };
        let extra: BTreeSet<String> = paths.difference(known).cloned().collect();
        let missing: BTreeSet<String> = known.difference(paths).cloned().collect();
        if !extra.is_empty() {
            out.extra.insert(kind.clone(), extra);
        }
        if !missing.is_empty() {
            out.missing.insert(kind.clone(), missing);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::kind;

    /// #168 re-review: a 2xx body with `"error": "…"` is an error too.
    #[test]
    fn errors_are_found_as_objects_or_strings() {
        assert_eq!(kind(&json!({"error": {"message": "overloaded"}})), "error");
        assert_eq!(kind(&json!({"error": "rate limited"})), "error");
        assert_eq!(
            kind(&json!({"error": null, "object": "chat.completion"})),
            "chat.completion"
        );
        assert_eq!(kind(&json!({"type": "message_stop"})), "message_stop");
        assert_eq!(kind(&json!({"candidates": []})), "response");
    }
}
