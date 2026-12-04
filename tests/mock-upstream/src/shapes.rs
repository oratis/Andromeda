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
/// in-stream error of any family, else `type` (`anthropic`), `object`
/// (`openai`), or `response` (`gemini` and non-streamed bodies).
#[must_use]
pub fn kind(value: &Value) -> String {
    if value["error"].is_object() {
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
