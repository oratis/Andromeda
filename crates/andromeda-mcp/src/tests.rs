//! T09-8: what the model reads, locked (T09 §6). The `tools/list` answer
//! is a golden file, byte for byte, and the tools offered are the ones
//! T09 §4.5.1 lists for this milestone.

use std::io::Write;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::{ApiError, Config, ControlApi, Method, serve, tools};

/// A daemon that knows the caller as the harness and nothing else.
struct Harness;

impl ControlApi for Harness {
    fn request(&self, _: Method, path: &str, _: Option<&Value>) -> Result<Value, ApiError> {
        match path {
            "/v2/whoami" => Ok(json!({"principal": "harness", "uid": 950, "listener": "control"})),
            _ => Err(ApiError {
                status: Some(404),
                code: Some("not_found".to_owned()),
                message: format!("no answer for {path}"),
                details: None,
            }),
        }
    }
}

#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The `tools/list` answer line after `initialize` at `protocol`.
fn listed(protocol: &str) -> String {
    let input = format!(
        "{}\n{}\n",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": protocol, "capabilities": {}, "clientInfo": {"name": "lisa", "version": "0.34.0"}}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    );
    let sink = Sink::default();
    let config = Config {
        version: "0.2.0".to_owned(),
        session: None,
        tokens: Vec::new(),
        tools: tools(),
        exec: None,
    };
    let api: Arc<dyn ControlApi> = Arc::new(Harness);
    serve(
        std::io::Cursor::new(input.into_bytes()),
        sink.clone(),
        config,
        &api,
    )
    .unwrap();
    let text = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    text.lines()
        .find(|line| serde_json::from_str::<Value>(line).is_ok_and(|m| m["id"] == 2))
        .unwrap_or_else(|| panic!("no tools/list answer: {text}"))
        .to_owned()
}

/// T09 §6: the whole `tools/list` answer, descriptions and schemas
/// included, is locked; changing a description changes what the model
/// does, so it goes through review. The same for both protocol versions.
#[test]
fn tools_list_is_locked() {
    let line = listed("2025-06-18");
    assert_eq!(listed("2025-03-26"), line);
    let answer: Value = serde_json::from_str(&line).unwrap();
    let mut pretty = serde_json::to_string_pretty(&answer["result"]).unwrap();
    pretty.push('\n');
    crate::golden::assert_golden("tools-list.json", &pretty);
}

/// One row of T09 §4.5.1: name, milestone, read-only.
fn table() -> Vec<(String, String, bool)> {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/v0.2/dev/T09-mcp-server.md"
    ))
    .unwrap();
    let start = doc.find("#### 4.5.1 ").expect("T09 §4.5.1");
    let section = &doc[start..];
    let section = &section[..section[1..]
        .find("\n#### ")
        .map_or(section.len(), |end| end + 1)];
    section
        .lines()
        .filter(|line| line.starts_with("| `andromeda_"))
        .map(|line| {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            // | tool | endpoint | session | milestone | RO | action |
            (
                cells[1].trim_matches('`').to_owned(),
                cells[4].to_owned(),
                cells[5] == "✔",
            )
        })
        .collect()
}

/// T09 §4.5.1 against the tools offered: every M1 tool, in the table's
/// order, with its read-only hint; no M2 tool before T09-6 and T09-7 land.
/// A row added or changed there fails here until the code follows.
#[test]
fn the_tools_are_those_of_the_t09_table() {
    let rows = table();
    assert!(rows.len() >= 17, "{rows:?}");
    let offered: Vec<(String, bool)> = tools()
        .iter()
        .map(|tool| (tool.name.to_owned(), tool.read_only))
        .collect();
    let m1: Vec<(String, bool)> = rows
        .iter()
        .filter(|(_, milestone, _)| milestone == "M1")
        .map(|(name, _, read_only)| (name.clone(), *read_only))
        .collect();
    assert_eq!(offered, m1);
    for (name, milestone, _) in &rows {
        assert!(
            milestone == "M1" || milestone == "M2",
            "{name}: milestone {milestone}"
        );
    }
}

/// Every name is what LISA can prefix (`mcp__andromeda__<name>`, T11
/// §4.6) and every tool says what it does; every schema is closed at each
/// level that names its properties and uses no `$ref` (T09 §4.5.1:
/// "发出的 schema 里展开，不使用 `$ref`").
#[test]
fn every_schema_is_closed_and_self_contained() {
    fn walk(tool: &str, path: &str, schema: &Value) {
        let Some(object) = schema.as_object() else {
            return;
        };
        assert!(!object.contains_key("$ref"), "{tool}{path}: $ref");
        if let Some(properties) = object.get("properties").and_then(Value::as_object) {
            assert_eq!(
                object.get("additionalProperties"),
                Some(&Value::Bool(false)),
                "{tool}{path}: open object"
            );
            for (name, property) in properties {
                walk(tool, &format!("{path}.{name}"), property);
            }
        }
        for key in ["items", "additionalProperties"] {
            if let Some(inner) = object.get(key) {
                walk(tool, &format!("{path}[{key}]"), inner);
            }
        }
        for key in ["oneOf", "anyOf", "allOf"] {
            for (index, inner) in object
                .get(key)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .enumerate()
            {
                walk(tool, &format!("{path}[{key}{index}]"), inner);
            }
        }
    }
    for tool in tools() {
        assert!(
            tool.name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
                && tool.name.starts_with("andromeda_"),
            "{}",
            tool.name
        );
        assert!(!tool.description.is_empty(), "{}", tool.name);
        assert_eq!(tool.input_schema["type"], "object", "{}", tool.name);
        walk(tool.name, "", &tool.input_schema);
    }
}

/// Tools a description names before this server offers them, each with
/// the reason. T09 §4.5.4 gives `andromeda_models_list`'s description
/// verbatim, and it points to `andromeda_change_propose`, which arrives
/// with T09-6 (M2): until then a model that follows it calls an unknown
/// tool. Once the tool is offered the entry must go.
const NAMED_BEFORE_OFFERED: [(&str, &str, &str); 1] = [(
    "andromeda_models_list",
    "andromeda_change_propose",
    "T09 §4.5.4's text; offered with T09-6",
)];

/// A description that names another tool names one this server offers
/// (or one listed in [`NAMED_BEFORE_OFFERED`], which is in T09 §4.5.1):
/// the model would otherwise call a tool that does not exist.
#[test]
fn descriptions_name_only_offered_tools() {
    let offered: Vec<&str> = tools().iter().map(|tool| tool.name).collect();
    let designed: Vec<String> = table().into_iter().map(|(name, _, _)| name).collect();
    let mut used = Vec::new();
    for tool in tools() {
        let mut rest = tool.description;
        while let Some(at) = rest.find("andromeda_") {
            let name: String = rest[at..]
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || *c == '_')
                .collect();
            let excepted = NAMED_BEFORE_OFFERED
                .iter()
                .any(|(by, named, _)| *by == tool.name && *named == name);
            assert!(
                offered.contains(&name.as_str()) || excepted,
                "{} names {name}, which is not offered",
                tool.name
            );
            if excepted {
                assert!(designed.contains(&name), "{name} is not in T09 §4.5.1");
                used.push((tool.name, name.clone()));
            }
            rest = &rest[at + name.len()..];
        }
    }
    for (by, named, why) in NAMED_BEFORE_OFFERED {
        assert!(
            !offered.contains(&named),
            "{named} is offered now: remove it from NAMED_BEFORE_OFFERED ({why})"
        );
        assert!(
            used.iter().any(|(tool, name)| *tool == by && name == named),
            "{by} no longer names {named}: remove the entry ({why})"
        );
    }
}
