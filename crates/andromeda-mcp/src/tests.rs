//! T09-8: what the model reads, locked (T09 §6). The `tools/list` answer
//! is a golden file, byte for byte, and the tools offered are the ones
//! T09 §4.5.1 lists for this milestone.

use std::fmt::Write as _;
use std::io::Write;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::exec::ExecSupport;
use crate::{ApiError, CallContext, Config, ControlApi, Method, Tool, serve, tools};

/// A daemon that knows the caller as `.0` and answers `/v2/posture`.
struct Daemon(&'static str);

impl ControlApi for Daemon {
    fn request_within(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        _: std::time::Duration,
    ) -> Result<Value, ApiError> {
        self.request(method, path, body)
    }

    fn request(&self, _: Method, path: &str, _: Option<&Value>) -> Result<Value, ApiError> {
        match path {
            "/v2/whoami" => Ok(json!({"principal": self.0, "uid": 950, "listener": "control"})),
            "/v2/posture" => Ok(json!({
                "posture": "disposable",
                "boundary": {"kind": "container"},
                "principal_separation": "full",
                "sandbox": {"backend": "linux-landlock", "features": ["landlock", "seccomp"]},
                "egress": "enforced",
                "personal_data_unhidden": false,
                "degraded": [],
            })),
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

impl Sink {
    /// Whether an answer with each of `ids` has been written.
    fn answered(&self, ids: &std::ops::Range<i64>) -> bool {
        let written = String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned();
        ids.clone().all(|id| {
            written
                .lines()
                .any(|line| serde_json::from_str::<Value>(line).is_ok_and(|m| m["id"] == id))
        })
    }
}

/// Input that ends only once every request has been answered: the end of
/// input cancels calls still running (§4.8), so a plain cursor would race
/// them. Gives up after 30 seconds; the missing answer then fails the test.
struct UntilAnswered {
    input: std::io::Cursor<Vec<u8>>,
    sink: Sink,
    ids: std::ops::Range<i64>,
}

impl std::io::Read for UntilAnswered {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.input.read(buf)?;
        if read == 0 {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while !self.sink.answered(&self.ids) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        Ok(read)
    }
}

/// The answer lines to `initialize` at `protocol` and then `requests`
/// (ids from 2), from `serve` as `mcp serve` configures it, with the caller
/// known as `principal`.
fn exchange(principal: &'static str, protocol: &str, requests: &[Value]) -> Vec<String> {
    exchange_with(principal, protocol, requests, Vec::new())
}

/// [`exchange`] with `extra` tools after T09's own, as `mcp serve` adds the
/// generation's.
fn exchange_with(
    principal: &'static str,
    protocol: &str,
    requests: &[Value],
    extra: Vec<Tool>,
) -> Vec<String> {
    let mut answers = answers(principal, protocol, requests, extra);
    answers.remove(0);
    answers
}

/// [`exchange_with`], with the answer to `initialize` first.
fn answers(
    principal: &'static str,
    protocol: &str,
    requests: &[Value],
    extra: Vec<Tool>,
) -> Vec<String> {
    let mut input = format!(
        "{}\n",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": protocol, "capabilities": {}, "clientInfo": {"name": "lisa", "version": "0.34.0"}}}),
    );
    for (id, request) in (2..).zip(requests) {
        let mut request = request.clone();
        request["jsonrpc"] = json!("2.0");
        request["id"] = json!(id);
        let _ = writeln!(input, "{request}");
    }
    let ids = 1..2 + i64::try_from(requests.len()).unwrap();
    let sink = Sink::default();
    // As the CLI's `mcp serve`: every tool, with execution support.
    let config = Config {
        version: "0.2.0".to_owned(),
        session: None,
        tokens: vec!["agw_secret_token_value_000000".to_owned()],
        tools: tools().into_iter().chain(extra).collect(),
        exec: Some(ExecSupport::new(
            |_| Err("not in this test".to_owned()),
            |_, _| None,
        )),
    };
    let api: Arc<dyn ControlApi> = Arc::new(Daemon(principal));
    let input = UntilAnswered {
        input: std::io::Cursor::new(input.into_bytes()),
        sink: sink.clone(),
        ids: ids.clone(),
    };
    serve(std::io::BufReader::new(input), sink.clone(), config, &api).unwrap();
    let text = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    ids.map(|id| {
        text.lines()
            .find(|line| serde_json::from_str::<Value>(line).is_ok_and(|m| m["id"] == id))
            .unwrap_or_else(|| panic!("no answer {id}: {text}"))
            .to_owned()
    })
    .collect()
}

/// The `tools/list` answer line after `initialize` at `protocol`.
fn listed(protocol: &str) -> String {
    exchange("harness", protocol, &[json!({"method": "tools/list"})]).remove(0)
}

/// T09 §6, through the whole server path rather than the handler alone
/// (#258 review): `whoami`, the handler, the last token scan and the
/// JSON-RPC answer. The harness gets its posture; an operator who runs
/// `mcp serve` gets `principal_mismatch` and no tool runs.
#[test]
fn results_through_serve_are_locked() {
    let call =
        json!({"method": "tools/call", "params": {"name": "andromeda_posture", "arguments": {}}});
    let mut rendered = String::new();
    for (principal, case) in [("harness", "ok"), ("operator", "not the harness")] {
        let line = exchange(principal, "2025-06-18", std::slice::from_ref(&call)).remove(0);
        let answer: Value = serde_json::from_str(&line).unwrap();
        rendered.push_str(&crate::golden::result_section(
            &format!("andromeda_posture via serve: {case}"),
            &answer["result"],
        ));
        let _ = write!(
            rendered,
            "structuredContent: {}\n\n",
            answer["result"].get("structuredContent").is_some()
        );
    }
    crate::golden::assert_golden("served-results.txt", &rendered);
}

/// T11 §6, T11-11: what this server answers LISA, for the compat check's
/// stand-in (`integrations/lisa/conformance/upgrade/mcp.mjs` replays it to
/// the pinned LISA's own MCP client): the versions it speaks; its
/// `initialize` answer, which differs between them only in
/// `protocolVersion`; and, at each version, a tool's answer to the harness
/// and the refusal an operator gets. `tools-list.json` is the listing.
#[test]
fn the_handshake_lisa_gets_is_locked() {
    let initialize = |protocol: &str| -> Value {
        let line = answers(
            "harness",
            protocol,
            &[json!({"method": "ping"})],
            Vec::new(),
        )
        .remove(0);
        serde_json::from_str::<Value>(&line).unwrap()["result"].take()
    };
    // A version this server does not speak gets the newest it does.
    let template = initialize("2099-01-01");
    assert_eq!(template["protocolVersion"], crate::PROTOCOL_VERSIONS[0]);
    let mut calls = serde_json::Map::new();
    for version in crate::PROTOCOL_VERSIONS {
        let mut expected = template.clone();
        expected["protocolVersion"] = json!(version);
        assert_eq!(initialize(version), expected, "{version}");
        let call = json!({"method": "tools/call",
                          "params": {"name": "andromeda_posture", "arguments": {}}});
        let results: Vec<Value> = ["harness", "operator"]
            .into_iter()
            .map(|principal| {
                let line = exchange(principal, version, std::slice::from_ref(&call)).remove(0);
                serde_json::from_str::<Value>(&line).unwrap()["result"].take()
            })
            .collect();
        assert_eq!(results[0]["isError"], false);
        assert_eq!(results[1]["isError"], true);
        calls.insert(version.to_owned(), json!(results));
    }
    let golden = json!({
        "about": "What the andromeda MCP server answers LISA (T11 §6, T11-11), from serve as mcp serve configures it: the versions it speaks (newest first; a client asking for another gets the newest), its initialize answer at the newest (the others differ only in protocolVersion), and at each version the answers to tools/call andromeda_posture from the harness (a result) and from an operator (a refusal). The compat check's stand-in replays them to the pinned LISA's MCP client.",
        "protocol_versions": crate::PROTOCOL_VERSIONS,
        "initialize": template,
        "calls": calls,
    });
    let mut pretty = serde_json::to_string_pretty(&golden).unwrap();
    pretty.push('\n');
    crate::golden::assert_golden("lisa-handshake.json", &pretty);
}

/// T09 §4.6: a generation tool is listed after T09's own, with its
/// description and schema and not read-only; a call reaches its handler
/// with the tool's name in the context, so one handler serves them all.
#[test]
fn generation_tools_are_listed_and_called_by_name() {
    fn echo(context: &CallContext<'_>, _: &Value) -> Value {
        json!({"content": [{"type": "text", "text": context.tool}], "isError": false})
    }
    let schema = json!({"type": "object", "properties": {"path": {"type": "string"}}});
    let mut named = crate::exec::harness_tool("summarize_inbox", "[harness tool] x", json!({}));
    named.handler = echo;
    let answers = exchange_with(
        "harness",
        "2025-06-18",
        &[
            json!({"method": "tools/list"}),
            json!({"method": "tools/call", "params": {"name": "summarize_inbox", "arguments": {}}}),
        ],
        vec![
            crate::exec::harness_tool("repo_digest", "[harness tool] a digest", schema.clone()),
            named,
        ],
    );
    let listed: Value = serde_json::from_str(&answers[0]).unwrap();
    let tools = listed["result"]["tools"].as_array().unwrap();
    let digest = &tools[tools.len() - 2];
    assert_eq!(digest["name"], "repo_digest");
    assert_eq!(digest["description"], "[harness tool] a digest");
    assert_eq!(digest["inputSchema"], schema);
    assert_eq!(digest["annotations"]["readOnlyHint"], false);
    assert!(
        tools[..tools.len() - 2]
            .iter()
            .all(|tool| tool["name"].as_str().unwrap().starts_with("andromeda_"))
    );
    let called: Value = serde_json::from_str(&answers[1]).unwrap();
    assert_eq!(called["result"]["content"][0]["text"], "summarize_inbox");
    // The entry as the model reads it, locked (#392 review).
    crate::golden::assert_golden(
        "harness-tool-listed.json",
        &format!("{}\n", serde_json::to_string_pretty(digest).unwrap()),
    );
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

/// T09 §4.5.1 against the tools offered: every M1 and M2 tool (T09-6), in
/// the table's order, with its read-only hint. A row added or changed there
/// fails here until the code follows.
#[test]
fn the_tools_are_those_of_the_t09_table() {
    let rows = table();
    assert!(rows.len() >= 17, "{rows:?}");
    let offered: Vec<(String, bool)> = tools()
        .iter()
        .map(|tool| (tool.name.to_owned(), tool.read_only))
        .collect();
    let listed: Vec<(String, bool)> = rows
        .iter()
        .map(|(name, _, read_only)| (name.clone(), *read_only))
        .collect();
    assert_eq!(offered, listed);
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

/// Every `andromeda_*` name in `text`.
fn named(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("andromeda_") {
        let name: String = rest[at..]
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || *c == '_')
            .collect();
        rest = &rest[at + name.len()..];
        names.push(name);
    }
    names
}

/// What a server offering `offered` tells the model about other tools:
/// each description as `tools/list` renders it, and each hint that can
/// name a tool.
fn references(offered: &[&str]) -> String {
    let mut text = String::new();
    // A server shows the descriptions of the tools it offers only.
    for tool in tools()
        .into_iter()
        .filter(|tool| offered.contains(&tool.name))
    {
        let _ = write!(
            text,
            "=== description {}\n{}\n\n",
            tool.name,
            crate::refer(tool.description, offered)
        );
    }
    for code in [
        "approval_required",
        "too_many_execs",
        "generation_conflict",
        "approval_digest_mismatch",
    ] {
        let error = crate::ToolError::new(code, "m");
        let _ = write!(
            text,
            "=== hint {code}\n{}\n\n",
            crate::result::hint(&error, offered)
        );
    }
    text
}

/// The coordinator's rule (2026-12-06): a description or hint names
/// another tool only if this server offers it. Locked for the M1 set (the
/// tools offered now: nothing of `andromeda_change_*`) and for the M2 set
/// (every tool of T09 §4.5.1).
#[test]
fn references_follow_the_offered_tools() {
    let rows = table();
    // A server offering M1's tools only still renders its texts right.
    let m1: Vec<&str> = rows
        .iter()
        .filter(|(_, milestone, _)| milestone == "M1")
        .map(|(name, _, _)| name.as_str())
        .collect();
    let m2: Vec<&str> = rows.iter().map(|(name, _, _)| name.as_str()).collect();
    for (offered, golden) in [(&m1, "references.m1.txt"), (&m2, "references.m2.txt")] {
        let text = references(offered);
        for name in named(&text) {
            assert!(offered.contains(&name.as_str()), "{golden}: {name}");
        }
        crate::golden::assert_golden(golden, &text);
    }
    assert!(!references(&m1).contains("andromeda_change_"));
    assert!(references(&m2).contains("andromeda_change_propose"));
}

/// The rule holds for everything the model reads: the `tools/list` answer
/// and every result text the goldens lock (M2: the change tools are
/// offered, T09-6).
#[test]
fn texts_name_only_offered_tools() {
    let offered: Vec<&str> = tools().iter().map(|tool| tool.name).collect();
    let golden = concat!(env!("CARGO_MANIFEST_DIR"), "/golden/");
    for file in ["tools-list.json", "query-results.txt", "exec-results.txt"] {
        let text = std::fs::read_to_string(format!("{golden}{file}")).unwrap();
        for name in named(&text) {
            assert!(offered.contains(&name.as_str()), "{file} names {name}");
        }
    }
    assert!(listed("2025-06-18").contains("andromeda_change_propose"));
}

#[test]
fn references_render_only_offered_tools() {
    let text = "a{andromeda_x| names x}b{andromeda_y|y|no y}c{not_a_tool|kept}{andromeda_z}d{";
    assert_eq!(
        crate::refer(text, &["andromeda_x"]),
        "a names xbno yc{not_a_tool|kept}{andromeda_z}d{"
    );
    assert_eq!(
        crate::refer(text, &["andromeda_y"]),
        "abyc{not_a_tool|kept}{andromeda_z}d{"
    );
}

/// Each description T09 §4.5 gives (`- 描述：` and its quoted text) for the
/// tools offered: the text `tools/list` shows now. Where T09 adds a
/// sentence when an M2 tool is offered ("提供 `X`（M2）时，在 `A` 之后加一句
/// `S`"), the description rendered with `X` offered too has `S` after `A`.
/// A description changed on either side fails here (#258 review).
#[test]
fn descriptions_are_those_of_t09() {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/v0.2/dev/T09-mcp-server.md"
    ))
    .unwrap();
    let quoted = |text: &str, after: &str| -> Option<(String, usize)> {
        let start = text.find(after)? + after.len();
        let end = start + text[start..].find('`')?;
        Some((text[start..end].to_owned(), end + 1))
    };
    let offered: Vec<&str> = tools().iter().map(|tool| tool.name).collect();
    let mut checked = 0;
    for tool in tools() {
        let heading = format!("\n**`{}`**\n- 描述：`", tool.name);
        let at = doc
            .find(&heading)
            .unwrap_or_else(|| panic!("T09 has no description for {}", tool.name));
        let line = doc[at + 1..].lines().nth(1).unwrap();
        let (described, end) = quoted(line, "- 描述：`").unwrap();
        let rest = &line[end..];
        // Where T09 adds a sentence when an M2 tool is offered, the text
        // shown has it exactly when that tool is offered; without the tool
        // it is T09's text as given.
        let mut expected = described.clone();
        if let Some((with, _)) = quoted(rest, "提供 `") {
            let (anchor, _) = quoted(rest, "时，在 `").unwrap();
            let (sentence, _) = quoted(rest, "之后加一句 `").unwrap();
            let with_sentence = described.replacen(&anchor, &format!("{anchor} {sentence}"), 1);
            let without: Vec<&str> = offered
                .iter()
                .copied()
                .filter(|name| *name != with)
                .collect();
            assert_eq!(
                crate::refer(tool.description, &without),
                described,
                "{} without {with} offered",
                tool.name
            );
            if offered.contains(&with.as_str()) {
                expected = with_sentence;
            }
        }
        assert_eq!(
            crate::refer(tool.description, &offered),
            expected,
            "{}: T09 and the code differ",
            tool.name
        );
        checked += 1;
    }
    assert_eq!(checked, offered.len());
}

/// The execution tools' texts name one another without `refer` (the
/// descriptions, "continue with `andromeda_exec_wait`", "call
/// `andromeda_exec` again"): that holds because the three are offered together or not at
/// all, join at the same milestone, and name no tool outside themselves.
#[test]
fn the_exec_tools_are_offered_together() {
    let exec: Vec<&str> = crate::exec::tools().iter().map(|tool| tool.name).collect();
    assert_eq!(
        exec,
        [
            "andromeda_exec",
            "andromeda_exec_wait",
            "andromeda_exec_signal"
        ]
    );
    let offered: Vec<&str> = tools().iter().map(|tool| tool.name).collect();
    let present = exec.iter().filter(|name| offered.contains(name)).count();
    assert!(present == 0 || present == exec.len(), "{offered:?}");
    let milestones: Vec<String> = table()
        .into_iter()
        .filter(|(name, _, _)| exec.contains(&name.as_str()))
        .map(|(_, milestone, _)| milestone)
        .collect();
    assert_eq!(milestones.len(), exec.len());
    assert!(
        milestones
            .iter()
            .all(|milestone| *milestone == milestones[0])
    );
    let every: Vec<String> = table().into_iter().map(|(name, _, _)| name).collect();
    for name in named(include_str!("exec/mod.rs")) {
        assert!(
            !every.contains(&name) || exec.contains(&name.as_str()),
            "exec/mod.rs names {name}"
        );
    }
}
