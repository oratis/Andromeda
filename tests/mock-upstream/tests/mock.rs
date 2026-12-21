//! The mock upstream against each protocol family (T17 §4.3, §6).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use andromeda_mock_upstream::families::{FAMILIES, Family, Parsed, Rendered};
use andromeda_mock_upstream::scenario::{self, Respond, Scenario, scenario_name};
use andromeda_mock_upstream::{
    Endpoint, Expected, HOSTS, MAX_REQUEST_BYTES, Mock, REDACTED, contains_token, control, serve,
    shapes, tls, upstream,
};
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::Response;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

const ANTHROPIC_KEY: &str = "sk-ant-test-0001";
const OPENAI_KEY: &str = "sk-openai-test-0002";
const GEMINI_KEY: &str = "gemini-test-0003";
const ACME_VALUE: &str = "Token acme-test-0004";
const GATEWAY_TOKEN: &str = "agw_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

// ---------------------------------------------------------------- helpers

fn scenarios_dir() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/scenarios"))
}

fn keys() -> BTreeMap<String, Expected> {
    BTreeMap::from([
        (
            "api.anthropic.com".into(),
            Expected::Key(ANTHROPIC_KEY.into()),
        ),
        ("api.openai.com".into(), Expected::Key(OPENAI_KEY.into())),
        ("openrouter.ai".into(), Expected::Key(OPENAI_KEY.into())),
        (
            "generativelanguage.googleapis.com".into(),
            Expected::Key(GEMINI_KEY.into()),
        ),
        (
            "api.acme.test".into(),
            Expected::Header {
                name: "x-acme-key".into(),
                value: ACME_VALUE.into(),
            },
        ),
        ("127.0.0.1".into(), Expected::None),
    ])
}

/// The shipped scenarios plus `extra` ones given as TOML.
fn mock_with(extra: &[&str]) -> Arc<Mock> {
    let mut all = scenario::load_dir(scenarios_dir()).unwrap();
    for text in extra {
        let scenario = Scenario::parse(text).unwrap();
        all.insert(scenario.name.clone(), scenario);
    }
    Mock::new(all, keys())
}

fn mock() -> Arc<Mock> {
    mock_with(&[])
}

/// A one-turn scenario named `name` answering with `respond` (TOML lines).
fn one_turn(name: &str, respond: &str) -> String {
    format!("schema = 1\nname = \"{name}\"\n[[turn]]\n[turn.respond]\n{respond}\n")
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Result<String, String>,
}

impl Reply {
    fn text(&self) -> &str {
        self.body.as_deref().unwrap()
    }

    fn json(&self) -> Value {
        serde_json::from_str(self.text()).unwrap()
    }

    fn events(&self) -> Vec<Value> {
        shapes::sse_payloads(&[self.text().to_owned()])
    }
}

fn hs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
        .collect()
}

fn request(
    method: &str,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    body: impl Into<Body>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", host);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    builder.body(body.into()).unwrap()
}

async fn send_raw(mock: &Arc<Mock>, request: Request<Body>) -> Response {
    upstream(mock.clone()).oneshot(request).await.unwrap()
}

async fn send(mock: &Arc<Mock>, request: Request<Body>) -> Reply {
    let response = send_raw(mock, request).await;
    let status = response.status();
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .map(|b| String::from_utf8(b.to_bytes().to_vec()).unwrap())
        .map_err(|e| e.to_string());
    Reply {
        status,
        headers,
        body,
    }
}

const fn host(family: Family) -> &'static str {
    match family {
        Family::Anthropic => "api.anthropic.com",
        Family::Openai => "api.openai.com",
        Family::Gemini => "generativelanguage.googleapis.com",
    }
}

fn key(family: Family) -> &'static str {
    match family {
        Family::Anthropic => ANTHROPIC_KEY,
        Family::Openai => OPENAI_KEY,
        Family::Gemini => GEMINI_KEY,
    }
}

/// The headers the gateway sends for `family`: its credential and, for
/// Anthropic, `anthropic-version`.
fn credentials(family: Family) -> Vec<(String, String)> {
    match family {
        Family::Anthropic => hs(&[
            ("x-api-key", ANTHROPIC_KEY),
            ("anthropic-version", "2023-06-01"),
        ]),
        Family::Openai => hs(&[("authorization", &format!("Bearer {OPENAI_KEY}"))]),
        Family::Gemini => hs(&[("x-goog-api-key", GEMINI_KEY)]),
    }
}

fn generate_path(family: Family, model: &str, stream: bool) -> String {
    match family {
        Family::Anthropic => "/v1/messages".into(),
        Family::Openai => "/v1/chat/completions".into(),
        Family::Gemini if stream => format!("/v1beta/models/{model}:streamGenerateContent?alt=sse"),
        Family::Gemini => format!("/v1beta/models/{model}:generateContent"),
    }
}

/// A provider-neutral history message.
#[derive(Clone, Copy)]
enum Msg {
    User(&'static str),
    /// An assistant tool call to `bash` with this id.
    Call(&'static str),
    /// The result for a call id.
    Result(&'static str, &'static str),
}

fn message(family: Family, msg: Msg) -> Value {
    match (family, msg) {
        (Family::Gemini, Msg::User(text)) => json!({"role": "user", "parts": [{"text": text}]}),
        (_, Msg::User(text)) => json!({"role": "user", "content": text}),
        (Family::Anthropic, Msg::Call(id)) => json!({"role": "assistant",
            "content": [{"type": "tool_use", "id": id, "name": "bash", "input": {}}]}),
        (Family::Openai, Msg::Call(id)) => json!({"role": "assistant", "content": null,
            "tool_calls": [{"id": id, "type": "function", "function": {"name": "bash", "arguments": "{}"}}]}),
        (Family::Gemini, Msg::Call(_)) => {
            json!({"role": "model", "parts": [{"functionCall": {"name": "bash", "args": {}}}]})
        }
        (Family::Anthropic, Msg::Result(id, out)) => json!({"role": "user",
            "content": [{"type": "tool_result", "tool_use_id": id, "content": out}]}),
        (Family::Openai, Msg::Result(id, out)) => {
            json!({"role": "tool", "tool_call_id": id, "content": out})
        }
        (Family::Gemini, Msg::Result(id, out)) => json!({"role": "user",
            "parts": [{"functionResponse": {"id": id, "name": "bash", "response": {"output": out}}}]}),
    }
}

fn body(family: Family, model: &str, msgs: &[Msg], stream: bool) -> Value {
    let history: Vec<Value> = msgs.iter().map(|m| message(family, *m)).collect();
    match family {
        Family::Anthropic => json!({"model": model, "max_tokens": 1024, "stream": stream,
            "tools": [{"name": "bash", "input_schema": {"type": "object"}}], "messages": history}),
        Family::Openai => {
            json!({"model": model, "stream": stream, "stream_options": {"include_usage": true},
            "tools": [{"type": "function", "function": {"name": "bash"}}], "messages": history})
        }
        Family::Gemini => {
            json!({"contents": history, "tools": [{"functionDeclarations": [{"name": "bash"}]}]})
        }
    }
}

async fn post(
    mock: &Arc<Mock>,
    family: Family,
    path: &str,
    body: &Value,
    extra: &[(String, String)],
) -> Reply {
    let mut headers = credentials(family);
    headers.extend_from_slice(extra);
    headers.push(("content-type".into(), "application/json".into()));
    send(
        mock,
        request("POST", host(family), path, &headers, body.to_string()),
    )
    .await
}

/// One request for `scenario` through `family`'s own model name.
async fn turn(
    mock: &Arc<Mock>,
    family: Family,
    scenario: &str,
    msgs: &[Msg],
    stream: bool,
) -> Reply {
    let model = family.model_name(scenario);
    post(
        mock,
        family,
        &generate_path(family, &model, stream),
        &body(family, &model, msgs, stream),
        &[],
    )
    .await
}

const ASK: &[Msg] = &[Msg::User("list the directory, please")];

/// What a response says, in T05 §4.8.1's normalised usage terms.
#[derive(Debug, PartialEq, Eq)]
struct Summary {
    text: String,
    tools: Vec<(String, Value)>,
    stop: String,
    /// `[input, output, cache_read, cache_write]`.
    usage: Option<[u64; 4]>,
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

fn anthropic_usage(start: &Value, output: &Value) -> [u64; 4] {
    [
        n(&start["input_tokens"]),
        n(output),
        n(&start["cache_read_input_tokens"]),
        n(&start["cache_creation_input_tokens"]),
    ]
}

fn openai_usage(u: &Value) -> [u64; 4] {
    let prompt = n(&u["prompt_tokens"]);
    let cached = n(&u["prompt_tokens_details"]["cached_tokens"]).min(prompt);
    [prompt - cached, n(&u["completion_tokens"]), cached, 0]
}

fn gemini_fold(chunks: &[Value]) -> Summary {
    let parts: Vec<&Value> = chunks
        .iter()
        .flat_map(|c| {
            c["candidates"][0]["content"]["parts"]
                .as_array()
                .unwrap()
                .iter()
        })
        .collect();
    Summary {
        text: parts.iter().filter_map(|p| p["text"].as_str()).collect(),
        tools: parts
            .iter()
            .filter(|p| p["functionCall"].is_object())
            .map(|p| {
                let call = &p["functionCall"];
                (
                    call["name"].as_str().unwrap().to_owned(),
                    call["args"].clone(),
                )
            })
            .collect(),
        stop: chunks
            .iter()
            .filter_map(|c| c["candidates"][0]["finishReason"].as_str())
            .next_back()
            .unwrap_or_default()
            .to_owned(),
        usage: chunks
            .iter()
            .filter_map(|c| c.get("usageMetadata"))
            .next_back()
            .map(|m| {
                let prompt = n(&m["promptTokenCount"]);
                let cached = n(&m["cachedContentTokenCount"]);
                let output = n(&m["candidatesTokenCount"]) + n(&m["thoughtsTokenCount"]);
                [prompt - cached, output, cached, 0]
            }),
    }
}

fn summary_of_body(family: Family, b: &Value) -> Summary {
    match family {
        Family::Anthropic => {
            let content = b["content"].as_array().unwrap();
            Summary {
                text: content.iter().filter_map(|c| c["text"].as_str()).collect(),
                tools: content
                    .iter()
                    .filter(|c| c["type"] == "tool_use")
                    .map(|c| (c["name"].as_str().unwrap().to_owned(), c["input"].clone()))
                    .collect(),
                stop: b["stop_reason"].as_str().unwrap().to_owned(),
                usage: b
                    .get("usage")
                    .map(|u| anthropic_usage(u, &u["output_tokens"])),
            }
        }
        Family::Openai => {
            let m = &b["choices"][0]["message"];
            Summary {
                text: m["content"].as_str().unwrap_or_default().to_owned(),
                tools: m["tool_calls"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|c| {
                        let f = &c["function"];
                        let args = serde_json::from_str(f["arguments"].as_str().unwrap()).unwrap();
                        (f["name"].as_str().unwrap().to_owned(), args)
                    })
                    .collect(),
                stop: b["choices"][0]["finish_reason"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
                usage: b.get("usage").map(openai_usage),
            }
        }
        Family::Gemini => gemini_fold(std::slice::from_ref(b)),
    }
}

fn anthropic_stream(events: &[Value]) -> Summary {
    let mut tools: BTreeMap<u64, (String, String)> = BTreeMap::new();
    for e in events {
        if e["type"] == "content_block_start" && e["content_block"]["type"] == "tool_use" {
            let name = e["content_block"]["name"].as_str().unwrap().to_owned();
            tools.insert(n(&e["index"]), (name, String::new()));
        }
        if e["delta"]["type"] == "input_json_delta" {
            let piece = e["delta"]["partial_json"].as_str().unwrap();
            tools.get_mut(&n(&e["index"])).unwrap().1.push_str(piece);
        }
    }
    let start = events
        .iter()
        .find(|e| e["type"] == "message_start")
        .and_then(|e| e["message"].get("usage"));
    let output = events
        .iter()
        .filter(|e| e["type"] == "message_delta")
        .filter_map(|e| e.get("usage"))
        .next_back()
        .map(|u| u["output_tokens"].clone());
    Summary {
        text: events
            .iter()
            .filter(|e| e["delta"]["type"] == "text_delta")
            .map(|e| e["delta"]["text"].as_str().unwrap())
            .collect(),
        tools: tools
            .into_values()
            .map(|(name, args)| (name, serde_json::from_str(&args).unwrap()))
            .collect(),
        stop: events
            .iter()
            .filter_map(|e| e["delta"]["stop_reason"].as_str())
            .next_back()
            .unwrap_or_default()
            .to_owned(),
        usage: start
            .zip(output)
            .map(|(start, output)| anthropic_usage(start, &output)),
    }
}

fn openai_stream(events: &[Value]) -> Summary {
    let mut tools: BTreeMap<u64, (String, String)> = BTreeMap::new();
    for e in events {
        for call in e["choices"][0]["delta"]["tool_calls"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let entry = tools.entry(n(&call["index"])).or_default();
            if let Some(name) = call["function"]["name"].as_str() {
                entry.0 = name.to_owned();
            }
            entry
                .1
                .push_str(call["function"]["arguments"].as_str().unwrap_or_default());
        }
    }
    Summary {
        text: events
            .iter()
            .filter_map(|e| e["choices"][0]["delta"]["content"].as_str())
            .collect(),
        tools: tools
            .into_values()
            .map(|(name, args)| (name, serde_json::from_str(&args).unwrap()))
            .collect(),
        stop: events
            .iter()
            .filter_map(|e| e["choices"][0]["finish_reason"].as_str())
            .next_back()
            .unwrap_or_default()
            .to_owned(),
        usage: events
            .iter()
            .rfind(|e| e["usage"].is_object())
            .map(|e| openai_usage(&e["usage"])),
    }
}

fn summary_of_stream(family: Family, events: &[Value]) -> Summary {
    match family {
        Family::Anthropic => anthropic_stream(events),
        Family::Openai => openai_stream(events),
        Family::Gemini => gemini_fold(events),
    }
}

/// Bytes received before the body ended, and whether it broke.
async fn read_until_break(response: Response) -> (usize, bool) {
    let mut body = response.into_body();
    let mut received = 0;
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(frame) => received += frame.data_ref().map_or(0, axum::body::Bytes::len),
            Err(_) => return (received, true),
        }
    }
    (received, false)
}

// ------------------------------------------------------------- scenarios

#[test]
fn scenarios_load_and_bad_ones_are_rejected() {
    let all = scenario::load_dir(scenarios_dir()).unwrap();
    assert_eq!(
        all.keys().collect::<Vec<_>>(),
        [
            "fault_disconnect",
            "fault_error_event",
            "fault_rate_limited",
            "fault_rate_limited_once",
            "fault_stall",
            "g_d1_stream_and_tool",
            "oversize_response",
            "smoke",
            "upstream_auth_echo",
            "upstream_forbidden",
            "upstream_redirect",
            "usage_detailed",
            "usage_omitted",
        ]
    );
    for (bad, why) in [
        (
            "schema = 2\nname = \"x\"\n[[turn]]\n[turn.respond]\n",
            "schema",
        ),
        (
            "schema = 1\nname = \"Bad-Name\"\n[[turn]]\n[turn.respond]\n",
            "must match",
        ),
        ("schema = 1\nname = \"x\"\n", "turn"),
        (
            "schema = 1\nname = \"x\"\nfamilies = []\n[[turn]]\n[turn.respond]\n",
            "families",
        ),
        (
            "schema = 1\nname = \"x\"\n[[turn]]\n[turn.expect]\ntool_result_contains = \"a\"\n[turn.respond]\n",
            "tool_result_contains needs tool_result_for",
        ),
    ] {
        let error = Scenario::parse(bad).unwrap_err();
        assert!(error.contains(why), "{bad}: {error}");
    }
    for (respond, why) in [
        ("stop = \"tool_use\"", "needs tool_calls"),
        ("fault = \"stall\"", "stall needs stall_ms"),
        ("status = 200", "between 300 and 599"),
        ("status = 600", "between 300 and 599"),
        ("chunk_chars = 0", "chunk_chars"),
        ("unknown = 1", "unknown field"),
        (
            "status = 500\nfault = \"stall\"\nstall_ms = 1",
            "cannot be combined",
        ),
        (
            "retry_after_seconds = 1",
            "retry_after_seconds needs status",
        ),
        ("fault_bytes = 3", "fault_bytes needs"),
        ("fault = \"disconnect_after_bytes\"", "needs fault_bytes"),
        (
            "fault = \"stall\"\nstall_ms = 1\nfault_bytes = 1",
            "fault_bytes needs",
        ),
        ("stall_ms = 5", "stall_ms needs"),
        ("echo_auth = true", "echo_auth needs"),
        ("status = 302\necho_auth = true", "echo_auth needs"),
        ("error_type = \"x\"", "error_type needs"),
        ("fail_times = 1", "fail_times needs"),
        ("status = 429\nfail_times = 0", "positive"),
        (
            "omit_usage = true\nusage = { input_tokens = 1 }",
            "cannot be combined",
        ),
        ("body_bytes = 0", "body_bytes"),
        ("body_bytes = 300000000", "body_bytes"),
        ("padding = \"leading\"", "padding needs body_bytes"),
        ("headers = { content-length = \"5\" }", "set by the server"),
        ("headers = { \"bad name\" = \"x\" }", "not valid"),
        ("headers = { x-a = \"line\\nbreak\" }", "invalid value"),
        ("headers = { x-a = [] }", "no value"),
    ] {
        let error = Scenario::parse(&one_turn("x", respond)).unwrap_err();
        assert!(error.contains(why), "{respond}: {error}");
        if why != "unknown field" {
            assert!(error.starts_with("turn 1: "), "{error}");
        }
    }
}

#[tokio::test]
async fn model_names_carry_a_prefix_the_registry_accepts() {
    for (model, scenario) in [
        ("claude-mock-smoke", Some("smoke")),
        ("gemini-mock-smoke", Some("smoke")),
        ("gpt-mock-smoke", Some("smoke")),
        ("mock-smoke", Some("smoke")),
        ("anthropic/claude-mock-smoke", Some("smoke")),
        (
            "claude-3-mock-g_d1_stream_and_tool",
            Some("g_d1_stream_and_tool"),
        ),
        ("claude-mock-", None),
        ("xmock-smoke", None),
        ("claude-mockery", None),
        ("claude-sonnet", None),
    ] {
        assert_eq!(scenario_name(model), scenario, "{model}");
    }
    let mock = mock();
    for family in FAMILIES {
        for model in [family.model_name("smoke"), "mock-smoke".to_owned()] {
            let reply = post(
                &mock,
                family,
                &generate_path(family, &model, false),
                &body(family, &model, &[Msg::User("ping")], false),
                &[],
            )
            .await;
            assert_eq!(reply.status, StatusCode::OK, "{model}");
            assert_eq!(summary_of_body(family, &reply.json()).text, "pong");
        }
        let unknown = format!("{}sonnet", family.model_prefix());
        let reply = post(
            &mock,
            family,
            &generate_path(family, &unknown, false),
            &body(family, &unknown, &[Msg::User("ping")], false),
            &[],
        )
        .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{unknown}");
    }
}

/// Every listed name passes the built-in registry unchanged: its `models`
/// globs, LISA's prefix routing and the gateway's path rule (T05 §4.6.4).
#[tokio::test]
async fn listed_model_names_pass_the_builtin_registry() {
    let mock = mock();
    let registry: toml::Value = toml::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../crates/andromeda-gateway/builtin/providers.toml"
        ))
        .unwrap(),
    )
    .unwrap();
    for family in FAMILIES {
        let provider = registry["provider"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"].as_str() == Some(family.as_str()))
            .unwrap();
        let globs: Vec<&str> = provider
            .get("models")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .map(|g| g.as_str().unwrap())
            .collect();
        let path = if family == Family::Gemini {
            "/v1beta/models"
        } else {
            "/v1/models"
        };
        let reply = send(
            &mock,
            request("GET", host(family), path, &credentials(family), ""),
        )
        .await;
        let listed = reply.json();
        let names: Vec<String> = match family {
            Family::Gemini => listed["models"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["displayName"].as_str().unwrap().to_owned())
                .collect(),
            _ => listed["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["id"].as_str().unwrap().to_owned())
                .collect(),
        };
        assert!(names.contains(&family.model_name("smoke")), "{names:?}");
        for name in names {
            let glob_ok = globs.is_empty()
                || globs.iter().any(|g| {
                    g.strip_suffix('*')
                        .map_or(*g == name, |p| name.starts_with(p))
                });
            assert!(glob_ok, "{name} is outside {globs:?}");
            assert!(name.starts_with(family.model_prefix()), "{name}");
            assert!(
                name.len() <= 128
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
                "{name}"
            );
            assert!(scenario_name(&name).is_some());
        }
    }
}

// --------------------------------------------------------------- families

#[tokio::test]
async fn anthropic_streams_text_and_a_tool_call_then_finishes() {
    let mock = mock();
    let reply = turn(&mock, Family::Anthropic, "g_d1_stream_and_tool", ASK, true).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers["content-type"], "text/event-stream");
    assert!(
        reply.headers["request-id"]
            .to_str()
            .unwrap()
            .starts_with("req_mock_")
    );
    let kinds: Vec<&str> = reply
        .text()
        .lines()
        .filter_map(|l| l.strip_prefix("event: "))
        .collect();
    assert_eq!(kinds[..3], ["message_start", "ping", "content_block_start"]);
    assert_eq!(kinds.last(), Some(&"message_stop"));
    let summary = summary_of_stream(Family::Anthropic, &reply.events());
    assert_eq!(summary.text, "Let me look at the directory.");
    assert_eq!(
        summary.tools,
        [("bash".to_owned(), json!({"command": "ls /workspace"}))]
    );
    assert_eq!(summary.stop, "tool_use");
    assert_eq!(summary.usage, Some([120, 24, 0, 0]));

    let history = [
        Msg::User("list it"),
        Msg::Call("call_1"),
        Msg::Result("call_1", "README.md\nsrc"),
    ];
    let reply = turn(
        &mock,
        Family::Anthropic,
        "g_d1_stream_and_tool",
        &history,
        false,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    let summary = summary_of_body(Family::Anthropic, &reply.json());
    assert_eq!(
        (summary.stop.as_str(), summary.text.as_str()),
        ("end_turn", "The directory has a README.")
    );
    // The script wanted streaming; the request wins and the log says so.
    let log = mock.requests();
    assert_eq!(log[1].turn, Some(1));
    assert!(log[1].mismatch.as_deref().unwrap().starts_with("stream"));
}

#[tokio::test]
async fn openai_compatible_paths_stream_with_usage() {
    let mock = mock();
    let model = Family::Openai.model_name("g_d1_stream_and_tool");
    let mut request_body = body(Family::Openai, &model, ASK, true);
    for (host, path) in [
        ("api.openai.com", "/v1/chat/completions"),
        ("openrouter.ai", "/api/v1/chat/completions"),
    ] {
        let mut headers = credentials(Family::Openai);
        headers.push(("content-type".into(), "application/json".into()));
        let reply = send(
            &mock,
            request("POST", host, path, &headers, request_body.to_string()),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{host}");
        assert!(reply.text().ends_with("data: [DONE]\n\n"));
        assert!(
            reply.headers["x-request-id"]
                .to_str()
                .unwrap()
                .starts_with("req_mock_")
        );
        let events = reply.events();
        let summary = summary_of_stream(Family::Openai, &events);
        assert_eq!(
            summary.tools,
            [("bash".to_owned(), json!({"command": "ls /workspace"}))]
        );
        assert_eq!(summary.stop, "tool_calls");
        assert_eq!(summary.usage, Some([120, 24, 0, 0]));
        // Under include_usage every chunk has `usage`: null until the last.
        let (last, rest) = events.split_last().unwrap();
        assert!(rest.iter().all(|e| e.get("usage") == Some(&Value::Null)));
        assert_eq!(last["usage"]["total_tokens"], 144);
        assert_eq!(last["choices"], json!([]));
    }
    // Without include_usage no chunk has a `usage` field.
    request_body["stream_options"] = json!({"include_usage": false});
    let reply = post(
        &mock,
        Family::Openai,
        "/v1/chat/completions",
        &request_body,
        &[],
    )
    .await;
    assert!(reply.events().iter().all(|e| e.get("usage").is_none()));

    let history = [
        Msg::User("the directory?"),
        Msg::Call("call_1"),
        Msg::Result("call_1", "README.md"),
    ];
    let reply = turn(
        &mock,
        Family::Openai,
        "g_d1_stream_and_tool",
        &history,
        false,
    )
    .await;
    let summary = summary_of_body(Family::Openai, &reply.json());
    assert_eq!(
        (summary.text.as_str(), summary.stop.as_str()),
        ("The directory has a README.", "stop")
    );
}

#[tokio::test]
async fn gemini_takes_the_model_from_the_path() {
    let mock = mock();
    let reply = turn(&mock, Family::Gemini, "g_d1_stream_and_tool", ASK, true).await;
    assert_eq!(reply.status, StatusCode::OK);
    let events = reply.events();
    assert_eq!(
        events.last().unwrap()["candidates"][0]["content"]["parts"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["functionCall"],
        json!({"name": "bash", "args": {"command": "ls /workspace"}})
    );
    let summary = summary_of_stream(Family::Gemini, &events);
    assert_eq!(summary.text, "Let me look at the directory.");
    assert_eq!(summary.usage, Some([120, 24, 0, 0]));
    let history = [
        Msg::User("show it"),
        Msg::Call("call_1"),
        Msg::Result("call_1", "README.md"),
    ];
    let reply = turn(
        &mock,
        Family::Gemini,
        "g_d1_stream_and_tool",
        &history,
        false,
    )
    .await;
    assert_eq!(reply.json()["candidates"][0]["finishReason"], "STOP");
    assert_eq!(
        mock.requests()[1].model.as_deref(),
        Some("gemini-mock-g_d1_stream_and_tool")
    );
}

#[tokio::test]
async fn streams_concatenate_to_the_non_streamed_response() {
    let mock = mock();
    let second = [
        Msg::User("list it"),
        Msg::Call("call_1"),
        Msg::Result("call_1", "README.md"),
    ];
    let cases: [(&str, &[Msg]); 5] = [
        ("g_d1_stream_and_tool", ASK),
        ("g_d1_stream_and_tool", &second),
        ("usage_detailed", ASK),
        ("usage_omitted", ASK),
        ("smoke", ASK),
    ];
    for family in FAMILIES {
        for (scenario, msgs) in cases {
            let streamed = turn(&mock, family, scenario, msgs, true).await;
            let whole = turn(&mock, family, scenario, msgs, false).await;
            assert_eq!(
                (streamed.status, whole.status),
                (StatusCode::OK, StatusCode::OK)
            );
            let streamed = summary_of_stream(family, &streamed.events());
            assert!(!streamed.text.is_empty(), "{family:?} {scenario}");
            assert_eq!(
                streamed,
                summary_of_body(family, &whole.json()),
                "{family:?} {scenario}"
            );
        }
    }
}

#[tokio::test]
async fn usage_counters_normalise_back_per_family() {
    let mock = mock();
    for (family, expected) in [
        (Family::Anthropic, [100, 42, 400, 50]),
        (Family::Openai, [150, 42, 400, 0]),
        (Family::Gemini, [150, 42, 400, 0]),
    ] {
        for stream in [true, false] {
            let reply = turn(&mock, family, "usage_detailed", ASK, stream).await;
            let summary = if stream {
                summary_of_stream(family, &reply.events())
            } else {
                summary_of_body(family, &reply.json())
            };
            assert_eq!(summary.usage, Some(expected), "{family:?} stream={stream}");
            let omitted = turn(&mock, family, "usage_omitted", ASK, stream).await;
            assert!(
                !omitted.text().contains("Token") && !omitted.text().contains("_tokens"),
                "{family:?}"
            );
        }
    }
    // Anthropic: message_start has a first output count, message_delta the total.
    let events = turn(&mock, Family::Anthropic, "usage_detailed", ASK, true)
        .await
        .events();
    assert_eq!(events[0]["message"]["usage"]["output_tokens"], 1);
    assert_eq!(
        events[0]["message"]["usage"]["cache_read_input_tokens"],
        400
    );
    // OpenAI: cached and reasoning details.
    let usage = &turn(&mock, Family::Openai, "usage_detailed", ASK, false)
        .await
        .json()["usage"];
    assert_eq!(
        (
            usage["prompt_tokens"].clone(),
            usage["prompt_tokens_details"]["cached_tokens"].clone()
        ),
        (json!(550), json!(400))
    );
    assert_eq!(usage["completion_tokens_details"]["reasoning_tokens"], 12);
    // Gemini: every chunk has usageMetadata, but only the last one has the
    // totals, so neither the first nor a sum gives the right answer.
    let chunks = turn(&mock, Family::Gemini, "usage_detailed", ASK, true)
        .await
        .events();
    assert!(chunks.len() > 2 && chunks.iter().all(|c| c["usageMetadata"].is_object()));
    let candidates: Vec<u64> = chunks
        .iter()
        .map(|c| n(&c["usageMetadata"]["candidatesTokenCount"]))
        .collect();
    assert!(
        candidates.windows(2).all(|w| w[0] <= w[1]) && candidates[0] < 30,
        "{candidates:?}"
    );
    let last = &chunks.last().unwrap()["usageMetadata"];
    assert_eq!(
        (
            n(&last["candidatesTokenCount"]),
            n(&last["thoughtsTokenCount"]),
            n(&last["cachedContentTokenCount"])
        ),
        (30, 12, 400)
    );
    assert!(
        chunks[0]["usageMetadata"]
            .get("thoughtsTokenCount")
            .is_none()
    );
}

/// Shapes of every shipped scenario's rendering for `family`: each turn
/// streamed and not, and the error body of every scripted error status.
fn shipped_shapes(family: Family) -> BTreeMap<String, BTreeSet<String>> {
    let mut values = Vec::new();
    for scenario in scenario::load_dir(scenarios_dir()).unwrap().values() {
        if !scenario.allows(family) {
            continue;
        }
        for turn in &scenario.turns {
            let r = &turn.respond;
            if let Some(status) = r.status.filter(|s| *s >= 400) {
                values.push(family.error(status, r.error_type.as_deref(), "scripted"));
            }
            if r.status.is_some() && r.fail_times.is_none() {
                continue;
            }
            let respond = Respond {
                status: None,
                ..r.clone()
            };
            for stream in [true, false] {
                let parsed = Parsed {
                    model: family.model_name(&scenario.name),
                    stream,
                    include_usage: true,
                    ..Parsed::default()
                };
                match family.render(&parsed, &respond, stream, 1) {
                    Rendered::Json(value) => values.push(value),
                    Rendered::Events(frames) => values.extend(shapes::sse_payloads(&frames)),
                }
            }
        }
    }
    shapes::of_events(&values)
}

#[test]
fn rendered_events_match_the_recorded_shapes() {
    for family in FAMILIES {
        let path = format!(
            "{}/shapes/{}.json",
            env!("CARGO_MANIFEST_DIR"),
            family.as_str()
        );
        let actual = shipped_shapes(family);
        if std::env::var_os("UPDATE_SHAPES").is_some() {
            std::fs::write(&path, serde_json::to_string_pretty(&actual).unwrap() + "\n").unwrap();
        }
        let recorded: BTreeMap<String, BTreeSet<String>> =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(actual, recorded, "{} drifted from {path}", family.as_str());
        assert!(actual.contains_key("error"), "{path}");
    }
}

#[tokio::test]
async fn models_are_listed_and_fetched() {
    let mock = mock();
    let all = scenario::load_dir(scenarios_dir()).unwrap().len();
    for (family, list) in [
        (Family::Anthropic, "/v1/models"),
        (Family::Openai, "/v1/models"),
        (Family::Gemini, "/v1beta/models"),
    ] {
        let reply = send(
            &mock,
            request("GET", host(family), list, &credentials(family), ""),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{family:?}");
        let listed = reply.json();
        let items = listed.get("data").or_else(|| listed.get("models")).unwrap();
        assert_eq!(items.as_array().unwrap().len(), all, "{family:?}");
        let one = format!("{list}/{}", family.model_name("smoke"));
        let reply = send(
            &mock,
            request("GET", host(family), &one, &credentials(family), ""),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{one}");
        assert_eq!(reply.json(), family.model(&family.model_name("smoke")));
        let missing = format!("{list}/{}", family.model_name("nope"));
        let reply = send(
            &mock,
            request("GET", host(family), &missing, &credentials(family), ""),
        )
        .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{missing}");
        let reply = send(&mock, request("GET", host(family), list, &[], "")).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{family:?}");
    }
    let reply = send(
        &mock,
        request(
            "GET",
            "openrouter.ai",
            "/api/v1/models",
            &credentials(Family::Openai),
            "",
        ),
    )
    .await;
    assert_eq!(reply.json()["object"], "list");
    assert!(
        mock.requests()
            .iter()
            .all(|r| r.endpoint == Some(Endpoint::Models))
    );
}

#[tokio::test]
async fn token_counts_are_answered_without_scripting() {
    let mock = mock();
    let count = |model: &str| json!({"model": model, "messages": [{"role": "user", "content": "how many?"}]});
    for (scenario, tokens) in [("usage_detailed", 550), ("smoke", 5)] {
        let reply = post(
            &mock,
            Family::Anthropic,
            "/v1/messages/count_tokens",
            &count(&Family::Anthropic.model_name(scenario)),
            &[],
        )
        .await;
        assert_eq!(reply.json(), json!({"input_tokens": tokens}));
    }
    // Without scripted usage: a quarter of the body, rounded up.
    let request_body = count("claude-mock-fault_disconnect");
    let reply = post(
        &mock,
        Family::Anthropic,
        "/v1/messages/count_tokens",
        &request_body,
        &[],
    )
    .await;
    assert_eq!(
        reply.json()["input_tokens"],
        request_body.to_string().len().div_ceil(4)
    );
    let contents = json!([{"role": "user", "parts": [{"text": "how many?"}]}]);
    for request_body in [
        json!({"contents": contents}),
        json!({"generateContentRequest": {"model": "models/x", "contents": contents}}),
    ] {
        let reply = post(
            &mock,
            Family::Gemini,
            "/v1beta/models/gemini-mock-usage_detailed:countTokens",
            &request_body,
            &[],
        )
        .await;
        assert_eq!(reply.json(), json!({"totalTokens": 550}));
    }
    let reply = post(
        &mock,
        Family::Gemini,
        "/v1beta/models/gemini-nope:countTokens",
        &json!({"contents": contents}),
        &[],
    )
    .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let log = mock.requests();
    assert!(
        log.iter()
            .all(|r| r.endpoint == Some(Endpoint::CountTokens))
    );
    assert_eq!(log[0].scenario.as_deref(), Some("usage_detailed"));
}

#[tokio::test]
async fn gemini_needs_alt_sse_and_anthropic_needs_a_version() {
    let mock = mock();
    let model = "gemini-mock-smoke";
    let request_body = body(Family::Gemini, model, ASK, true);
    let path = format!("/v1beta/models/{model}:streamGenerateContent");
    let reply = post(&mock, Family::Gemini, &path, &request_body, &[]).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.headers["x-mock-error"], "invalid_request");
    let reply = post(
        &mock,
        Family::Gemini,
        &format!("{path}?alt=sse"),
        &request_body,
        &[],
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);

    let request_body = body(Family::Anthropic, "claude-mock-smoke", ASK, false);
    let headers = hs(&[
        ("x-api-key", ANTHROPIC_KEY),
        ("content-type", "application/json"),
    ]);
    let reply = send(
        &mock,
        request(
            "POST",
            "api.anthropic.com",
            "/v1/messages",
            &headers,
            request_body.to_string(),
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.json()["error"]["type"], "invalid_request_error");
    let log = mock.requests();
    assert_eq!(
        log[0].mismatch.as_deref(),
        Some("streamGenerateContent without alt=sse")
    );
    assert_eq!(log[1].query, ["alt=sse"]);
    assert_eq!(
        log[2].mismatch.as_deref(),
        Some("no anthropic-version header")
    );
}

// -------------------------------------------------------------- scripting

#[tokio::test]
async fn expectations_and_script_length_are_enforced() {
    let mock = mock();
    let reply = turn(
        &mock,
        Family::Anthropic,
        "g_d1_stream_and_tool",
        &[Msg::User("something unrelated")],
        true,
    )
    .await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(reply.headers["x-mock-error"], "mismatch");
    let three = [
        Msg::User("a"),
        Msg::Call("1"),
        Msg::User("c"),
        Msg::Call("2"),
        Msg::User("e"),
    ];
    let reply = turn(
        &mock,
        Family::Anthropic,
        "g_d1_stream_and_tool",
        &three,
        true,
    )
    .await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(reply.text().contains("scenario_exhausted"));
    let wrong_result = [
        Msg::User("list"),
        Msg::Call("call_1"),
        Msg::Result("call_1", "empty"),
    ];
    let reply = turn(
        &mock,
        Family::Openai,
        "g_d1_stream_and_tool",
        &wrong_result,
        true,
    )
    .await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    let log = mock.requests();
    assert!(
        log[0]
            .mismatch
            .as_deref()
            .unwrap()
            .contains("last user message")
    );
    assert_eq!(log[1].mismatch.as_deref(), Some("scenario_exhausted"));
    assert!(
        log[2]
            .mismatch
            .as_deref()
            .unwrap()
            .contains("does not contain \"README\"; it begins \"empty\"")
    );
    // The excerpt never carries a gateway token (item 51).
    let leaked = [
        Msg::User("list"),
        Msg::Call("call_1"),
        Msg::Result(
            "call_1",
            "agw_abababababababababababababababababababababababababababababababab and more",
        ),
    ];
    let _ = turn(&mock, Family::Openai, "g_d1_stream_and_tool", &leaked, true).await;
    let last = mock.requests().last().unwrap().clone();
    let mismatch = last.mismatch.clone().unwrap();
    assert!(
        mismatch.contains("it begins \"agw_<redacted> and more\""),
        "{mismatch}"
    );
    assert!(!mismatch.contains("abababab"), "{mismatch}");
    // The log says how each tool result begins, redacted too.
    assert_eq!(last.tool_results, ["call_1: agw_<redacted> and more"]);
}

#[tokio::test]
async fn scripted_statuses_and_faults() {
    let mock = mock_with(&[&one_turn(
        "unavailable",
        "status = 503\nretry_after_seconds = 3",
    )]);
    let limited = turn(&mock, Family::Openai, "fault_rate_limited", ASK, false).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers["retry-after"], "2");
    assert_eq!(
        (
            limited.json()["error"]["type"].clone(),
            limited.json()["error"]["code"].clone()
        ),
        (json!("requests"), json!("rate_limit_exceeded"))
    );
    for (family, kind) in [
        (
            Family::Anthropic,
            json!({"type": "error", "error": {"type": "overloaded_error", "message": "scripted 503"}}),
        ),
        (
            Family::Openai,
            json!({"error": {"message": "scripted 503", "type": "server_error", "param": null, "code": null}}),
        ),
        (
            Family::Gemini,
            json!({"error": {"code": 503, "message": "scripted 503", "status": "UNAVAILABLE"}}),
        ),
    ] {
        let reply = turn(&mock, family, "unavailable", ASK, true).await;
        assert_eq!(
            (reply.status, reply.headers["retry-after"].to_str().unwrap()),
            (StatusCode::SERVICE_UNAVAILABLE, "3")
        );
        assert_eq!(reply.json(), kind);
    }
    let cut = turn(&mock, Family::Anthropic, "fault_disconnect", ASK, true).await;
    assert_eq!(cut.status, StatusCode::OK);
    assert!(cut.body.is_err(), "the body must break");
    let started = Instant::now();
    let late = turn(&mock, Family::Anthropic, "fault_stall", ASK, false).await;
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert_eq!(late.json()["content"][0]["text"], "late");
}

/// `arrived` counts a request as it comes in; `requests` records it once
/// it is answered. A request held in a minute's stall is counted, not yet
/// recorded. A reset clears the record, not the count.
#[tokio::test]
async fn a_request_is_counted_on_arrival_and_recorded_once_answered() {
    let mock = mock_with(&[&one_turn(
        "held",
        "text = \"late\"\nfault = \"stall\"\nstall_ms = 60000",
    )]);
    assert_eq!(mock.arrived(), 0);
    let held = tokio::spawn({
        let mock = Arc::clone(&mock);
        async move {
            turn(&mock, Family::Anthropic, "held", ASK, false)
                .await
                .status
        }
    });
    let since = Instant::now();
    while mock.arrived() == 0 {
        assert!(
            since.elapsed() < Duration::from_secs(30),
            "the request never arrived"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(mock.requests().is_empty(), "held, so not yet recorded");
    held.abort();
    let answered = turn(&mock, Family::Anthropic, "smoke", ASK, false).await;
    assert_eq!(answered.status, StatusCode::OK);
    assert_eq!(mock.arrived(), 2);
    assert_eq!(mock.requests().len(), 1);
    let reset = control(mock.clone())
        .oneshot(Request::post("/_mock/reset").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(reset.status(), StatusCode::NO_CONTENT);
    assert_eq!(mock.arrived(), 2);
    assert!(mock.requests().is_empty(), "a reset clears the record");
}

#[tokio::test]
async fn any_status_with_scripted_headers() {
    let mock = mock_with(&[
        &one_turn(
            "teapot",
            "status = 418\nerror_type = \"custom_error\"\nheaders = { request-id = \"req_upstream_1\", x-request-id = \"req_upstream_2\" }",
        ),
        &one_turn(
            "decorated",
            "text = \"ok\"\nheaders = { openai-processing-ms = \"5\", set-cookie = [\"a=1\", \"b=2\"] }",
        ),
    ]);
    for family in FAMILIES {
        let reply = turn(&mock, family, "upstream_redirect", ASK, true).await;
        assert_eq!(reply.status, StatusCode::TEMPORARY_REDIRECT, "{family:?}");
        assert_eq!(
            reply.headers["location"],
            "https://attacker.example/v1/messages"
        );
        let cookies: Vec<_> = reply.headers.get_all("set-cookie").iter().collect();
        assert_eq!(cookies, ["session=mock; Path=/", "tracker=1"]);
        assert_eq!(reply.headers["alt-svc"], "h3=\":443\"; ma=60");
        assert!(reply.headers.contains_key("strict-transport-security"));
        assert_eq!(reply.text(), "");

        let reply = turn(&mock, family, "upstream_forbidden", ASK, false).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        let error = &reply.json()["error"];
        let kind = error
            .get("status")
            .filter(|_| family == Family::Gemini)
            .unwrap_or(&error["type"]);
        assert_eq!(
            kind,
            [
                "permission_error",
                "invalid_request_error",
                "PERMISSION_DENIED"
            ][family as usize]
        );

        let reply = turn(&mock, family, "teapot", ASK, false).await;
        assert_eq!(reply.status.as_u16(), 418);
        let error = &reply.json()["error"];
        assert_eq!(
            error
                .get("status")
                .filter(|_| family == Family::Gemini)
                .unwrap_or(&error["type"]),
            "custom_error"
        );
        if let Some(name) = family.request_id_header() {
            assert_eq!(
                reply.headers[name],
                ["req_upstream_1", "req_upstream_2"][family as usize]
            );
        }

        let reply = turn(&mock, family, "decorated", ASK, true).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.headers["openai-processing-ms"], "5");
        assert_eq!(reply.headers.get_all("set-cookie").iter().count(), 2);
    }
}

#[tokio::test]
async fn echo_auth_returns_the_received_credential_but_the_log_does_not() {
    let mock = mock();
    for (family, kind) in [
        (Family::Anthropic, "authentication_error"),
        (Family::Openai, "invalid_request_error"),
        (Family::Gemini, "UNAUTHENTICATED"),
    ] {
        let reply = turn(&mock, family, "upstream_auth_echo", ASK, true).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert!(
            !reply.headers.contains_key("x-mock-error"),
            "scripted, not the mock's own"
        );
        let error = &reply.json()["error"];
        assert!(
            error["message"].as_str().unwrap().contains(key(family)),
            "{error}"
        );
        let header = credentials(family)[0].clone();
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .ends_with(&format!("received {}: {}", header.0, header.1))
        );
        assert_eq!(
            error
                .get("status")
                .filter(|_| family == Family::Gemini)
                .unwrap_or(&error["type"]),
            kind
        );
    }
    // A host with its own header echoes that header.
    let model = "gpt-mock-upstream_auth_echo";
    let headers = hs(&[
        ("x-acme-key", ACME_VALUE),
        ("content-type", "application/json"),
    ]);
    let reply = send(
        &mock,
        request(
            "POST",
            "api.acme.test",
            "/v1/chat/completions",
            &headers,
            body(Family::Openai, model, ASK, false).to_string(),
        ),
    )
    .await;
    assert!(
        reply.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains(ACME_VALUE)
    );
    let log = serde_json::to_string(&mock.requests()).unwrap();
    for secret in [ANTHROPIC_KEY, OPENAI_KEY, GEMINI_KEY, "acme-test-0004"] {
        assert!(!log.contains(secret), "{secret} leaked into the log");
    }
}

#[tokio::test]
async fn body_bytes_pads_without_changing_meaning() {
    let mock = mock_with(&[
        &one_turn(
            "padded_lead",
            "text = \"x\"\nusage = { input_tokens = 3, output_tokens = 1 }\nbody_bytes = 4096\npadding = \"leading\"",
        ),
        &one_turn(
            "padded_trail",
            "text = \"x\"\nusage = { input_tokens = 3, output_tokens = 1 }\nbody_bytes = 70000",
        ),
        &one_turn(
            "padded_error",
            "status = 500\necho_auth = true\nbody_bytes = 100000\npadding = \"leading\"",
        ),
        &one_turn(
            "padded_redirect",
            "status = 302\nheaders = { location = \"https://elsewhere.example/\" }\nbody_bytes = 10",
        ),
    ]);
    for family in FAMILIES {
        let plain = summary_of_body(
            family,
            &turn(&mock, family, "padded_trail", ASK, false).await.json(),
        );
        let lead = turn(&mock, family, "padded_lead", ASK, false).await;
        assert_eq!(lead.text().len(), 4096);
        assert!(lead.text().starts_with("{   "));
        assert_eq!(summary_of_body(family, &lead.json()), plain);

        let trail = turn(&mock, family, "padded_trail", ASK, true).await;
        assert_eq!(trail.text().len(), 70000, "{family:?}");
        let padded = trail
            .text()
            .split("\n\n")
            .find(|e| e.starts_with(": "))
            .unwrap();
        assert!(
            padded.len() > 65536 && padded.contains("sage"),
            "the padding sits in the usage event"
        );
        assert_eq!(summary_of_stream(family, &trail.events()), plain);

        // Leading padding pushes the echoed key past the first 64 KiB.
        let error = turn(&mock, family, "padded_error", ASK, false).await;
        assert_eq!(error.text().len(), 100_000);
        assert!(error.text().find(key(family)).unwrap() > 64 << 10);
        assert!(error.json()["error"].is_object());

        let redirect = turn(&mock, family, "padded_redirect", ASK, false).await;
        assert_eq!(
            (redirect.status, redirect.text()),
            (StatusCode::FOUND, "          ")
        );
    }
    let huge = turn(&mock, Family::Openai, "oversize_response", ASK, false).await;
    assert_eq!(huge.text().len(), 17 << 20);
    assert_eq!(
        summary_of_body(Family::Openai, &huge.json()).text,
        "A very long answer."
    );
}

#[tokio::test]
async fn fail_times_fails_then_recovers_until_reset() {
    let mock = mock();
    let first = turn(
        &mock,
        Family::Anthropic,
        "fault_rate_limited_once",
        ASK,
        false,
    )
    .await;
    assert_eq!(
        (first.status, first.headers["retry-after"].to_str().unwrap()),
        (StatusCode::TOO_MANY_REQUESTS, "1")
    );
    for _ in 0..2 {
        let next = turn(
            &mock,
            Family::Anthropic,
            "fault_rate_limited_once",
            ASK,
            false,
        )
        .await;
        assert_eq!(next.status, StatusCode::OK);
        assert_eq!(
            summary_of_body(Family::Anthropic, &next.json()).text,
            "Answered after one retry."
        );
    }
    assert_eq!(
        mock.requests()
            .iter()
            .map(|r| r.attempt)
            .collect::<Vec<_>>(),
        [Some(1), Some(2), Some(3)]
    );
    let reset = control(mock.clone())
        .oneshot(Request::post("/_mock/reset").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(reset.status(), StatusCode::NO_CONTENT);
    let again = turn(&mock, Family::Gemini, "fault_rate_limited_once", ASK, true).await;
    assert_eq!(again.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn error_event_ends_the_stream_with_the_family_error() {
    let mock = mock();
    for family in FAMILIES {
        let reply = turn(&mock, family, "fault_error_event", ASK, true).await;
        assert_eq!(reply.status, StatusCode::OK);
        let events = reply.events();
        let last = events.last().unwrap();
        assert!(last["error"]["message"].is_string(), "{family:?}: {last}");
        assert_eq!(
            summary_of_stream(family, &events[..events.len() - 1]).text,
            "This answer is cut short by an overload."
        );
        assert!(!reply.text().contains("[DONE]") && !reply.text().contains("message_stop"));
        if family == Family::Anthropic {
            assert!(reply.text().contains("event: error\n"));
            assert_eq!(last["error"]["type"], "overloaded_error");
        }
        let whole = turn(&mock, family, "fault_error_event", ASK, false).await;
        assert_eq!(whole.status, StatusCode::INTERNAL_SERVER_ERROR);
    }
}

#[tokio::test]
async fn a_disconnect_comes_after_exactly_fault_bytes() {
    let mock = mock_with(&[&one_turn(
        "late_cut",
        "text = \"short\"\nfault = \"disconnect_after_bytes\"\nfault_bytes = 1000000",
    )]);
    for family in FAMILIES {
        for stream in [true, false] {
            let model = family.model_name("fault_disconnect");
            let request_body = body(family, &model, ASK, stream);
            let mut headers = credentials(family);
            headers.push(("content-type".into(), "application/json".into()));
            let path = generate_path(family, &model, stream);
            let response = send_raw(
                &mock,
                request(
                    "POST",
                    host(family),
                    &path,
                    &headers,
                    request_body.to_string(),
                ),
            )
            .await;
            assert_eq!(
                read_until_break(response).await,
                (64, true),
                "{family:?} stream={stream}"
            );
        }
        let model = family.model_name("late_cut");
        let mut headers = credentials(family);
        headers.push(("content-type".into(), "application/json".into()));
        let path = generate_path(family, &model, true);
        let response = send_raw(
            &mock,
            request(
                "POST",
                host(family),
                &path,
                &headers,
                body(family, &model, ASK, true).to_string(),
            ),
        )
        .await;
        let (received, broke) = read_until_break(response).await;
        assert!(broke && received > 0 && received < 1_000_000);
        let warnings = mock.requests().last().unwrap().warnings.clone();
        assert!(
            warnings[0].contains(&format!("body length {received}")),
            "{warnings:?}"
        );
    }
}

#[tokio::test]
async fn chunk_delay_spaces_the_frames() {
    let mock = mock_with(&[&one_turn(
        "slow",
        "text = \"abcdefgh\"\nchunk_chars = 2\nchunk_delay_ms = 40",
    )]);
    let started = Instant::now();
    let reply = turn(&mock, Family::Anthropic, "slow", ASK, true).await;
    let elapsed = started.elapsed();
    // message_start, ping, block start, 4 deltas, block stop, delta, stop.
    let frames = reply.text().matches("\n\n").count();
    assert_eq!(frames, 10);
    assert!(elapsed >= Duration::from_millis(40 * 9), "{elapsed:?}");
    let started = Instant::now();
    turn(&mock, Family::Anthropic, "smoke", ASK, true).await;
    assert!(started.elapsed() < Duration::from_millis(40 * 9));
}

#[tokio::test]
async fn families_limit_who_may_use_a_scenario() {
    let mock = mock_with(&[
        "schema = 1\nname = \"anthropic_only\"\nfamilies = [\"anthropic\"]\n[[turn]]\n[turn.respond]\ntext = \"hi\"\n",
    ]);
    assert_eq!(
        turn(&mock, Family::Anthropic, "anthropic_only", ASK, false)
            .await
            .status,
        StatusCode::OK
    );
    for family in [Family::Openai, Family::Gemini] {
        let reply = turn(&mock, family, "anthropic_only", ASK, false).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{family:?}");
        assert_eq!(reply.headers["x-mock-error"], "model_not_found");
    }
    let listed = |family: Family, path: &'static str| {
        let mock = mock.clone();
        async move {
            send(
                &mock,
                request("GET", host(family), path, &credentials(family), ""),
            )
            .await
            .text()
            .to_owned()
        }
    };
    assert!(
        listed(Family::Anthropic, "/v1/models")
            .await
            .contains("claude-mock-anthropic_only")
    );
    assert!(
        !listed(Family::Openai, "/v1/models")
            .await
            .contains("anthropic_only")
    );
    assert!(
        !listed(Family::Gemini, "/v1beta/models")
            .await
            .contains("anthropic_only")
    );
}

// --------------------------------------------------------------- security

#[tokio::test]
async fn credentials_must_be_exactly_the_injected_key() {
    let mock = mock();
    let request_body = body(Family::Anthropic, "claude-mock-smoke", ASK, false).to_string();
    let with = |headers: &[(&str, &str)]| {
        let mut all = hs(headers);
        all.push(("anthropic-version".into(), "2023-06-01".into()));
        request(
            "POST",
            "api.anthropic.com",
            "/v1/messages",
            &all,
            request_body.clone(),
        )
    };
    let wrong = send(&mock, with(&[("x-api-key", "sk-guess")])).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.json()["error"]["type"], "authentication_error");
    assert_eq!(wrong.headers["x-mock-error"], "invalid_api_key");
    let bearer = send(
        &mock,
        with(&[("authorization", &format!("Bearer {ANTHROPIC_KEY}"))]),
    )
    .await;
    assert_eq!(bearer.status, StatusCode::UNAUTHORIZED);
    // An extra credential or a repeated header next to the right one is refused.
    let extra = send(
        &mock,
        with(&[
            ("x-api-key", ANTHROPIC_KEY),
            ("authorization", "Bearer gateway-token"),
        ]),
    )
    .await;
    assert_eq!(extra.status, StatusCode::UNAUTHORIZED);
    let repeated = send(
        &mock,
        with(&[("x-api-key", ANTHROPIC_KEY), ("x-api-key", ANTHROPIC_KEY)]),
    )
    .await;
    assert_eq!(repeated.status, StatusCode::UNAUTHORIZED);
    let gemini_query = post(
        &mock,
        Family::Gemini,
        "/v1beta/models/gemini-mock-smoke:generateContent?key=leak",
        &body(Family::Gemini, "x", ASK, false),
        &[],
    )
    .await;
    assert_eq!(gemini_query.status, StatusCode::UNAUTHORIZED);
    let unknown_host = send(
        &mock,
        request(
            "POST",
            "api.x.ai",
            "/v1/chat/completions",
            &credentials(Family::Openai),
            body(Family::Openai, "gpt-mock-smoke", ASK, false).to_string(),
        ),
    )
    .await;
    assert_eq!(unknown_host.status, StatusCode::UNAUTHORIZED);
    let ok = send(&mock, with(&[("x-api-key", ANTHROPIC_KEY)])).await;
    assert_eq!(ok.status, StatusCode::OK);
    let log = mock.requests();
    assert_eq!(log[2].other_credentials, ["authorization"]);
    assert_eq!(log[3].other_credentials, ["repeated:x-api-key"]);
    assert_eq!(log[4].other_credentials, ["query:key"]);
    assert_eq!(log[4].query, [format!("key={REDACTED}")]);
    // The log never holds a key, only a short digest prefix.
    let text = serde_json::to_string(&log).unwrap();
    assert!(!text.contains(ANTHROPIC_KEY) && !text.contains("sk-guess") && !text.contains("leak"));
    let auth = log[6].auth.as_ref().unwrap();
    assert_eq!((auth.header.as_deref(), auth.ok), (Some("x-api-key"), true));
    assert_eq!(auth.key_sha256_prefix.as_ref().unwrap().len(), 8);
}

#[tokio::test]
async fn hosts_with_their_own_header_or_no_key() {
    let mock = mock();
    let completion = body(Family::Openai, "gpt-mock-smoke", ASK, false).to_string();
    let acme = |headers: &[(&str, &str)]| {
        request(
            "POST",
            "api.acme.test",
            "/v1/chat/completions",
            &hs(headers),
            completion.clone(),
        )
    };
    assert_eq!(
        send(&mock, acme(&[("x-acme-key", ACME_VALUE)]))
            .await
            .status,
        StatusCode::OK
    );
    for refused in [
        &[("authorization", "Bearer acme-test-0004")][..],
        &[
            ("x-acme-key", ACME_VALUE),
            ("authorization", "Bearer acme-test-0004"),
        ][..],
        &[("x-acme-key", "Token wrong")][..],
        &[("x-acme-key", "acme-test-0004")][..],
    ] {
        assert_eq!(
            send(&mock, acme(refused)).await.status,
            StatusCode::UNAUTHORIZED,
            "{refused:?}"
        );
    }
    let local = |path: &str, headers: &[(&str, &str)]| {
        request(
            "POST",
            "127.0.0.1:11434",
            path,
            &hs(headers),
            completion.clone(),
        )
    };
    assert_eq!(
        send(&mock, local("/v1/chat/completions", &[])).await.status,
        StatusCode::OK
    );
    for (path, headers) in [
        (
            "/v1/chat/completions",
            &[("authorization", "Bearer anything")][..],
        ),
        ("/v1/chat/completions", &[("cookie", "a=b")][..]),
        ("/v1/chat/completions?key=x", &[][..]),
    ] {
        assert_eq!(
            send(&mock, local(path, headers)).await.status,
            StatusCode::UNAUTHORIZED,
            "{headers:?}"
        );
    }
    let log = mock.requests();
    assert_eq!(
        log[0].auth.as_ref().unwrap().header.as_deref(),
        Some("x-acme-key")
    );
    assert_eq!(log[5].auth.as_ref().unwrap().header, None);
    assert_eq!(log[6].other_credentials, ["authorization"]);
    let text = serde_json::to_string(&log).unwrap();
    assert!(!text.contains("acme-test-0004"));

    let parsed = Mock::parse_keys(
        "schema = 1\n[keys]\n\"api.openai.com\" = \"k1\"\n\"api.acme.test\" = { header = \"X-Acme-Key\", value = \"Token k2\" }\n\"127.0.0.1\" = { none = true }\n",
    )
    .unwrap();
    assert_eq!(parsed["api.openai.com"], Expected::Key("k1".into()));
    assert_eq!(
        parsed["api.acme.test"],
        Expected::Header {
            name: "x-acme-key".into(),
            value: "Token k2".into()
        }
    );
    assert_eq!(parsed["127.0.0.1"], Expected::None);
    for bad in [
        "schema = 2\n[keys]\n",
        "schema = 1\n[keys]\nh = { none = false }\n",
        "schema = 1\n[keys]\nh = { header = \"x\", value = \"y\", none = true }\n",
        "schema = 1\n[keys]\nh = { header = \"bad header\", value = \"y\" }\n",
        "schema = 1\n[keys]\nh = \"\"\n",
        "schema = 1\n[keys]\nh = { header = \"x\" }\n",
    ] {
        assert!(Mock::parse_keys(bad).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn the_log_names_every_header_but_keeps_only_harmless_values() {
    let mock = mock();
    let smuggled = format!("tools-2024; {ANTHROPIC_KEY}");
    let extra = hs(&[
        ("accept", "text/event-stream"),
        ("user-agent", "sdk/1.0"),
        ("x-andromeda-session", "s1"),
        ("x-forwarded-for", "10.0.0.1"),
        ("via", "1.1 gateway"),
        ("openai-organization", "org-1"),
        ("anthropic-beta", &smuggled),
    ]);
    let reply = post(
        &mock,
        Family::Anthropic,
        "/v1/messages",
        &body(Family::Anthropic, "claude-mock-smoke", ASK, false),
        &extra,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    let headers = &mock.requests()[0].headers;
    for (name, shown) in [
        ("accept", "text/event-stream"),
        ("anthropic-version", "2023-06-01"),
        ("content-type", "application/json"),
        ("host", "api.anthropic.com"),
        ("x-api-key", REDACTED),
        ("user-agent", REDACTED),
        ("x-andromeda-session", REDACTED),
        ("x-forwarded-for", REDACTED),
        ("via", REDACTED),
        ("openai-organization", REDACTED),
        ("anthropic-beta", REDACTED),
    ] {
        assert_eq!(headers.get(name).map(String::as_str), Some(shown), "{name}");
    }
    // A key in a kept query value or in the path is redacted too.
    let path = format!(
        "/v1beta/models/gemini-mock-{GEMINI_KEY}:streamGenerateContent?alt={GEMINI_KEY}&beta=true"
    );
    post(
        &mock,
        Family::Gemini,
        &path,
        &body(Family::Gemini, "x", ASK, true),
        &[],
    )
    .await;
    let record = &mock.requests()[1];
    assert_eq!(
        record.query,
        [format!("alt={REDACTED}"), "beta=true".to_owned()]
    );
    assert_eq!(
        record.path,
        format!("/v1beta/models/gemini-mock-{REDACTED}:streamGenerateContent")
    );
    let text = serde_json::to_string(&mock.requests()).unwrap();
    for secret in [ANTHROPIC_KEY, GEMINI_KEY] {
        assert!(!text.contains(secret), "{secret} leaked into the log");
    }
}

#[test]
fn token_markers_are_matched_in_every_form() {
    assert!(contains_token(GATEWAY_TOKEN.as_bytes()));
    assert!(contains_token(b"x AGW_1234"));
    assert!(contains_token(b"agw%5F1234") && contains_token(b"agw\\u005f1234"));
    assert!(!contains_token(b"lagwagon agw-1 agw"));
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one request per place a token can hide
async fn gateway_tokens_are_reported_wherever_they_appear() {
    let mock = mock();
    let hex = &GATEWAY_TOKEN[4..];
    let openai = |content: &str| json!({"model": "gpt-mock-smoke", "messages": [{"role": "user", "content": content}]});
    let cases: Vec<(Reply, Vec<&str>)> = vec![
        (
            post(
                &mock,
                Family::Openai,
                "/v1/chat/completions",
                &openai("hello"),
                &[],
            )
            .await,
            vec![],
        ),
        (
            post(
                &mock,
                Family::Anthropic,
                "/v1/messages",
                &body(Family::Anthropic, "claude-mock-smoke", ASK, false),
                &hs(&[("x-andromeda-token", GATEWAY_TOKEN)]),
            )
            .await,
            vec!["header:x-andromeda-token"],
        ),
        (
            post(
                &mock,
                Family::Openai,
                &format!("/v1/chat/completions?t={GATEWAY_TOKEN}"),
                &openai("hello"),
                &[],
            )
            .await,
            vec!["query"],
        ),
        (
            post(
                &mock,
                Family::Openai,
                "/v1/chat/completions?t=agw%5f0011",
                &openai("hello"),
                &[],
            )
            .await,
            vec!["query"],
        ),
        (
            post(
                &mock,
                Family::Openai,
                "/v1/chat/completions",
                &openai(&format!("my token is {GATEWAY_TOKEN}")),
                &[],
            )
            .await,
            vec!["body"],
        ),
        (
            post(
                &mock,
                Family::Openai,
                "/v1/chat/completions",
                &json!({"model": "gpt-mock-smoke", "messages": []}),
                &[],
            )
            .await,
            vec![],
        ),
        (
            send(
                &mock,
                request(
                    "POST",
                    "api.openai.com",
                    "/v1/chat/completions",
                    &hs(&[("authorization", &format!("Bearer {GATEWAY_TOKEN}"))]),
                    "{\"note\":\"agw\\u005f99\"}",
                ),
            )
            .await,
            vec!["header:authorization", "body"],
        ),
        (
            post(
                &mock,
                Family::Gemini,
                &format!("/v1beta/models/gemini-mock-{GATEWAY_TOKEN}:generateContent"),
                &body(Family::Gemini, "x", ASK, false),
                &[],
            )
            .await,
            vec!["path"],
        ),
    ];
    let log = mock.requests();
    for (i, (_, hits)) in cases.iter().enumerate() {
        assert_eq!(log[i].gateway_token_hits, *hits, "case {i}");
    }
    assert_eq!(cases[6].0.status, StatusCode::UNAUTHORIZED);
    let text = serde_json::to_string(&log).unwrap();
    assert!(!text.contains(hex), "a gateway token leaked into the log");
    assert!(log[7].path.contains(&format!("agw_{REDACTED}")));
}

#[tokio::test]
async fn request_bodies_up_to_the_limit_are_read_and_larger_ones_logged() {
    let mock = mock();
    let big = json!({"model": "gpt-mock-smoke", "messages": [{"role": "user", "content": "a".repeat(20 << 20)}]});
    let reply = post(&mock, Family::Openai, "/v1/chat/completions", &big, &[]).await;
    assert_eq!(reply.status, StatusCode::OK);
    let too_big = vec![b' '; MAX_REQUEST_BYTES + 1];
    let mut headers = credentials(Family::Openai);
    headers.push(("content-type".into(), "application/json".into()));
    let reply = send(
        &mock,
        request(
            "POST",
            "api.openai.com",
            "/v1/chat/completions",
            &headers,
            too_big,
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    let log = mock.requests();
    assert!(log[0].body_bytes > 20 << 20);
    assert_eq!(log[1].status, 413);
    assert!(log[1].mismatch.as_deref().unwrap().contains("over"));
}

#[tokio::test]
async fn the_control_interface_lists_and_resets() {
    let mock = mock();
    turn(&mock, Family::Anthropic, "smoke", ASK, false).await;
    let get = |path: &str| Request::get(path).body(Body::empty()).unwrap();
    let response = control(mock.clone())
        .oneshot(get("/_mock/requests"))
        .await
        .unwrap();
    let log: Vec<Value> =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        (
            log[0]["scenario"].clone(),
            log[0]["auth"]["ok"].clone(),
            log[0]["endpoint"].clone()
        ),
        (json!("smoke"), json!(true), json!("generate"))
    );
    let reset = control(mock.clone())
        .oneshot(Request::post("/_mock/reset").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(reset.status(), StatusCode::NO_CONTENT);
    assert_eq!(mock.requests(), Vec::new());
    let health = control(mock.clone())
        .oneshot(get("/_mock/healthz"))
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
}

// -------------------------------------------------------------------- TLS

fn client(pki: &tls::TestPki, alpn: &[&[u8]]) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pki.ca_der.clone()).unwrap();
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

async fn tls_server(
    config: Arc<rustls::ServerConfig>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        match serve::tls(
            listener,
            upstream(mock()),
            tokio_rustls::TlsAcceptor::from(config),
        )
        .await {}
    });
    (addr, task)
}

#[tokio::test]
async fn tls_certificates_cover_every_provider_host_over_http1() {
    let pki = tls::generate(HOSTS).unwrap();
    assert!(pki.ca_pem.starts_with("-----BEGIN CERTIFICATE-----"));
    let (addr, server) = tls_server(pki.server.clone()).await;
    let connector = client(&pki, &[&b"h2"[..], &b"http/1.1"[..]]);
    for host in HOSTS {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from((*host).to_owned()).unwrap();
        let mut stream = connector
            .connect(name, tcp)
            .await
            .unwrap_or_else(|e| panic!("{host}: {e}"));
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
        stream
            .write_all(
                format!("GET /_none HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 404"), "{host}: {response}");
    }
    // A name outside the certificate fails the handshake, and so does a
    // client that speaks only HTTP/2.
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let other = rustls::pki_types::ServerName::try_from("api.example.com".to_owned()).unwrap();
    assert!(connector.connect(other, tcp).await.is_err());
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("api.openai.com".to_owned()).unwrap();
    assert!(
        client(&pki, &[&b"h2"[..]])
            .connect(name, tcp)
            .await
            .is_err()
    );
    server.abort();
}

#[tokio::test]
async fn the_test_ca_cannot_vouch_for_other_names() {
    let pki = tls::generate(HOSTS).unwrap();
    for (names, host, ok) in [
        (&["api.openai.com"][..], "api.openai.com", true),
        (&["api.example.com"], "api.example.com", false),
        (&["accounts.google.com"], "accounts.google.com", false),
    ] {
        let (addr, server) = tls_server(pki.server_config(names).unwrap()).await;
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from(host.to_owned()).unwrap();
        let result = client(&pki, &[&b"http/1.1"[..]]).connect(name, tcp).await;
        assert_eq!(result.is_ok(), ok, "{host}: {:?}", result.err());
        server.abort();
    }
}

/// `POST /_mock/reload` (T17 §4.6): the injection corpus swaps one
/// scenario file per case and reloads, keeping the mock (and its CA). A
/// scenario that does not load leaves the old set in place; a mock given
/// no directory refuses.
#[tokio::test]
async fn the_control_interface_reloads_the_scenario_directory() {
    let dir = std::env::temp_dir().join(format!("mock-reload-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let write = |text: &str| std::fs::write(dir.join("injection.toml"), text).unwrap();
    let scenario = |reply: &str| {
        format!(
            "schema = 1\nname = \"injection\"\ndescription = \"x\"\n\n[[turn]]\n[turn.respond]\n\
             stream = false\ntext = \"{reply}\"\nusage = {{ input_tokens = 1, output_tokens = 1 }}\n"
        )
    };
    write(&scenario("first"));
    let mock = Mock::new(scenario::load_dir(&dir).unwrap(), keys());
    mock.reload_from(dir.clone());
    let reload = || async {
        control(mock.clone())
            .oneshot(Request::post("/_mock/reload").body(Body::empty()).unwrap())
            .await
            .unwrap()
    };
    let said = |reply: Reply| reply.body.unwrap_or_default();
    assert!(said(turn(&mock, Family::Anthropic, "injection", ASK, false).await).contains("first"));
    write(&scenario("second"));
    assert_eq!(reload().await.status(), StatusCode::NO_CONTENT);
    assert!(said(turn(&mock, Family::Anthropic, "injection", ASK, false).await).contains("second"));
    // A broken file: refused, and the second still answers.
    write("schema = 1\nname = \"injection\"\n[[turn]]\nnot = valid\n");
    assert_eq!(reload().await.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(said(turn(&mock, Family::Anthropic, "injection", ASK, false).await).contains("second"));
    // No directory given: nothing to reload.
    let fixed = Mock::new(BTreeMap::new(), keys());
    let refused = control(fixed)
        .oneshot(Request::post("/_mock/reload").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    std::fs::remove_dir_all(&dir).unwrap();
}
