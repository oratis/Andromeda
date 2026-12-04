//! The mock upstream against each protocol family (T17 §4.3, §6).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use andromeda_mock_upstream::families::Family;
use andromeda_mock_upstream::scenario::{self, Scenario};
use andromeda_mock_upstream::{HOSTS, Mock, control, serve, shapes, tls, upstream};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

const ANTHROPIC_KEY: &str = "sk-ant-test-0001";
const OPENAI_KEY: &str = "sk-openai-test-0002";
const GEMINI_KEY: &str = "gemini-test-0003";

fn scenarios_dir() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/scenarios"))
}

fn mock() -> Arc<Mock> {
    let keys = BTreeMap::from([
        ("api.anthropic.com".to_owned(), ANTHROPIC_KEY.to_owned()),
        ("api.openai.com".to_owned(), OPENAI_KEY.to_owned()),
        ("openrouter.ai".to_owned(), OPENAI_KEY.to_owned()),
        (
            "generativelanguage.googleapis.com".to_owned(),
            GEMINI_KEY.to_owned(),
        ),
    ]);
    Mock::new(scenario::load_dir(scenarios_dir()).unwrap(), keys)
}

struct Reply {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: Result<String, String>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(self.body.as_ref().unwrap()).unwrap()
    }

    fn events(&self) -> Vec<Value> {
        shapes::sse_payloads(&[self.body.clone().unwrap()])
    }
}

async fn call(mock: &Arc<Mock>, host: &str, path: &str, auth: (&str, &str), body: &Value) -> Reply {
    let request = Request::post(path)
        .header("host", host)
        .header("content-type", "application/json")
        .header(auth.0, auth.1)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = upstream(mock.clone()).oneshot(request).await.unwrap();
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

fn anthropic(messages: &Value, stream: bool) -> Value {
    json!({"model": "mock-g_d1_stream_and_tool", "max_tokens": 1024, "stream": stream,
           "tools": [{"name": "bash", "input_schema": {"type": "object"}}], "messages": messages})
}

fn first_turn_anthropic() -> Value {
    json!([{"role": "user", "content": "List the directory, please"}])
}

#[tokio::test]
async fn scenarios_load_and_bad_ones_are_rejected() {
    let all = scenario::load_dir(scenarios_dir()).unwrap();
    assert_eq!(
        all.keys().collect::<Vec<_>>(),
        [
            "fault_disconnect",
            "fault_rate_limited",
            "fault_stall",
            "g_d1_stream_and_tool",
            "smoke"
        ]
    );
    for bad in [
        "schema = 2\nname = \"x\"\n[[turn]]\n[turn.respond]\n",
        "schema = 1\nname = \"Bad-Name\"\n[[turn]]\n[turn.respond]\n",
        "schema = 1\nname = \"x\"\n",
        "schema = 1\nname = \"x\"\n[[turn]]\n[turn.respond]\nstop = \"tool_use\"\n",
        "schema = 1\nname = \"x\"\n[[turn]]\n[turn.respond]\nfault = \"stall\"\n",
        "schema = 1\nname = \"x\"\n[[turn]]\n[turn.respond]\nstatus = 418\n",
        "schema = 1\nname = \"x\"\n[[turn]]\n[turn.respond]\nchunk_chars = 0\n",
        "schema = 1\nname = \"x\"\n[[turn]]\n[turn.respond]\nunknown = 1\n",
    ] {
        assert!(Scenario::parse(bad).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn anthropic_streams_text_and_a_tool_call_then_finishes() {
    let mock = mock();
    let reply = call(
        &mock,
        "api.anthropic.com",
        "/v1/messages",
        ("x-api-key", ANTHROPIC_KEY),
        &anthropic(&first_turn_anthropic(), true),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers["content-type"], "text/event-stream");
    let body = reply.body.clone().unwrap();
    let kinds: Vec<&str> = body
        .lines()
        .filter_map(|l| l.strip_prefix("event: "))
        .collect();
    assert_eq!(kinds.first(), Some(&"message_start"));
    assert_eq!(kinds.last(), Some(&"message_stop"));
    let events = reply.events();
    let text: String = events
        .iter()
        .filter(|e| e["delta"]["type"] == "text_delta")
        .map(|e| e["delta"]["text"].as_str().unwrap())
        .collect();
    assert_eq!(text, "Let me look at the directory.");
    let input: String = events
        .iter()
        .filter(|e| e["delta"]["type"] == "input_json_delta")
        .map(|e| e["delta"]["partial_json"].as_str().unwrap())
        .collect();
    assert_eq!(
        serde_json::from_str::<Value>(&input).unwrap(),
        json!({"command": "ls /workspace"})
    );
    let delta = events
        .iter()
        .find(|e| e["type"] == "message_delta")
        .unwrap();
    assert_eq!(
        (
            delta["delta"]["stop_reason"].clone(),
            delta["usage"]["output_tokens"].clone()
        ),
        (json!("tool_use"), json!(24))
    );

    let history = json!([
        {"role": "user", "content": "List the directory, please"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "call_1", "name": "bash", "input": {}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "call_1", "content": "README.md\nsrc"}]}
    ]);
    let reply = call(
        &mock,
        "api.anthropic.com",
        "/v1/messages",
        ("x-api-key", ANTHROPIC_KEY),
        &anthropic(&history, false),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    let message = reply.json();
    assert_eq!(
        (
            message["stop_reason"].clone(),
            message["content"][0]["text"].clone()
        ),
        (json!("end_turn"), json!("The directory has a README."))
    );
    // The script wanted streaming; the request wins and the log says so.
    let log = mock.requests();
    assert_eq!(log[1].turn, Some(1));
    assert!(log[1].mismatch.as_deref().unwrap().starts_with("stream"));
}

#[tokio::test]
async fn openai_compatible_paths_stream_with_usage() {
    let mock = mock();
    let body = json!({"model": "mock-g_d1_stream_and_tool", "stream": true, "stream_options": {"include_usage": true},
                      "tools": [{"type": "function", "function": {"name": "bash"}}],
                      "messages": [{"role": "system", "content": "be brief"}, {"role": "user", "content": "the directory?"}]});
    for (host, path) in [
        ("api.openai.com", "/v1/chat/completions"),
        ("openrouter.ai", "/api/v1/chat/completions"),
    ] {
        let reply = call(
            &mock,
            host,
            path,
            ("authorization", &format!("Bearer {OPENAI_KEY}")),
            &body,
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{host}");
        assert!(reply.body.as_ref().unwrap().ends_with("data: [DONE]\n\n"));
        let events = reply.events();
        let args: String = events
            .iter()
            .filter_map(|e| {
                e["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"].as_str()
            })
            .collect();
        assert_eq!(
            serde_json::from_str::<Value>(&args).unwrap(),
            json!({"command": "ls /workspace"})
        );
        assert!(
            events
                .iter()
                .any(|e| e["choices"][0]["finish_reason"] == "tool_calls")
        );
        assert_eq!(events.last().unwrap()["usage"]["total_tokens"], 144);
    }
    let history = json!({"model": "mock-g_d1_stream_and_tool", "stream": false, "messages": [
        {"role": "user", "content": "the directory?"},
        {"role": "assistant", "content": null, "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "bash", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "call_1", "content": "README.md"}]});
    let reply = call(
        &mock,
        "api.openai.com",
        "/v1/chat/completions",
        ("authorization", &format!("Bearer {OPENAI_KEY}")),
        &history,
    )
    .await;
    let completion = reply.json();
    assert_eq!(
        completion["choices"][0]["message"]["content"],
        "The directory has a README."
    );
    assert_eq!(completion["choices"][0]["finish_reason"], "stop");
}

#[tokio::test]
async fn gemini_takes_the_model_from_the_path() {
    let mock = mock();
    let body = json!({"contents": [{"role": "user", "parts": [{"text": "show the directory"}]}],
                      "tools": [{"functionDeclarations": [{"name": "bash"}]}]});
    let reply = call(
        &mock,
        "generativelanguage.googleapis.com",
        "/v1beta/models/mock-g_d1_stream_and_tool:streamGenerateContent?alt=sse",
        ("x-goog-api-key", GEMINI_KEY),
        &body,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    let events = reply.events();
    let last = events.last().unwrap();
    assert_eq!(
        last["candidates"][0]["content"]["parts"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["functionCall"],
        json!({"name": "bash", "args": {"command": "ls /workspace"}})
    );
    assert_eq!(last["usageMetadata"]["totalTokenCount"], 144);
    let history = json!({"contents": [
        {"role": "user", "parts": [{"text": "show the directory"}]},
        {"role": "model", "parts": [{"functionCall": {"name": "bash", "args": {}}}]},
        {"role": "user", "parts": [{"functionResponse": {"id": "call_1", "name": "bash", "response": {"output": "README.md"}}}]}]});
    let reply = call(
        &mock,
        "generativelanguage.googleapis.com",
        "/v1beta/models/mock-g_d1_stream_and_tool:generateContent",
        ("x-goog-api-key", GEMINI_KEY),
        &history,
    )
    .await;
    assert_eq!(reply.json()["candidates"][0]["finishReason"], "STOP");
}

#[tokio::test]
async fn credentials_must_be_exactly_the_injected_key() {
    let mock = mock();
    let body = anthropic(&first_turn_anthropic(), false);
    let wrong = call(
        &mock,
        "api.anthropic.com",
        "/v1/messages",
        ("x-api-key", "sk-guess"),
        &body,
    )
    .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.json()["error"]["type"], "authentication_error");
    let bearer = call(
        &mock,
        "api.anthropic.com",
        "/v1/messages",
        ("authorization", &format!("Bearer {ANTHROPIC_KEY}")),
        &body,
    )
    .await;
    assert_eq!(bearer.status, StatusCode::UNAUTHORIZED);
    // An extra credential next to the right one is also refused.
    let request = Request::post("/v1/messages")
        .header("host", "api.anthropic.com")
        .header("x-api-key", ANTHROPIC_KEY)
        .header("authorization", "Bearer gateway-token")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = upstream(mock.clone()).oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let gemini_query = call(
        &mock,
        "generativelanguage.googleapis.com",
        "/v1beta/models/mock-smoke:generateContent?key=leak",
        ("x-goog-api-key", GEMINI_KEY),
        &json!({"contents": [{"role": "user", "parts": [{"text": "x"}]}]}),
    )
    .await;
    assert_eq!(gemini_query.status, StatusCode::UNAUTHORIZED);
    let log = mock.requests();
    assert_eq!(log[2].other_credentials, ["authorization"]);
    assert_eq!(log[3].other_credentials, ["query:key"]);
    // The log never holds a key, only a short digest prefix.
    let text = serde_json::to_string(&log).unwrap();
    assert!(!text.contains(ANTHROPIC_KEY) && !text.contains("sk-guess"));
    assert_eq!(
        log[0]
            .auth
            .as_ref()
            .unwrap()
            .key_sha256_prefix
            .as_ref()
            .unwrap()
            .len(),
        8
    );
}

#[tokio::test]
async fn expectations_and_script_length_are_enforced() {
    let mock = mock();
    let wrong = json!([{"role": "user", "content": "something unrelated"}]);
    let reply = call(
        &mock,
        "api.anthropic.com",
        "/v1/messages",
        ("x-api-key", ANTHROPIC_KEY),
        &anthropic(&wrong, true),
    )
    .await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    let three = json!([{"role": "user", "content": "a"}, {"role": "assistant", "content": "b"},
                       {"role": "user", "content": "c"}, {"role": "assistant", "content": "d"}, {"role": "user", "content": "e"}]);
    let reply = call(
        &mock,
        "api.anthropic.com",
        "/v1/messages",
        ("x-api-key", ANTHROPIC_KEY),
        &anthropic(&three, true),
    )
    .await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(reply.body.unwrap().contains("scenario_exhausted"));
    let unknown = json!({"model": "claude-real", "messages": [{"role": "user", "content": "x"}]});
    let reply = call(
        &mock,
        "api.anthropic.com",
        "/v1/messages",
        ("x-api-key", ANTHROPIC_KEY),
        &unknown,
    )
    .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let log = mock.requests();
    assert!(
        log[0]
            .mismatch
            .as_deref()
            .unwrap()
            .contains("last user message")
    );
    assert_eq!(log[1].mismatch.as_deref(), Some("scenario_exhausted"));
}

#[tokio::test]
async fn faults_are_injected() {
    let mock = mock();
    let body = |model: &str, stream: bool| json!({"model": model, "stream": stream, "messages": [{"role": "user", "content": "x"}]});
    let limited = call(
        &mock,
        "api.openai.com",
        "/v1/chat/completions",
        ("authorization", &format!("Bearer {OPENAI_KEY}")),
        &body("mock-fault_rate_limited", false),
    )
    .await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.headers["retry-after"], "2");
    assert!(limited.json()["error"]["message"].is_string());
    let cut = call(
        &mock,
        "api.anthropic.com",
        "/v1/messages",
        ("x-api-key", ANTHROPIC_KEY),
        &body("mock-fault_disconnect", true),
    )
    .await;
    assert_eq!(cut.status, StatusCode::OK);
    assert!(cut.body.is_err(), "the body must break");
    let started = std::time::Instant::now();
    let late = call(
        &mock,
        "api.anthropic.com",
        "/v1/messages",
        ("x-api-key", ANTHROPIC_KEY),
        &body("mock-fault_stall", false),
    )
    .await;
    assert!(started.elapsed() >= std::time::Duration::from_millis(300));
    assert_eq!(late.json()["content"][0]["text"], "late");
}

#[tokio::test]
async fn the_control_interface_lists_and_resets() {
    let mock = mock();
    call(
        &mock,
        "api.anthropic.com",
        "/v1/messages",
        ("x-api-key", ANTHROPIC_KEY),
        &json!({"model": "mock-smoke", "messages": [{"role": "user", "content": "ping"}]}),
    )
    .await;
    let get = |path: &str| Request::get(path).body(Body::empty()).unwrap();
    let response = control(mock.clone())
        .oneshot(get("/_mock/requests"))
        .await
        .unwrap();
    let log: Vec<Value> =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        (log[0]["scenario"].clone(), log[0]["auth"]["ok"].clone()),
        (json!("smoke"), json!(true))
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

/// Every event and body shape the renderers produce, per family.
async fn rendered_shapes(family: Family) -> BTreeMap<String, BTreeSet<String>> {
    let mock = mock();
    let mut values = Vec::new();
    for stream in [true, false] {
        let reply = match family {
            Family::Anthropic => call(&mock, "api.anthropic.com", "/v1/messages", ("x-api-key", ANTHROPIC_KEY), &anthropic(&first_turn_anthropic(), stream)).await,
            Family::Openai => call(&mock, "api.openai.com", "/v1/chat/completions", ("authorization", &format!("Bearer {OPENAI_KEY}")),
                &json!({"model": "mock-g_d1_stream_and_tool", "stream": stream, "stream_options": {"include_usage": true},
                        "tools": [{"type": "function", "function": {"name": "bash"}}], "messages": [{"role": "user", "content": "the directory"}]})).await,
            Family::Gemini => {
                let verb = if stream { "streamGenerateContent?alt=sse" } else { "generateContent" };
                call(&mock, "generativelanguage.googleapis.com", &format!("/v1beta/models/mock-g_d1_stream_and_tool:{verb}"), ("x-goog-api-key", GEMINI_KEY),
                    &json!({"contents": [{"role": "user", "parts": [{"text": "the directory"}]}], "tools": [{"functionDeclarations": [{"name": "bash"}]}]})).await
            }
        };
        if stream {
            values.extend(reply.events());
        } else {
            values.push(reply.json());
        }
    }
    shapes::of_events(&values)
}

#[tokio::test]
async fn rendered_events_match_the_recorded_shapes() {
    for family in [Family::Anthropic, Family::Openai, Family::Gemini] {
        let path = format!(
            "{}/shapes/{}.json",
            env!("CARGO_MANIFEST_DIR"),
            family.as_str()
        );
        let actual = rendered_shapes(family).await;
        if std::env::var_os("UPDATE_SHAPES").is_some() {
            std::fs::write(&path, serde_json::to_string_pretty(&actual).unwrap() + "\n").unwrap();
        }
        let recorded: BTreeMap<String, BTreeSet<String>> =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(actual, recorded, "{} drifted from {path}", family.as_str());
    }
}

#[tokio::test]
async fn tls_certificates_cover_every_provider_host() {
    let pki = tls::generate(HOSTS).unwrap();
    assert!(pki.ca_pem.starts_with("-----BEGIN CERTIFICATE-----"));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(serve::tls(
        listener,
        upstream(mock()),
        tokio_rustls::TlsAcceptor::from(pki.server.clone()),
    ));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pki.ca_der.clone()).unwrap();
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    for host in HOSTS {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from((*host).to_owned()).unwrap();
        let mut stream = connector
            .connect(name, tcp)
            .await
            .unwrap_or_else(|e| panic!("{host}: {e}"));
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
    // A name outside the certificate fails the handshake.
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let other = rustls::pki_types::ServerName::try_from("api.example.com".to_owned()).unwrap();
    assert!(connector.connect(other, tcp).await.is_err());
    server.abort();
}
