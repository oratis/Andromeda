//! T05-15 in the gateway crate: the acceptance gates G-D1, G-D2 and G-D3
//! (T05 §6, T17 §4.11) against the scripted providers, through the real
//! listener, `Metering`, `Upstream` and TLS.
//!
//! The registry is the shipped `builtin/providers.toml`, changed only where
//! the loopback mock forces it: each `base_url` gets the mock's port, and
//! each provider the `local` network class (a public provider may not
//! resolve to loopback). Families, paths and auth templates are as shipped.
//! The image-level gates (T17-8) add LISA's own SDKs and the file-system
//! search; these run on every `cargo test`.

use std::fmt::Write as _;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::{Principal, SecretName};
use andromeda_gateway::audit::{AuditEntry, AuditFuture, AuditPipe, GatewayAudit};
use andromeda_gateway::meter::{
    Budgets, LedgerFuture, LedgerKey, Metering, ModelUsageRecord, UsageLedger,
};
use andromeda_gateway::proxy::{Forward, Gateway, GatewayParts, PeerUid};
use andromeda_gateway::registry::compile_models;
use andromeda_gateway::upstream::{Client, Resolve, Roots, StopSwitch, TappedForward, Upstream};
use andromeda_gateway::usage::Source;
use andromeda_gateway::{
    FileBackend, GatewayConfig, SecretIndex, SecretSource, SecretStore, SecretValue, TokenLabel,
    TokenStore,
};
use andromeda_mock_upstream::{HOSTS, Mock, scenario, serve, tls, upstream};
use chrono::Utc;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const PEER: u32 = 1001;
const SHIPPED: &str = include_str!("../builtin/providers.toml");

/// G-D3: a new OpenAI-compatible provider, added to `providers.toml` and
/// nothing else, with an auth header of its own.
const ACME: &str = r#"
[[provider]]
id = "acme"
display_name = "Acme"
family = "openai"
base_url = "https://api.acme.test/v1"
secret = "acme_api_key"
auth = { header = "x-acme-key", value = "{secret}" }
"#;

/// The providers G-D1 names (`anthropic`, `openai`, `xai`, `gemini`, Kimi as
/// `moonshot`, `openrouter`), and G-D3's `acme`: id, mock host, family.
const PROVIDERS: [(&str, &str, &str); 7] = [
    ("anthropic", "api.anthropic.com", "anthropic"),
    ("openai", "api.openai.com", "openai"),
    ("xai", "api.x.ai", "openai"),
    ("gemini", "generativelanguage.googleapis.com", "gemini"),
    ("moonshot", "api.moonshot.cn", "openai"),
    ("openrouter", "openrouter.ai", "openai"),
    ("acme", "api.acme.test", "openai"),
];

/// Test-only scenario: a 500 that echoes the key it received.
const ERROR_ECHO: &str = "schema = 1\nname = \"error_echo\"\ndescription = \"500 echoing the key\"\n\
    [[turn]]\n[turn.respond]\nstatus = 500\necho_auth = true\n";

/// Every name resolves to loopback on the port the URL names.
struct ToLoopback;

impl Resolve for ToLoopback {
    fn resolve(
        &self,
        _: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + '_>> {
        Box::pin(async move { Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]) })
    }
}

struct FixedPeer;

impl PeerUid for FixedPeer {
    fn peer_uid(&self, _: SocketAddr, _: SocketAddr) -> Option<u32> {
        Some(PEER)
    }
}

#[derive(Default)]
struct Audited(Mutex<Vec<AuditEntry>>);

impl GatewayAudit for Audited {
    fn record(&self, entry: AuditEntry) -> AuditFuture<'_> {
        self.0.lock().unwrap().push(entry);
        Box::pin(async { Ok(()) })
    }
}

#[derive(Default)]
struct Kept(Mutex<Vec<ModelUsageRecord>>);

impl UsageLedger for Kept {
    fn record_model(&self, record: ModelUsageRecord) -> LedgerFuture<'_> {
        self.0.lock().unwrap().push(record);
        Box::pin(async { Ok(()) })
    }

    fn totals(&self, keys: &[LedgerKey]) -> Vec<andromeda_core::Usage> {
        vec![andromeda_core::Usage::default(); keys.len()]
    }

    fn query(
        &self,
        _: &andromeda_gateway::meter::UsageQuery,
    ) -> Result<Vec<andromeda_gateway::meter::UsageRow>, andromeda_gateway::meter::LedgerError>
    {
        Ok(Vec::new())
    }

    /// It keeps no rows at all, sessions included.
    fn records_sessions(&self) -> bool {
        false
    }
}

/// The shipped registry, plus `extra`, pointed at the mock: `port` after
/// each `https` host, and `network = "local"` for each such provider. A
/// local provider defaults to `require_stream_usage = false`, so the
/// OpenAI-family ones say `true` as their public selves do, and G-D1 runs
/// the shipped `include_usage` check (#246 review).
fn pointed_at_mock(port: u16, extra: &str) -> String {
    let mut out = String::new();
    let mut family = "";
    for line in SHIPPED.lines().chain(extra.lines()) {
        if line.starts_with("[[provider]]") {
            family = "";
        }
        if let Some(rest) = line.strip_prefix("family = \"") {
            family = if rest.starts_with("openai\"") {
                "openai"
            } else {
                "other"
            };
        }
        let Some(rest) = line.strip_prefix("base_url = \"https://") else {
            out.push_str(line);
            out.push('\n');
            continue;
        };
        let url = rest.split('"').next().unwrap_or_default();
        let (host, path) = url.split_once('/').map_or((url, ""), |(h, p)| (h, p));
        let slash = if path.is_empty() { "" } else { "/" };
        let _ = writeln!(out, "base_url = \"https://{host}:{port}{slash}{path}\"");
        out.push_str("network = \"local\"\n");
        if family == "openai" {
            out.push_str("require_stream_usage = true\n");
        }
    }
    out
}

/// The routes: the mock's models of every provider may be used.
fn routes() -> String {
    let mut text = String::from(
        "schema = 1\n[routes]\nchat = { provider = \"anthropic\", model = \"claude-mock-smoke\" }\n",
    );
    for (id, _, family) in PROVIDERS {
        let prefix = match family {
            "anthropic" => "claude",
            "gemini" => "gemini",
            _ => "gpt",
        };
        let _ = write!(
            text,
            "[[allow]]\nprovider = \"{id}\"\nmodels = [\"{prefix}-mock-*\"]\n"
        );
    }
    text
}

/// A fresh canary key per provider: G-D2's marker, unique to the run.
fn canary() -> String {
    format!("sk-andromeda-canary-{}", uuid::Uuid::new_v4())
}

struct Harness {
    address: SocketAddr,
    token: String,
    mock: Arc<Mock>,
    ledger: Arc<Kept>,
    audit: Arc<Audited>,
    /// Provider id → its stored key.
    keys: Vec<(&'static str, String)>,
    /// Provider id → its gateway path, as the registry gives it.
    paths: Vec<(String, String)>,
    _dir: tempfile::TempDir,
}

impl Harness {
    fn key(&self, provider: &str) -> &str {
        &self.keys.iter().find(|(id, _)| *id == provider).unwrap().1
    }

    fn talk(&self, provider: &str, family: &str, scenario: &str) -> Conversation {
        let prefix = &self.paths.iter().find(|(id, _)| id == provider).unwrap().1;
        conversation(prefix, family, &self.token, scenario)
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one harness: mock, keys, registry, metering, forwarder, gateway"
)]
async fn start() -> Harness {
    let dir = tempfile::TempDir::new().unwrap();
    let pki = tls::generate(HOSTS).unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, &pki.ca_pem).unwrap();
    let keys: Vec<(&'static str, String)> =
        PROVIDERS.iter().map(|(id, _, _)| (*id, canary())).collect();
    let mut expected = String::from("schema = 1\n[keys]\n");
    for ((id, host, _), (_, key)) in PROVIDERS.iter().zip(&keys) {
        if *id == "acme" {
            let _ = writeln!(
                expected,
                "\"{host}\" = {{ header = \"x-acme-key\", value = \"{key}\" }}"
            );
        } else {
            let _ = writeln!(expected, "\"{host}\" = \"{key}\"");
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/mock-upstream/scenarios");
    let mut scenarios = scenario::load_dir(&root).unwrap();
    let extra = dir.path().join("scenarios");
    std::fs::create_dir_all(&extra).unwrap();
    std::fs::write(extra.join("error_echo.toml"), ERROR_ECHO).unwrap();
    scenarios.extend(scenario::load_dir(&extra).unwrap());
    let mock = Mock::new(scenarios, Mock::parse_keys(&expected).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = listener.local_addr().unwrap().port();
    let app = upstream(Arc::clone(&mock));
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&pki.server));
    tokio::spawn(async move { match serve::tls(listener, app, acceptor).await {} });

    let (backend, _) = FileBackend::open(&dir.path().join("secrets")).unwrap();
    let (tokens, _) = TokenStore::open(&backend, Utc::now()).unwrap();
    let token = tokens
        .issue(TokenLabel::Lisa, Some(PEER), None, None, Utc::now())
        .unwrap()
        .value()
        .to_owned();
    let (backend, _) = FileBackend::open(&dir.path().join("secrets")).unwrap();
    let secrets = Arc::new(SecretStore::open(Box::new(backend)).unwrap());
    for (id, key) in &keys {
        secrets
            .put(
                SecretName::new(format!("{id}_api_key")).unwrap(),
                SecretValue::new(key.as_bytes().to_vec()).unwrap(),
                Principal::Operator,
                SecretSource::Stdin,
                Utc::now(),
            )
            .unwrap();
    }
    let models = compile_models(
        &pointed_at_mock(mock_port, ACME),
        None,
        Some(&routes()),
        &secrets.index(),
    )
    .unwrap()
    .0;
    let paths = models
        .providers()
        .iter()
        .map(|provider| (provider.id.to_string(), provider.gateway_path()))
        .collect();
    let config = GatewayConfig::default();
    let client = Client::new(
        Roots::load(Some(&ca)),
        Arc::new(ToLoopback),
        Duration::from_secs(config.connect_timeout_seconds),
    );
    let stop = StopSwitch::default();
    let forward = Arc::new(Upstream::new(
        client,
        Arc::clone(&secrets),
        config.clone(),
        stop.clone(),
    ));
    let ledger = Arc::new(Kept::default());
    let audit = Arc::new(Audited::default());
    let pipe = AuditPipe::new(Arc::clone(&audit) as Arc<dyn GatewayAudit>);
    let metering: Arc<dyn Forward> = Arc::new(Metering::new(
        forward as Arc<dyn TappedForward>,
        Arc::clone(&ledger) as Arc<dyn UsageLedger>,
        Arc::clone(&pipe),
        Budgets::default(),
        &config,
    ));
    let gateway = Gateway::new(GatewayParts {
        config,
        models: Arc::new(models),
        tokens: Arc::new(tokens),
        secrets,
        peer: Some(Arc::new(FixedPeer)),
        forward: metering,
        handoff: None,
        stop,
        audit: pipe,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(gateway.serve(listener));
    Harness {
        address,
        token,
        mock,
        ledger,
        audit,
        keys,
        paths,
        _dir: dir,
    }
}

struct Reply {
    status: u16,
    /// The head as received, then the body with chunking removed.
    head: String,
    body: String,
}

async fn send(address: SocketAddr, path: &str, headers: &[(String, String)], body: &str) -> Reply {
    let mut request = format!("POST {path} HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n");
    for (name, value) in headers {
        let _ = write!(request, "{name}: {value}\r\n");
    }
    let _ = write!(request, "content-length: {}\r\n\r\n{body}", body.len());
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut raw))
        .await
        .expect("an answer within 30 s")
        .unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        dechunk(body)
    } else {
        body.to_owned()
    };
    Reply {
        status,
        head: head.to_owned(),
        body,
    }
}

fn dechunk(mut body: &str) -> String {
    let mut out = String::new();
    while let Some((size, rest)) = body.split_once("\r\n") {
        let Ok(size) = usize::from_str_radix(size.trim(), 16) else {
            break;
        };
        if size == 0 || rest.len() < size {
            break;
        }
        out.push_str(&rest[..size]);
        body = rest[size..].strip_prefix("\r\n").unwrap_or(&rest[size..]);
    }
    out
}

/// One family's two-turn conversation of `g_d1_stream_and_tool`: stream a
/// sentence and call `bash`, then answer the tool result.
struct Conversation {
    path: String,
    headers: Vec<(String, String)>,
    turns: [String; 2],
}

/// `prefix` is the provider's gateway path (`/anthropic`, `/compat/acme`).
fn conversation(prefix: &str, family: &str, token: &str, scenario: &str) -> Conversation {
    let header = |name: &str, value: String| (name.to_owned(), value);
    let json_type = header("content-type", "application/json".to_owned());
    match family {
        "anthropic" => {
            let model = format!("claude-mock-{scenario}");
            let first = json!({"role": "user", "content": "What is in the directory?"});
            let tools =
                json!([{"name": "bash", "description": "run", "input_schema": {"type": "object"}}]);
            let call = json!({"role": "assistant", "content": [
                {"type": "text", "text": "Let me look at the directory."},
                {"type": "tool_use", "id": "call_1", "name": "bash", "input": {"command": "ls /workspace"}}]});
            let result = json!({"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "call_1", "content": "README"}]});
            let body = |messages: Value| {
                json!({"model": model, "max_tokens": 256, "stream": true, "tools": tools, "messages": messages})
                    .to_string()
            };
            Conversation {
                path: format!("{prefix}/v1/messages"),
                headers: vec![
                    header("x-api-key", token.to_owned()),
                    header("anthropic-version", "2023-06-01".to_owned()),
                    json_type,
                ],
                turns: [body(json!([first])), body(json!([first, call, result]))],
            }
        }
        "gemini" => {
            let first = json!({"role": "user", "parts": [{"text": "What is in the directory?"}]});
            let call = json!({"role": "model", "parts": [
                {"functionCall": {"id": "call_1", "name": "bash", "args": {"command": "ls /workspace"}}}]});
            let result = json!({"role": "user", "parts": [
                {"functionResponse": {"id": "call_1", "name": "bash", "response": {"content": "README"}}}]});
            let tools = json!([{"functionDeclarations": [{"name": "bash"}]}]);
            let body = |contents: Value| json!({"contents": contents, "tools": tools}).to_string();
            Conversation {
                path: format!(
                    "{prefix}/v1beta/models/gemini-mock-{scenario}:streamGenerateContent?alt=sse"
                ),
                headers: vec![header("x-goog-api-key", token.to_owned()), json_type],
                turns: [body(json!([first])), body(json!([first, call, result]))],
            }
        }
        _ => {
            let model = format!("gpt-mock-{scenario}");
            let first = json!({"role": "user", "content": "What is in the directory?"});
            let call = json!({"role": "assistant", "content": null, "tool_calls": [
                {"id": "call_1", "type": "function",
                 "function": {"name": "bash", "arguments": "{\"command\":\"ls /workspace\"}"}}]});
            let result = json!({"role": "tool", "tool_call_id": "call_1", "content": "README"});
            let tools =
                json!([{"type": "function", "function": {"name": "bash", "parameters": {}}}]);
            let body = |messages: Value| {
                json!({"model": model, "stream": true, "stream_options": {"include_usage": true},
                       "tools": tools, "messages": messages})
                .to_string()
            };
            Conversation {
                path: format!("{prefix}/chat/completions"),
                headers: vec![
                    header("authorization", format!("Bearer {token}")),
                    json_type,
                ],
                turns: [body(json!([first])), body(json!([first, call, result]))],
            }
        }
    }
}

/// The text a streamed answer carries: every `text` and `content` string
/// of its `data:` events, in order.
fn streamed_text(body: &str) -> String {
    fn walk(value: &Value, out: &mut String) {
        match value {
            Value::Object(map) => {
                for (key, item) in map {
                    match (key.as_str(), item) {
                        ("text" | "content", Value::String(text)) => out.push_str(text),
                        _ => walk(item, out),
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|item| walk(item, out)),
            _ => {}
        }
    }
    let mut out = String::new();
    for line in body.lines() {
        if let Some(Ok(event)) = line
            .strip_prefix("data:")
            .map(|data| serde_json::from_str::<Value>(data.trim()))
        {
            walk(&event, &mut out);
        }
    }
    out
}

/// Waits until `count` usage records arrived (the settling task writes
/// them after the reply).
async fn records(ledger: &Kept, count: usize) -> Vec<ModelUsageRecord> {
    for _ in 0..500 {
        if ledger.0.lock().unwrap().len() >= count {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    ledger.0.lock().unwrap().clone()
}

/// G-D1 (T05 §6): for each provider, a streamed reply with a tool call and
/// the answer to its result reach the client whole; both are metered with
/// what the provider reported, and audited once each. G-D3: Acme, added to
/// `providers.toml` alone, takes part like the shipped providers, with its
/// own auth header.
#[tokio::test]
async fn every_provider_streams_a_reply_and_a_tool_call() {
    let harness = start().await;
    for (index, (provider, host, family)) in PROVIDERS.into_iter().enumerate() {
        let talk = harness.talk(provider, family, "g_d1_stream_and_tool");
        let first = send(harness.address, &talk.path, &talk.headers, &talk.turns[0]).await;
        assert_eq!(first.status, 200, "{provider}: {}", first.body);
        assert_eq!(
            streamed_text(&first.body),
            "Let me look at the directory.",
            "{provider}"
        );
        assert!(first.body.contains("bash"), "{provider}: no tool call");
        let second = send(harness.address, &talk.path, &talk.headers, &talk.turns[1]).await;
        assert_eq!(second.status, 200, "{provider}: {}", second.body);
        assert_eq!(
            streamed_text(&second.body),
            "The directory has a README.",
            "{provider}"
        );
        // Metered: what the provider reported, under this provider.
        let kept = records(&harness.ledger, 2 * (index + 1)).await;
        let mine: Vec<&ModelUsageRecord> = kept
            .iter()
            .filter(|record| record.provider.as_str() == provider)
            .collect();
        assert_eq!(mine.len(), 2, "{provider}: {kept:?}");
        // In either order: the two records may reach the ledger out of turn.
        let mut tokens: Vec<(u64, u64)> = mine
            .iter()
            .map(|record| (record.usage.tokens_in, record.usage.tokens_out))
            .collect();
        tokens.sort_unstable();
        assert_eq!(tokens, [(120, 24), (180, 9)], "{provider}");
        assert!(mine.iter().all(|record| record.source == Source::Stream));
        // The provider saw its own key through its own header.
        let seen: Vec<_> = harness
            .mock
            .requests()
            .into_iter()
            .filter(|request| request.host == host)
            .collect();
        assert_eq!(seen.len(), 2, "{provider}");
        for request in &seen {
            let auth = request.auth.as_ref().expect("an auth record");
            assert!(auth.ok, "{provider}: {auth:?}");
        }
        if provider == "acme" {
            assert_eq!(
                seen[0].auth.as_ref().unwrap().header.as_deref(),
                Some("x-acme-key"),
                "G-D3: the header providers.toml names"
            );
        }
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let entries = harness.audit.0.lock().unwrap();
    for (provider, _, _) in PROVIDERS {
        let audited = entries
            .iter()
            .filter(|entry| entry.kind == "model.request")
            .filter(|entry| entry.data["provider"] == provider)
            .filter(|entry| entry.data["outcome"] == "ok")
            .count();
        assert_eq!(audited, 2, "{provider}: one model.request per exchange");
    }
}

/// G-D3 (T05 §6): the new provider is nothing but registry text. Its
/// gateway path, auth header and network class come from the entry, and
/// the shipped registry still compiles and routes without it.
#[test]
fn the_new_provider_is_only_registry_text() {
    let shipped = compile_models(
        &pointed_at_mock(443, ""),
        None,
        None,
        &SecretIndex::default(),
    )
    .unwrap()
    .0;
    assert!(
        shipped.providers().iter().all(|p| p.id.as_str() != "acme"),
        "the shipped registry has no acme"
    );
    let added = compile_models(
        &pointed_at_mock(443, ACME),
        None,
        None,
        &SecretIndex::default(),
    )
    .unwrap()
    .0;
    let acme = added
        .providers()
        .iter()
        .find(|p| p.id.as_str() == "acme")
        .expect("acme from providers.toml");
    // Not one of the native paths: under /compat/, as every added one.
    assert_eq!(acme.gateway_path(), "/compat/acme");
    // Like the shipped OpenAI-family providers, it requires stream usage
    // (#246 review: the mock's `network = "local"` must not switch it off).
    for (id, _, family) in PROVIDERS {
        if family == "openai" {
            let provider = added
                .providers()
                .iter()
                .find(|p| p.id.as_str() == id)
                .unwrap();
            assert!(provider.require_stream_usage, "{id}");
        }
    }
    // G-D3 routes `chat` to it (T05 §6).
    let routed = compile_models(
        &pointed_at_mock(443, ACME),
        None,
        Some("schema = 1\n[routes]\nchat = { provider = \"acme\", model = \"gpt-mock-smoke\" }\n"),
        &SecretIndex::default(),
    )
    .unwrap()
    .0;
    assert!(routed.routes().admits(&acme.id, "gpt-mock-smoke"));
    assert_eq!(
        added.providers().iter().count(),
        shipped.providers().iter().count() + 1
    );
}

/// Standard base64 of `bytes` without padding.
fn base64(bytes: &[u8]) -> String {
    const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(STANDARD[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// The base64 characters that encode only `key`'s bits when it sits `offset`
/// bytes into a larger block (`Basic base64(user:key)`, an encoded JSON
/// error): the characters shared with a neighbouring byte are cut off at
/// both ends, so the run is found whatever surrounds it (#246 review).
fn base64_inside(key: &[u8], offset: usize) -> String {
    let mut padded = vec![0_u8; offset];
    padded.extend_from_slice(key);
    let encoded = base64(&padded);
    let first = (8 * offset).div_ceil(6);
    let last = 8 * (offset + key.len()) / 6;
    encoded[first..last.min(encoded.len())].to_owned()
}

/// Every way a key could be written down: as is, base64 (standard and
/// URL-safe, with and without padding, and at each of the three alignments
/// inside a larger block) and hex (both cases).
fn spellings(key: &str) -> Vec<String> {
    const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = key.as_bytes();
    let mut base64 = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            base64.push(STANDARD[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
        for _ in chunk.len()..3 {
            base64.push('=');
        }
    }
    let unpadded = base64.trim_end_matches('=').to_owned();
    let url = unpadded.replace('+', "-").replace('/', "_");
    let hex = bytes.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    });
    // The uuid alone marks the key even when the prefix is cut off.
    let marker = key.rsplit('-').next().unwrap_or(key).to_owned();
    let mut all = vec![
        key.to_owned(),
        base64,
        unpadded,
        url,
        hex.clone(),
        hex.to_ascii_uppercase(),
        marker,
    ];
    for offset in 0..3 {
        let inside = base64_inside(bytes, offset);
        all.push(inside.replace('+', "-").replace('/', "_"));
        all.push(inside);
    }
    all
}

/// G-D2 (T05 §6): canary keys, one per provider, go through whole
/// conversations and every refusal a provider can give, the ones that echo
/// the key included (401, 403, 500). No answer LISA gets, no audit entry
/// and no usage record holds a key, in any spelling. (The gateway crate
/// writes no log of its own; andromedad's log is searched by the
/// image-level gate, T17-8.)
#[tokio::test]
async fn a_canary_key_appears_nowhere() {
    let harness = start().await;
    let mut seen = String::new();
    for (provider, host, family) in PROVIDERS {
        for scenario in [
            "g_d1_stream_and_tool",
            "upstream_auth_echo",
            "upstream_forbidden",
            "error_echo",
            "fault_error_event",
        ] {
            let talk = harness.talk(provider, family, scenario);
            for turn in &talk.turns {
                let reply = send(harness.address, &talk.path, &talk.headers, turn).await;
                let _ = write!(seen, "{}\n{}\n", reply.head, reply.body);
                assert_ne!(reply.status, 0, "{provider} {scenario}: no answer");
            }
            // This provider's mock got this scenario with its real key, so
            // the search below has something to find (#246 review: per
            // provider and scenario, not once for the whole run).
            assert!(
                harness.mock.requests().iter().any(|r| r.host == *host
                    && r.scenario.as_deref() == Some(scenario)
                    && r.auth.as_ref().is_some_and(|auth| auth.ok)),
                "{provider} {scenario}: the mock never saw the key"
            );
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    for entry in harness.audit.0.lock().unwrap().iter() {
        let _ = write!(seen, "{entry:?}\n{}\n", entry.data);
    }
    for record in harness.ledger.0.lock().unwrap().iter() {
        let _ = writeln!(seen, "{record:?}");
    }
    for (provider, key) in &harness.keys {
        for spelling in spellings(key) {
            assert!(
                !seen.contains(&spelling),
                "{provider}'s key leaked as {spelling:?}"
            );
        }
    }
    assert!(!seen.contains(&harness.token), "the gateway token leaked");
    assert!(
        seen.contains("upstream_auth_failed"),
        "the 401s were answered"
    );
}

#[test]
fn the_spellings_are_right() {
    let all = spellings("sk-andromeda-canary-0f");
    assert_eq!(all[1], "c2stYW5kcm9tZWRhLWNhbmFyeS0wZg==");
    assert_eq!(all[2], "c2stYW5kcm9tZWRhLWNhbmFyeS0wZg");
    assert_eq!(all[4], "736b2d616e64726f6d6564612d63616e6172792d3066");
    assert_eq!(all[6], "0f");
    assert_eq!(spellings("ab+?")[3], "YWIrPw");
}

/// The harness keys belong to the harness: each provider has its own.
#[tokio::test]
async fn each_provider_has_its_own_key() {
    let harness = start().await;
    let keys: std::collections::BTreeSet<&str> =
        harness.keys.iter().map(|(_, key)| key.as_str()).collect();
    assert_eq!(keys.len(), PROVIDERS.len());
    assert!(harness.key("acme").starts_with("sk-andromeda-canary-"));
}

/// #246 review: the search finds a key inside a larger base64 block, at any
/// alignment (Basic auth, an encoded JSON error), not only on its own.
#[test]
fn a_key_is_found_inside_a_larger_base64_block() {
    let key = "sk-andromeda-canary-0f1e2d3c";
    for prefix in ["", "u:", "user:", "{\"key\":\""] {
        let block = base64(format!("{prefix}{key}\"}}").as_bytes());
        assert!(
            spellings(key)
                .iter()
                .any(|spelling| block.contains(spelling.as_str())),
            "{prefix:?}: {block}"
        );
    }
}
