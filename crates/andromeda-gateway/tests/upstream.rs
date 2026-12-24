//! The gateway's upstream side (T05-8) end to end: the real listener, the
//! real `Upstream` forwarder and TLS, against the scripted mock providers.
//! The mock checks what reached it (the injected key, no gateway token, no
//! client credentials) and records it.

use std::fmt::Write as _;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use andromeda_core::{Principal, SecretName};
use andromeda_gateway::audit::{AuditEntry, AuditFuture, AuditPipe, GatewayAudit};
use andromeda_gateway::meter::{
    Budgets, LedgerFuture, LedgerKey, Metering, ModelUsageRecord, UsageLedger,
};
use andromeda_gateway::proxy::{Forward, Gateway, GatewayParts, PeerUid};
use andromeda_gateway::registry::compile_models;
use andromeda_gateway::upstream::{
    Client, Outcome, Resolve, Roots, StopSwitch, Tap, TapFactory, TappedForward, Upstream,
};
use andromeda_gateway::usage::{Metered, Source, UsageTap};
use andromeda_gateway::{
    BackendKind, FileBackend, GatewayConfig, SecretBackend, SecretError, SecretIndex, SecretMeta,
    SecretSource, SecretStore, SecretValue, TokenLabel, TokenStore,
};
use andromeda_mock_upstream::{HOSTS, Mock, scenario, serve, tls, upstream};
use chrono::Utc;
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const ANTHROPIC_KEY: &str = "sk-ant-ANDROMEDA-CANARY-0123456789abcdef";
const OPENAI_KEY: &str = "sk-oai-ANDROMEDA-CANARY-0123456789abcdef";
const GEMINI_KEY: &str = "AIza-ANDROMEDA-CANARY-0123456789abcdef";
/// Test-only scenarios: a stream that breaks after its first events, a
/// slow one, one held after its first event, a head held back, an error
/// that echoes the key, and an oversized one. The held ones outlast the
/// 30 s the client's reads allow, so only the gateway can end them.
const EXTRA_SCENARIOS: [(&str, &str); 6] = [
    (
        "late_break.toml",
        "schema = 1\nname = \"late_break\"\ndescription = \"the stream breaks after its first events\"\n\
         [[turn]]\n[turn.respond]\ntext = \"one two three four five six seven eight nine ten\"\n\
         chunk_chars = 4\nchunk_delay_ms = 20\nfault = \"disconnect_after_bytes\"\nfault_bytes = 600\n",
    ),
    (
        "slow_stream.toml",
        "schema = 1\nname = \"slow_stream\"\ndescription = \"a chunk every 100 ms\"\n\
         [[turn]]\n[turn.respond]\ntext = \"one two three four five six seven eight nine ten\"\n\
         chunk_chars = 4\nchunk_delay_ms = 100\n",
    ),
    (
        "held_stream.toml",
        "schema = 1\nname = \"held_stream\"\ndescription = \"the first event, then nothing for a minute\"\n\
         [[turn]]\n[turn.respond]\ntext = \"one two\"\nchunk_chars = 4\nchunk_delay_ms = 60000\n",
    ),
    (
        "held_head.toml",
        "schema = 1\nname = \"held_head\"\ndescription = \"no head for a minute\"\n\
         [[turn]]\n[turn.respond]\ntext = \"late\"\nfault = \"stall\"\nstall_ms = 60000\n",
    ),
    (
        "live_error_echo.toml",
        "schema = 1\nname = \"live_error_echo\"\ndescription = \"500 echoing the key\"\n\
         [[turn]]\n[turn.respond]\nstatus = 500\necho_auth = true\n",
    ),
    (
        "live_big_error.toml",
        "schema = 1\nname = \"live_big_error\"\ndescription = \"a 100 KB 500\"\n\
         [[turn]]\n[turn.respond]\nstatus = 500\nbody_bytes = 100000\n",
    ),
];
const PEER: u32 = 1001;

/// Maps every name to `127.0.0.1` on the asked port, counting lookups (one
/// per new connection); while `stuck`, a lookup never ends.
#[derive(Default)]
struct Loopback {
    lookups: AtomicUsize,
    stuck: AtomicBool,
}

impl Resolve for Loopback {
    fn resolve(
        &self,
        _: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + '_>> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            if self.stuck.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
        })
    }
}

struct FixedPeer;

impl PeerUid for FixedPeer {
    fn peer_uid(&self, _: SocketAddr, _: SocketAddr) -> Option<u32> {
        Some(PEER)
    }
}

/// A registry whose providers live on the mock: `local` class (the mock is
/// on loopback), the real host names (the mock's certificate covers them)
/// and the real auth templates.
fn registry(mock_port: u16, network: &str, fakes: [u16; 4]) -> String {
    let [stall_port, trickle_port, reset_port, empty_port] = fakes;
    format!(
        r#"schema = 1

[[provider]]
id = "anthropic"
display_name = "Anthropic"
family = "anthropic"
base_url = "https://api.anthropic.com:{mock_port}"
network = "{network}"
secret = "anthropic_api_key"
auth = {{ header = "x-api-key", value = "{{secret}}" }}
models = ["claude-*"]

[[provider]]
id = "openai"
display_name = "OpenAI"
family = "openai"
base_url = "https://api.openai.com:{mock_port}/v1"
network = "{network}"
secret = "openai_api_key"
auth = {{ header = "authorization", value = "Bearer {{secret}}" }}
models = ["gpt-*"]
probe = {{ kind = "chat", model = "gpt-mock-smoke" }}

[[provider]]
id = "gemini"
display_name = "Gemini"
family = "gemini"
base_url = "https://generativelanguage.googleapis.com:{mock_port}"
network = "{network}"
secret = "gemini_api_key"
auth = {{ header = "x-goog-api-key", value = "{{secret}}" }}
models = ["gemini-*"]

[[provider]]
id = "stall"
display_name = "Stall"
family = "openai"
base_url = "http://127.0.0.1:{stall_port}/v1"
network = "local"
require_stream_usage = false

[[provider]]
id = "mute"
display_name = "Mute"
family = "openai"
base_url = "https://api.openai.com:{stall_port}/v1"
network = "local"
require_stream_usage = false

[[provider]]
id = "trickle"
display_name = "Trickle"
family = "openai"
base_url = "http://127.0.0.1:{trickle_port}/v1"
network = "local"
require_stream_usage = false

[[provider]]
id = "reset"
display_name = "Reset"
family = "openai"
base_url = "http://127.0.0.1:{reset_port}/v1"
network = "local"
require_stream_usage = false

[[provider]]
id = "empty"
display_name = "Empty"
family = "openai"
base_url = "http://127.0.0.1:{empty_port}/v1"
network = "local"
require_stream_usage = false
"#
    )
}

struct Harness {
    address: SocketAddr,
    token: String,
    mock: Arc<Mock>,
    resolver: Arc<Loopback>,
    upstream: Arc<Upstream>,
    models: Arc<andromeda_gateway::registry::CompiledModels>,
    /// The emergency stop the listener and the forwarder share.
    stop: StopSwitch,
    /// The metering layer, when the harness was started metered.
    metering: Option<Arc<Metering>>,
    gateway: Arc<Gateway>,
    /// The registry the models were compiled from.
    registry_text: String,
    secrets: Arc<SecretStore>,
    _dir: tempfile::TempDir,
}

/// The gateway with `Upstream`, against a fresh mock. `network` is the class
/// of the two mock providers; `roots` overrides the trust roots (default:
/// the mock's CA).
async fn start(network: &str, roots: Option<Roots>, config: GatewayConfig) -> Harness {
    start_with(network, roots, config, None).await
}

async fn start_with(
    network: &str,
    roots: Option<Roots>,
    config: GatewayConfig,
    taps: Option<Arc<TapFactory>>,
) -> Harness {
    start_inner(network, roots, config, taps, None).await
}

/// Routes for the metered gateway: the smoke model, and the other mock
/// models by an allow entry.
const METERED_ROUTES: &str = "schema = 1\n[routes]\nchat = { provider = \"anthropic\", model = \"claude-mock-smoke\" }\n\
[[allow]]\nprovider = \"anthropic\"\nmodels = [\"claude-mock-upstream_*\", \"claude-mock-slow_*\"]\n";

/// The gateway with `Metering` around `Upstream`, `ledger` and `audit`.
async fn start_metered(ledger: Arc<dyn UsageLedger>, audit: Arc<dyn GatewayAudit>) -> Harness {
    start_inner(
        "local",
        None,
        GatewayConfig::default(),
        None,
        Some((ledger, audit)),
    )
    .await
}

#[allow(
    clippy::too_many_lines,
    reason = "one harness: mock, keys, registry, forwarder, gateway"
)]
async fn start_inner(
    network: &str,
    roots: Option<Roots>,
    config: GatewayConfig,
    taps: Option<Arc<TapFactory>>,
    metered: Option<(Arc<dyn UsageLedger>, Arc<dyn GatewayAudit>)>,
) -> Harness {
    let dir = tempfile::TempDir::new().unwrap();
    let pki = tls::generate(HOSTS).unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, &pki.ca_pem).unwrap();
    let keys = Mock::parse_keys(&format!(
        "schema = 1\n[keys]\n\"api.anthropic.com\" = \"{ANTHROPIC_KEY}\"\n\"api.openai.com\" = \"{OPENAI_KEY}\"\n\"generativelanguage.googleapis.com\" = \"{GEMINI_KEY}\"\n"
    ))
    .unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/mock-upstream/scenarios");
    let mut scenarios = scenario::load_dir(&root).unwrap();
    let extra = dir.path().join("scenarios");
    std::fs::create_dir_all(&extra).unwrap();
    for (file, text) in EXTRA_SCENARIOS {
        std::fs::write(extra.join(file), text).unwrap();
    }
    scenarios.extend(scenario::load_dir(&extra).unwrap());
    let mock = Mock::new(scenarios, keys);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = listener.local_addr().unwrap().port();
    let app = upstream(Arc::clone(&mock));
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&pki.server));
    tokio::spawn(async move { match serve::tls(listener, app, acceptor).await {} });
    let fakes = fake_providers().await;
    let (backend, _) = FileBackend::open(&dir.path().join("secrets")).unwrap();
    let (tokens, _) = TokenStore::open(&backend, Utc::now()).unwrap();
    let token = tokens
        .issue(TokenLabel::Lisa, Some(PEER), None, None, Utc::now())
        .unwrap()
        .value()
        .to_owned();
    let (backend, _) = FileBackend::open(&dir.path().join("secrets")).unwrap();
    let secrets = Arc::new(SecretStore::open(Box::new(backend)).unwrap());
    for (name, value) in [
        ("anthropic_api_key", ANTHROPIC_KEY),
        ("openai_api_key", OPENAI_KEY),
        ("gemini_api_key", GEMINI_KEY),
    ] {
        secrets
            .put(
                SecretName::new(name).unwrap(),
                SecretValue::new(value.as_bytes().to_vec()).unwrap(),
                Principal::Operator,
                SecretSource::Stdin,
                Utc::now(),
            )
            .unwrap();
    }
    let registry_text = registry(mock_port, network, fakes);
    let models = compile_models(
        &registry_text,
        None,
        metered.is_some().then_some(METERED_ROUTES),
        &SecretIndex::default(),
    )
    .unwrap()
    .0;
    let resolver = Arc::new(Loopback::default());
    let roots = roots.unwrap_or_else(|| Roots::load(Some(&ca)));
    let client = Client::new(
        roots,
        Arc::clone(&resolver) as Arc<dyn Resolve>,
        Duration::from_secs(config.connect_timeout_seconds),
    );
    let stop = StopSwitch::default();
    let mut forward = Upstream::new(client, Arc::clone(&secrets), config.clone(), stop.clone());
    if let Some(taps) = taps {
        forward = forward.with_taps(taps);
    }
    let forward = Arc::new(forward);
    let models = Arc::new(models);
    // One pipe for the listener and `Metering`, as `andromedad` wires it.
    let pipe = match &metered {
        Some((_, audit)) => AuditPipe::new(Arc::clone(audit)),
        None => AuditPipe::new(Arc::new(Audited::default())),
    };
    let metering = metered.map(|(ledger, _)| {
        Arc::new(Metering::new(
            Arc::clone(&forward) as Arc<dyn TappedForward>,
            ledger,
            Arc::clone(&pipe),
            Budgets::default(),
            &config,
        ))
    });
    let outer: Arc<dyn Forward> = match &metering {
        Some(metering) => Arc::clone(metering) as Arc<dyn Forward>,
        None => Arc::clone(&forward) as Arc<dyn Forward>,
    };
    let gateway = Gateway::new(GatewayParts {
        config,
        models: Arc::clone(&models),
        tokens: Arc::new(tokens),
        secrets: Arc::clone(&secrets),
        peer: Some(Arc::new(FixedPeer)),
        forward: outer,
        handoff: None,
        stop: stop.clone(),
        audit: pipe,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(Arc::clone(&gateway).serve(listener));
    Harness {
        gateway,
        registry_text,
        address,
        token,
        mock,
        resolver,
        upstream: forward,
        stop,
        models,
        metering,
        secrets,
        _dir: dir,
    }
}

/// Two plain-HTTP providers on loopback: one accepts and never answers, the
/// other sends a streamed head and one chunk, then stops. Returns their
/// ports.
async fn fake_providers() -> [u16; 4] {
    // A provider that accepts connections and never answers.
    let stall = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_port = stall.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = stall.accept().await {
            held.push(stream);
        }
    });
    // A provider that starts a streamed answer, sends one chunk, and stops.
    let trickle = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trickle_port = trickle.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = trickle.accept().await {
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                      transfer-encoding: chunked\r\n\r\n5\r\nhello\r\n",
                )
                .await;
            held.push(stream);
        }
    });
    // A provider that reads the request and hangs up without answering.
    let reset = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reset_port = reset.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = reset.accept().await {
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request).await;
            drop(stream);
        }
    });
    // A provider that answers 200 with an empty body.
    let empty = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let empty_port = empty.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = empty.accept().await {
            let mut request = [0_u8; 4096];
            let _ = stream.read(&mut request).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await;
        }
    });

    [stall_port, trickle_port, reset_port, empty_port]
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

/// One request on its own connection; reads the whole response.
async fn send(address: SocketAddr, path: &str, headers: &[(&str, &str)], body: &str) -> Reply {
    let stream = write_request(address, path, headers, body).await;
    read_reply(stream, Vec::new()).await
}

/// Writes one request on its own connection.
async fn write_request(
    address: SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> TcpStream {
    let mut request = format!("POST {path} HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n");
    for (name, value) in headers {
        let _ = write!(request, "{name}: {value}\r\n");
    }
    let _ = write!(request, "content-length: {}\r\n\r\n{body}", body.len());
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream
}

/// Reads the response until its (de-chunked) body contains `marker`, and
/// returns what was read, for [`read_reply`].
async fn read_until(stream: &mut TcpStream, marker: &str) -> Vec<u8> {
    let mut raw = Vec::new();
    let mut buffer = [0_u8; 4096];
    let reading = async {
        loop {
            let text = String::from_utf8_lossy(&raw);
            if let Some((head, body)) = text.split_once("\r\n\r\n")
                && dechunk(head, body).contains(marker)
            {
                break;
            }
            let n = stream.read(&mut buffer).await.unwrap();
            assert!(n > 0, "the response ended before {marker:?}: {text}");
            raw.extend_from_slice(&buffer[..n]);
        }
    };
    tokio::time::timeout(Duration::from_secs(30), reading)
        .await
        .unwrap_or_else(|_| panic!("{marker:?} within 30 s"));
    raw
}

/// Reads the rest of a response that began with `raw`, and parses it.
async fn read_reply(mut stream: TcpStream, mut raw: Vec<u8>) -> Reply {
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
    Reply {
        status,
        head: head.to_ascii_lowercase(),
        body: dechunk(head, body),
    }
}

fn dechunk(head: &str, body: &str) -> String {
    if !head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        return body.to_owned();
    }
    let mut out = String::new();
    let mut rest = body;
    while let Some((size, after)) = rest.split_once("\r\n") {
        let Ok(size) = usize::from_str_radix(size.trim(), 16) else {
            break;
        };
        if size == 0 || after.len() < size {
            break;
        }
        out.push_str(&after[..size]);
        rest = after[size..].strip_prefix("\r\n").unwrap_or(&after[size..]);
    }
    out
}

fn anthropic_body(model: &str, stream: bool) -> String {
    format!(
        r#"{{"model":"{model}","max_tokens":64,"stream":{stream},"messages":[{{"role":"user","content":"ping"}}]}}"#
    )
}

/// The gateway's own part of an answer: the 00 shape, which a
/// provider-shaped refusal carries as `andromeda` (T05 §4.9).
fn json(text: &str) -> Value {
    let value: Value = serde_json::from_str(text).unwrap_or_else(|_| panic!("not JSON: {text:?}"));
    ours(&value)
}

/// What reached the provider: the stored key through the provider's own
/// header, and none of the client's credentials or the gateway token.
#[tokio::test]
async fn requests_reach_the_provider_with_the_stored_key_only() {
    let harness = start("local", None, GatewayConfig::default()).await;
    let token = harness.token.clone();
    let reply = send(
        harness.address,
        "/anthropic/v1/messages",
        &[
            ("x-api-key", &token),
            ("content-type", "application/json"),
            ("anthropic-version", "2023-06-01"),
            ("cookie", "session=1"),
            ("x-forwarded-for", "10.0.0.1"),
        ],
        &anthropic_body("claude-mock-smoke", false),
    )
    .await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert!(
        reply.head.contains("x-andromeda-request-id: "),
        "{}",
        reply.head
    );
    assert!(reply.body.contains("pong"), "{}", reply.body);
    let reply = send(
        harness.address,
        "/openai/chat/completions",
        &[
            ("authorization", &format!("Bearer {token}")),
            ("content-type", "application/json"),
        ],
        r#"{"model":"gpt-mock-smoke","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"ping"}]}"#,
    )
    .await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    assert!(
        reply.body.contains("data: [DONE]"),
        "streamed through: {}",
        reply.body
    );

    let requests = harness.mock.requests();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        let auth = request.auth.as_ref().unwrap();
        assert!(auth.ok, "the stored key was injected: {request:?}");
        assert!(request.other_credentials.is_empty(), "{request:?}");
        assert!(request.gateway_token_hits.is_empty(), "{request:?}");
        for dropped in ["cookie", "x-forwarded-for"] {
            assert!(!request.headers.contains_key(dropped), "{request:?}");
        }
        assert_eq!(
            request.headers.get("accept-encoding").map(String::as_str),
            Some("identity")
        );
    }
    assert_eq!(requests[0].path, "/v1/messages");
    assert_eq!(requests[1].path, "/v1/chat/completions");
}

/// Adversarial (G7, G11): a request that another model could answer is
/// refused in the provider's own error shape, and nothing is sent.
#[tokio::test]
async fn a_request_naming_other_models_never_leaves() {
    let harness = start("local", None, GatewayConfig::default()).await;
    let bearer = format!("Bearer {}", harness.token);
    let openai = ("authorization", bearer.as_str());
    let anthropic = ("x-api-key", harness.token.as_str());
    for (path, auth, extra) in [
        ("/openai/chat/completions", openai, r#""models":["other"]"#),
        ("/openai/chat/completions", openai, r#""Preset":"p""#),
        (
            "/openai/chat/completions",
            openai,
            r#""tools":[{"type":"openrouter:subagent"}]"#,
        ),
        (
            "/anthropic/v1/messages",
            anthropic,
            r#""fallbacks":"default""#,
        ),
        (
            "/anthropic/v1/messages",
            anthropic,
            r#""tools":[{"type":"advisor_20260301","name":"advisor","model":"other"}]"#,
        ),
    ] {
        let body = format!(
            r#"{{"model":"gpt-mock-smoke","max_tokens":64,{extra},"messages":[{{"role":"user","content":"ping"}}]}}"#
        );
        let headers = [auth, ("content-type", "application/json")];
        let reply = send(harness.address, path, &headers, &body).await;
        assert_eq!(reply.status, 400, "{extra}: {}", reply.body);
        assert_eq!(
            json(&reply.body)["details"]["reason"],
            "other_models",
            "{extra}: {}",
            reply.body
        );
    }
    assert!(harness.mock.requests().is_empty(), "nothing was sent");
}

/// T05 §4.6.5: a redirect is never followed or passed on; a 401/403 body
/// (which may echo the key) is replaced; other errors pass with their status.
#[tokio::test]
async fn redirects_and_auth_failures_are_answered_by_the_gateway() {
    let harness = start("local", None, GatewayConfig::default()).await;
    let token = harness.token.clone();
    let headers = [
        ("x-api-key", token.as_str()),
        ("content-type", "application/json"),
        ("anthropic-version", "2023-06-01"),
    ];
    let reply = send(
        harness.address,
        "/anthropic/v1/messages",
        &headers,
        &anthropic_body("claude-mock-upstream_redirect", false),
    )
    .await;
    assert_eq!(reply.status, 502);
    assert_eq!(json(&reply.body)["details"]["reason"], "upstream_redirect");
    for header in [
        "location",
        "set-cookie",
        "alt-svc",
        "strict-transport-security",
    ] {
        assert!(
            !reply.head.contains(&format!("{header}:")),
            "{}",
            reply.head
        );
    }
    for (scenario, status) in [("upstream_auth_echo", 401), ("upstream_forbidden", 403)] {
        let reply = send(
            harness.address,
            "/anthropic/v1/messages",
            &headers,
            &anthropic_body(&format!("claude-mock-{scenario}"), false),
        )
        .await;
        assert_eq!(reply.status, status, "{scenario}");
        assert_eq!(json(&reply.body)["error"], "upstream_auth_failed");
        assert!(
            !reply.body.contains(ANTHROPIC_KEY),
            "{scenario}: {}",
            reply.body
        );
        assert!(!reply.body.contains(&ANTHROPIC_KEY[..12]));
    }
    let reply = send(
        harness.address,
        "/anthropic/v1/messages",
        &headers,
        &anthropic_body("claude-mock-fault_rate_limited", false),
    )
    .await;
    assert_eq!(reply.status, 429, "{}", reply.body);
}

/// Adversarial (T05 §4.6.6): a public provider whose name resolves to
/// loopback is never connected to; without trust roots, or with roots that
/// do not cover the provider, nothing is sent.
#[tokio::test]
async fn addresses_and_certificates_are_enforced() {
    let token_headers = |token: &str| {
        vec![
            ("x-api-key".to_owned(), token.to_owned()),
            ("content-type".to_owned(), "application/json".to_owned()),
        ]
    };
    let cases: Vec<(&str, Option<Roots>, &str)> = vec![
        ("public", None, "address_not_allowed"),
        (
            "local",
            Some(Roots::load(Some(Path::new("/nonexistent/ca.pem")))),
            "no_ca_roots",
        ),
        ("local", Some(other_ca()), "connect_failed"),
    ];
    for (network, roots, reason) in cases {
        let harness = start(network, roots, GatewayConfig::default()).await;
        let headers = token_headers(&harness.token);
        let headers: Vec<(&str, &str)> = headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let reply = send(
            harness.address,
            "/anthropic/v1/messages",
            &headers,
            &anthropic_body("claude-mock-smoke", false),
        )
        .await;
        assert_eq!(reply.status, 502, "{reason}: {}", reply.body);
        assert_eq!(json(&reply.body)["details"]["reason"], reason);
        assert!(
            harness.mock.requests().is_empty(),
            "{reason}: nothing reached the mock"
        );
    }
}

/// Roots from another CA: the mock's certificate does not verify.
fn other_ca() -> Roots {
    let dir = tempfile::TempDir::new().unwrap();
    let pki = tls::generate(&["unrelated.example"]).unwrap();
    let path = dir.path().join("other.pem");
    std::fs::write(&path, &pki.ca_pem).unwrap();
    Roots::load(Some(&path))
}

/// T05 §4.6.6: no answer within the first-byte timeout is 504.
#[tokio::test]
async fn a_silent_provider_times_out() {
    let config = GatewayConfig {
        first_byte_timeout_seconds: 1,
        ..GatewayConfig::default()
    };
    let harness = start("local", None, config).await;
    let started = std::time::Instant::now();
    let reply = send(
        harness.address,
        "/compat/stall/chat/completions",
        &[
            ("authorization", &format!("Bearer {}", harness.token)),
            ("content-type", "application/json"),
        ],
        r#"{"model":"m","messages":[]}"#,
    )
    .await;
    assert_eq!(reply.status, 504, "{}", reply.body);
    assert_eq!(json(&reply.body)["error"], "upstream_timeout");
    assert!(started.elapsed() < Duration::from_secs(10));
}

/// T05 §4.6.6: a finished response returns its connection to the pool, so
/// the next request to the same provider does not resolve or connect again.
#[tokio::test]
async fn connections_are_reused() {
    let harness = start("local", None, GatewayConfig::default()).await;
    let token = harness.token.clone();
    for _ in 0..3 {
        let reply = send(
            harness.address,
            "/anthropic/v1/messages",
            &[
                ("x-api-key", &token),
                ("content-type", "application/json"),
                ("anthropic-version", "2023-06-01"),
            ],
            &anthropic_body("claude-mock-smoke", false),
        )
        .await;
        assert_eq!(reply.status, 200);
        // Let the finished connection reach the pool.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(harness.resolver.lookups.load(Ordering::SeqCst), 1);
    assert_eq!(harness.mock.requests().len(), 3);
}

/// T05 §4.6.6: a stream that stops sending is cut after the idle timeout,
/// so neither the client nor the gateway waits for ever.
#[tokio::test]
async fn a_stalled_stream_is_cut() {
    let config = GatewayConfig {
        idle_timeout_seconds: 1,
        ..GatewayConfig::default()
    };
    let harness = start("local", None, config).await;
    let started = std::time::Instant::now();
    let reply = send(
        harness.address,
        "/compat/trickle/chat/completions",
        &[
            ("authorization", &format!("Bearer {}", harness.token)),
            ("content-type", "application/json"),
        ],
        r#"{"model":"m","stream":true,"messages":[]}"#,
    )
    .await;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body, "hello", "the frame before the stall arrives");
    assert!(started.elapsed() < Duration::from_secs(10));
}

/// What a tap saw, shared with the test.
#[derive(Default)]
struct Seen {
    bytes: usize,
    statuses: Vec<u16>,
    outcomes: Vec<Outcome>,
}

struct Recording(Arc<std::sync::Mutex<Seen>>);

impl Tap for Recording {
    fn status(&mut self, status: u16) {
        self.0.lock().unwrap().statuses.push(status);
    }

    fn observe(&mut self, frame: &[u8]) {
        self.0.lock().unwrap().bytes += frame.len();
    }

    fn finish(&mut self, outcome: Outcome) {
        self.0.lock().unwrap().outcomes.push(outcome);
    }
}

/// T05 §4.6.7: the tap sees every byte the client gets, and the outcome
/// once.
#[tokio::test]
async fn the_tap_sees_every_frame_and_the_outcome() {
    let seen = Arc::new(std::sync::Mutex::new(Seen::default()));
    let shared = Arc::clone(&seen);
    let taps: Arc<TapFactory> =
        Arc::new(move |_| Box::new(Recording(Arc::clone(&shared))) as Box<dyn Tap>);
    let harness = start_with("local", None, GatewayConfig::default(), Some(taps)).await;
    let reply = send(
        harness.address,
        "/openai/chat/completions",
        &[
            ("authorization", &format!("Bearer {}", harness.token)),
            ("content-type", "application/json"),
        ],
        r#"{"model":"gpt-mock-g_d1_stream_and_tool","stream":true,"stream_options":{"include_usage":true},"tools":[{"type":"function","function":{"name":"bash","parameters":{}}}],"messages":[{"role":"user","content":"list the directory"}]}"#,
    )
    .await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let seen = seen.lock().unwrap();
    assert_eq!(seen.bytes, reply.body.len());
    assert_eq!(seen.outcomes, [Outcome::Complete]);
}

fn recording() -> (Arc<std::sync::Mutex<Seen>>, Arc<TapFactory>) {
    let seen = Arc::new(std::sync::Mutex::new(Seen::default()));
    let shared = Arc::clone(&seen);
    let taps: Arc<TapFactory> =
        Arc::new(move |_| Box::new(Recording(Arc::clone(&shared))) as Box<dyn Tap>);
    (seen, taps)
}

fn take(seen: &std::sync::Mutex<Seen>) -> Seen {
    std::mem::take(&mut *seen.lock().unwrap())
}

/// #192 review: `finish` runs once on every path: a non-streamed answer
/// (which hyper stops polling after its last frame) is `Complete`; so are
/// a redirect and an auth refusal, with their status; a silent provider is
/// `TimedOut`; a client that leaves mid-stream is `ClientAborted`.
#[tokio::test]
async fn every_response_finishes_its_tap_once() {
    let (seen, taps) = recording();
    let config = GatewayConfig {
        first_byte_timeout_seconds: 1,
        ..GatewayConfig::default()
    };
    let harness = start_with("local", None, config, Some(taps)).await;
    let anthropic = [
        ("x-api-key", harness.token.as_str()),
        ("content-type", "application/json"),
        ("anthropic-version", "2023-06-01"),
    ];
    for (scenario, status) in [
        ("smoke", 200),
        ("upstream_redirect", 307),
        ("upstream_auth_echo", 401),
    ] {
        let model = format!("claude-mock-{scenario}");
        send(
            harness.address,
            "/anthropic/v1/messages",
            &anthropic,
            &anthropic_body(&model, false),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let seen = take(&seen);
        assert_eq!(
            (seen.statuses, seen.outcomes),
            (vec![status], vec![Outcome::Complete]),
            "{scenario}"
        );
    }
    let bearer = format!("Bearer {}", harness.token);
    let openai = [
        ("authorization", bearer.as_str()),
        ("content-type", "application/json"),
    ];
    let reply = send(
        harness.address,
        "/compat/stall/chat/completions",
        &openai,
        r#"{"model":"m","messages":[]}"#,
    )
    .await;
    assert_eq!(reply.status, 504);
    assert_eq!(take(&seen).outcomes, [Outcome::TimedOut]);

    // The trickle provider sends one chunk and then nothing: read it, leave.
    let mut stream = TcpStream::connect(harness.address).await.unwrap();
    let body = r#"{"model":"m","stream":true,"messages":[]}"#;
    stream
        .write_all(
            format!(
                "POST /compat/trickle/chat/completions HTTP/1.1\r\nhost: x\r\n\
                 authorization: {bearer}\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut buf = vec![0_u8; 4096];
    let mut got = String::new();
    while !got.contains("hello") {
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0);
        got.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    drop(stream);
    assert_eq!(finished(&seen).await, [Outcome::ClientAborted]);

    // Refused before anything is sent: `NotSent`.
    let (seen, taps) = recording();
    let public = start_with("public", None, GatewayConfig::default(), Some(taps)).await;
    let key = [
        ("x-api-key", public.token.as_str()),
        ("content-type", "application/json"),
        ("anthropic-version", "2023-06-01"),
    ];
    let reply = send(
        public.address,
        "/anthropic/v1/messages",
        &key,
        &anthropic_body("claude-mock-smoke", false),
    )
    .await;
    assert_eq!(reply.status, 502);
    assert_eq!(take(&seen).outcomes, [Outcome::NotSent]);
}

fn take_outcomes_len(seen: &std::sync::Mutex<Seen>) -> usize {
    seen.lock().unwrap().outcomes.len()
}

/// The tap's outcomes once it has finished (within 5 s), taken.
async fn finished(seen: &std::sync::Mutex<Seen>) -> Vec<Outcome> {
    let since = std::time::Instant::now();
    while take_outcomes_len(seen) == 0 {
        assert!(
            since.elapsed() < Duration::from_secs(5),
            "the tap never finished"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    take(seen).outcomes
}

/// #192 review: an error body that echoes the key is replaced end to end; a
/// long error body is cut to 64 KiB, not dropped.
#[tokio::test]
async fn error_bodies_never_carry_a_key_and_are_cut() {
    let harness = start("local", None, GatewayConfig::default()).await;
    let headers = [
        ("x-api-key", harness.token.as_str()),
        ("content-type", "application/json"),
        ("anthropic-version", "2023-06-01"),
    ];
    let echoed = send(
        harness.address,
        "/anthropic/v1/messages",
        &headers,
        &anthropic_body("claude-mock-live_error_echo", false),
    )
    .await;
    assert_eq!(echoed.status, 500);
    assert_eq!(json(&echoed.body)["error"], "upstream_error");
    assert!(!echoed.body.contains(ANTHROPIC_KEY));
    let big = send(
        harness.address,
        "/anthropic/v1/messages",
        &headers,
        &anthropic_body("claude-mock-live_big_error", false),
    )
    .await;
    assert_eq!(big.status, 500);
    assert_eq!(big.body.len(), 64 * 1024, "cut, not emptied");
}

/// #192 review: Gemini's `?key=<token>` never reaches the provider; the
/// stored key does, in its header.
#[tokio::test]
async fn the_gemini_query_key_stays_at_the_gateway() {
    let harness = start("local", None, GatewayConfig::default()).await;
    let reply = send(
        harness.address,
        &format!(
            "/gemini/v1beta/models/gemini-mock-smoke:generateContent?key={}",
            harness.token
        ),
        &[("content-type", "application/json")],
        r#"{"contents":[{"role":"user","parts":[{"text":"ping"}]}]}"#,
    )
    .await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    let request = harness.mock.requests().pop().unwrap();
    assert!(request.auth.as_ref().unwrap().ok, "{request:?}");
    assert!(request.gateway_token_hits.is_empty(), "{request:?}");
    assert!(
        request.query.iter().all(|pair| !pair.starts_with("key=")),
        "{request:?}"
    );
}

/// #192 review: behind G8, the forwarder itself refuses a disabled
/// provider, so its key never leaves even if admission is bypassed.
#[tokio::test]
async fn the_forwarder_refuses_a_disabled_provider() {
    use andromeda_gateway::proxy::body::Prepared;
    use andromeda_gateway::proxy::route::parse_target;

    let harness = start("local", None, GatewayConfig::default()).await;
    let target =
        parse_target("POST", "/anthropic/v1/messages", harness.models.providers()).unwrap();
    let mut provider = harness
        .models
        .providers()
        .get(&andromeda_core::ProviderId::new("anthropic").unwrap())
        .unwrap()
        .clone();
    provider.enabled = false;
    let quota = Arc::new(tokio::sync::Semaphore::new(1))
        .acquire_owned()
        .await
        .unwrap();
    let admitted = andromeda_gateway::proxy::Admitted {
        target,
        provider,
        models: Arc::clone(&harness.models),
        prepared: Prepared {
            provider: andromeda_core::ProviderId::new("anthropic").unwrap(),
            family: andromeda_gateway::registry::Family::Anthropic,
            model: Some("claude-mock-smoke".into()),
            stream: false,
            body: anthropic_body("claude-mock-smoke", false).into_bytes(),
            limits: andromeda_gateway::proxy::body::OutputLimits::default(),
        },
        token: andromeda_gateway::TokenMatch {
            id: uuid::Uuid::new_v4(),
            label: TokenLabel::Lisa,
            uid: None,
            budget: None,
        },
        headers: http::HeaderMap::new(),
        remote: "127.0.0.1:1".parse().unwrap(),
        quota,
    };
    let response = harness.upstream.forward(admitted).await;
    assert_eq!(response.status(), 422);
    assert!(harness.mock.requests().is_empty(), "nothing was sent");
}

/// #192 re-review: a request that may have been written and got no answer is
/// `UpstreamError` (it may have been billed), never `NotSent`; an empty 200
/// is `Complete`, not an abort.
#[tokio::test]
async fn sent_but_unanswered_and_empty_answers_are_metered_right() {
    let (seen, taps) = recording();
    let harness = start_with("local", None, GatewayConfig::default(), Some(taps)).await;
    let bearer = format!("Bearer {}", harness.token);
    let headers = [
        ("authorization", bearer.as_str()),
        ("content-type", "application/json"),
    ];
    let reply = send(
        harness.address,
        "/compat/reset/chat/completions",
        &headers,
        r#"{"model":"m","messages":[]}"#,
    )
    .await;
    assert_eq!(reply.status, 502, "{}", reply.body);
    assert_eq!(json(&reply.body)["details"]["reason"], "upstream_reset");
    assert_eq!(take(&seen).outcomes, [Outcome::UpstreamError]);
    let reply = send(
        harness.address,
        "/compat/empty/chat/completions",
        &headers,
        r#"{"model":"m","messages":[]}"#,
    )
    .await;
    assert_eq!((reply.status, reply.body.as_str()), (200, ""));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(take(&seen).outcomes, [Outcome::Complete]);
}

/// Path, headers, body, and where the usage should be read from.
type Case<'a> = (String, &'a [(&'a str, &'a str)], String, Source);

/// T05-9: the usage tap reads what the providers report, through the real
/// forwarder, for all three families, streamed and whole (the mock's
/// `smoke` scenario reports 5 tokens in and 1 out).
#[tokio::test]
async fn usage_is_read_from_every_family_streamed_and_whole() {
    let metered: Arc<std::sync::Mutex<Vec<Metered>>> = Arc::default();
    let shared = Arc::clone(&metered);
    let pricing = andromeda_gateway::registry::Pricing::default();
    let taps: Arc<TapFactory> = Arc::new(move |request| {
        let shared = Arc::clone(&shared);
        Box::new(UsageTap::for_request(
            request,
            &pricing,
            Box::new(move |m| shared.lock().unwrap().push(m)),
        )) as Box<dyn Tap>
    });
    let harness = start_with("local", None, GatewayConfig::default(), Some(taps)).await;
    let bearer = format!("Bearer {}", harness.token);
    let anthropic = [
        ("x-api-key", harness.token.as_str()),
        ("content-type", "application/json"),
        ("anthropic-version", "2023-06-01"),
    ];
    let openai = [
        ("authorization", bearer.as_str()),
        ("content-type", "application/json"),
    ];
    let gemini_key = [
        ("x-goog-api-key", harness.token.as_str()),
        ("content-type", "application/json"),
    ];
    let contents = r#"{"contents":[{"role":"user","parts":[{"text":"ping"}]}]}"#;
    let cases: Vec<Case<'_>> = vec![
        ("/anthropic/v1/messages".into(), &anthropic, anthropic_body("claude-mock-smoke", false), Source::Body),
        ("/anthropic/v1/messages".into(), &anthropic, anthropic_body("claude-mock-smoke", true), Source::Stream),
        ("/openai/chat/completions".into(), &openai, r#"{"model":"gpt-mock-smoke","messages":[{"role":"user","content":"ping"}]}"#.into(), Source::Body),
        (
            "/openai/chat/completions".into(),
            &openai,
            r#"{"model":"gpt-mock-smoke","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"ping"}]}"#.into(),
            Source::Stream,
        ),
        ("/gemini/v1beta/models/gemini-mock-smoke:generateContent".into(), &gemini_key, contents.into(), Source::Body),
        ("/gemini/v1beta/models/gemini-mock-smoke:streamGenerateContent?alt=sse".into(), &gemini_key, contents.into(), Source::Stream),
    ];
    for (path, headers, body, source) in cases {
        let reply = send(harness.address, &path, headers, &body).await;
        assert_eq!(reply.status, 200, "{path}: {}", reply.body);
        // The tap finishes when hyper drops the body, after the reply.
        let mut m = None;
        for _ in 0..500 {
            m = metered.lock().unwrap().pop();
            if m.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let m = m.unwrap_or_else(|| panic!("{path}: nothing metered"));
        assert_eq!((m.source, m.outcome), (source, Outcome::Complete), "{path}");
        assert_eq!(
            (m.usage.requests, m.usage.tokens_in, m.usage.tokens_out),
            (1, 5, 1),
            "{path} {source:?}"
        );
    }
}

/// The audit log of the metered gateway: keeps its entries.
#[derive(Default)]
struct Audited(std::sync::Mutex<Vec<AuditEntry>>);

impl GatewayAudit for Audited {
    fn record(&self, entry: AuditEntry) -> AuditFuture<'_> {
        self.0.lock().unwrap().push(entry);
        Box::pin(async { Ok(()) })
    }
}

/// The ledger of the metered gateway: keeps its records.
#[derive(Default)]
struct Kept(std::sync::Mutex<Vec<ModelUsageRecord>>);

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

/// T05-10 end to end: the metering layer around the real forwarder records
/// what the provider reported under the id the client saw, and refuses a
/// model outside the routes before anything is sent.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one walk through ledger and audit")]
async fn the_metered_gateway_records_what_the_provider_reported() {
    let ledger = Arc::new(Kept::default());
    let audit = Arc::new(Audited::default());
    let harness = start_metered(
        Arc::clone(&ledger) as Arc<dyn UsageLedger>,
        Arc::clone(&audit) as Arc<dyn GatewayAudit>,
    )
    .await;
    let headers = [
        ("x-api-key", harness.token.as_str()),
        ("content-type", "application/json"),
        ("anthropic-version", "2023-06-01"),
    ];
    for stream in [false, true] {
        let reply = send(
            harness.address,
            "/anthropic/v1/messages",
            &headers,
            &anthropic_body("claude-mock-smoke", stream),
        )
        .await;
        assert_eq!(reply.status, 200, "{}", reply.body);
        let id = reply
            .head
            .lines()
            .find_map(|line| line.strip_prefix("x-andromeda-request-id: "))
            .unwrap()
            .to_owned();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let record = ledger.0.lock().unwrap().pop().expect("a record");
        assert_eq!(record.request_id.to_string(), id);
        assert_eq!(record.model.as_deref(), Some("claude-mock-smoke"));
        assert_eq!(
            (
                record.usage.requests,
                record.usage.tokens_in,
                record.usage.tokens_out
            ),
            (1, 5, 1)
        );
        assert_eq!(
            record.source,
            if stream { Source::Stream } else { Source::Body }
        );
    }
    let before = harness.mock.requests().len();
    let reply = send(
        harness.address,
        "/anthropic/v1/messages",
        &headers,
        &anthropic_body("claude-mock-other", false),
    )
    .await;
    assert_eq!(reply.status, 403, "{}", reply.body);
    assert_eq!(json(&reply.body)["details"]["reason"], "model_not_routed");
    assert_eq!(
        harness.mock.requests().len(),
        before,
        "nothing reached the provider"
    );
    assert_eq!(ledger.0.lock().unwrap().len(), 0);
    // The gateway's own answers for the provider's are audited with their
    // codes; every exchange carries the provider's request id.
    for (scenario, status) in [("upstream_redirect", 502), ("upstream_auth_echo", 401)] {
        let reply = send(
            harness.address,
            "/anthropic/v1/messages",
            &headers,
            &anthropic_body(&format!("claude-mock-{scenario}"), false),
        )
        .await;
        assert_eq!(reply.status, status, "{scenario}");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let entries = audit.0.lock().unwrap();
    let requests: Vec<&Value> = entries
        .iter()
        .filter(|entry| entry.kind == "model.request")
        .map(|entry| &entry.data)
        .collect();
    assert_eq!(requests.len(), 5);
    let ok: Vec<&&Value> = requests
        .iter()
        .filter(|data| data["outcome"] == "ok")
        .collect();
    assert_eq!(ok.len(), 2);
    for data in &ok {
        assert!(data["upstream_request_id"].is_string(), "{data}");
        assert!(data["latency_ms"]["first_byte"].is_u64());
        assert!(data["response_bytes"].as_u64().unwrap() > 0);
    }
    let refused = |code: &str| {
        requests
            .iter()
            .find(|data| data["error"] == code)
            .unwrap_or_else(|| panic!("{code}"))
    };
    assert_eq!(refused("forbidden")["reason"], "model_not_routed");
    assert_eq!(
        refused("upstream_unavailable")["reason"],
        "upstream_redirect"
    );
    assert_eq!(refused("upstream_unavailable")["status"], 502);
    assert_eq!(refused("upstream_auth_failed")["status"], 401);
    let all = format!("{entries:?}");
    assert!(!all.contains(ANTHROPIC_KEY) && !all.contains(&harness.token));
}

/// T05 §4.9: the emergency stop ends a stream in flight with an
/// `event: error` the SDK reports, metered as stopped. The stop comes once
/// the client has the first event, and the provider holds the rest for a
/// minute, so only the stop can end the stream in time.
#[tokio::test]
async fn the_emergency_stop_ends_a_stream_in_flight() {
    let (seen, taps) = recording();
    let harness = start_with("local", None, GatewayConfig::default(), Some(taps)).await;
    let headers = [
        ("x-api-key", harness.token.as_str()),
        ("content-type", "application/json"),
        ("anthropic-version", "2023-06-01"),
    ];
    let mut stream = write_request(
        harness.address,
        "/anthropic/v1/messages",
        &headers,
        &anthropic_body("claude-mock-held_stream", true),
    )
    .await;
    let raw = read_until(&mut stream, "event: message_start").await;
    harness.stop.set(true);
    let reply = read_reply(stream, raw).await;
    assert_eq!(reply.status, 200);
    assert!(
        reply.body.starts_with("event: message_start\n"),
        "{}",
        reply.body
    );
    assert!(
        reply.body.ends_with(
            "event: error\ndata: {\"error\":{\"message\":\"[andromeda:stopped] Andromeda is in emergency stop\",\"type\":\"api_error\"},\"type\":\"error\"}\n\n"
        ),
        "{}",
        reply.body
    );
    assert_eq!(
        reply.body.matches("event: ").count(),
        2,
        "the first event and the error, nothing the provider held: {}",
        reply.body
    );
    assert_eq!(finished(&seen).await, vec![Outcome::Stopped]);
}

/// T05 §4.9: a request the provider has but has not answered gets 503
/// `stopped` in the provider's shape before the provider answers, metered
/// as stopped. The stop comes once the request has reached the provider,
/// which holds its head for a minute.
#[tokio::test]
async fn the_emergency_stop_answers_a_request_waiting_for_its_head() {
    let (seen, taps) = recording();
    let harness = start_with("local", None, GatewayConfig::default(), Some(taps)).await;
    let token = harness.token.clone();
    let address = harness.address;
    let arrived = harness.mock.arrived();
    let waiting = tokio::spawn(async move {
        let headers = [
            ("x-api-key", token.as_str()),
            ("content-type", "application/json"),
            ("anthropic-version", "2023-06-01"),
        ];
        send(
            address,
            "/anthropic/v1/messages",
            &headers,
            &anthropic_body("claude-mock-held_head", false),
        )
        .await
    });
    let since = std::time::Instant::now();
    while harness.mock.arrived() == arrived {
        assert!(
            since.elapsed() < Duration::from_secs(30),
            "the request never reached the provider"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    harness.stop.set(true);
    let reply = waiting.await.unwrap();
    assert_eq!(reply.status, 503, "{}", reply.body);
    let body: Value = serde_json::from_str(&reply.body).unwrap();
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], "api_error");
    assert_eq!(body["andromeda"]["error"], "stopped");
    assert!(reply.head.contains("x-should-retry: false"));
    assert_eq!(finished(&seen).await, vec![Outcome::Stopped]);
    assert!(
        harness.mock.requests().is_empty(),
        "the provider never answered"
    );
}

/// T05 §4.9: a provider whose Anthropic stream breaks midway: the client
/// gets an `event: error` instead of a cut connection.
#[tokio::test]
async fn a_broken_anthropic_stream_ends_with_an_error_event() {
    let harness = start("local", None, GatewayConfig::default()).await;
    let headers = [
        ("x-api-key", harness.token.as_str()),
        ("content-type", "application/json"),
        ("anthropic-version", "2023-06-01"),
    ];
    let reply = send(
        harness.address,
        "/anthropic/v1/messages",
        &headers,
        &anthropic_body("claude-mock-late_break", true),
    )
    .await;
    assert_eq!(reply.status, 200);
    assert!(
        reply.body.contains("event: error\ndata: {\"error\":{\"message\":\"[andromeda:upstream_unavailable] the provider's stream broke"),
        "{}",
        reply.body
    );
}

/// The gateway's own part of an answer: the 00 shape, which a
/// provider-shaped refusal carries as `andromeda` with the message in the
/// family's own `error.message` (T05 §4.9).
fn ours(value: &Value) -> Value {
    let Some(mut ours) = value.get("andromeda").cloned() else {
        return value.clone();
    };
    if let Some(message) = value["error"]["message"].as_str() {
        let message = message.split_once("] ").map_or(message, |(_, rest)| rest);
        ours["message"] = Value::String(message.to_owned());
    }
    ours
}

/// #207 review: a request that reaches the forwarder after the stop was
/// set (it was queued at G13) is answered 503 and finishes `NotSent`, so it
/// is never charged; nothing reaches the provider.
#[tokio::test]
async fn a_request_stopped_before_it_is_sent_is_not_charged() {
    use andromeda_gateway::proxy::body::Prepared;
    use andromeda_gateway::proxy::route::parse_target;

    let (seen, taps) = recording();
    let harness = start_with("local", None, GatewayConfig::default(), Some(taps)).await;
    let target =
        parse_target("POST", "/anthropic/v1/messages", harness.models.providers()).unwrap();
    let provider = harness
        .models
        .providers()
        .get(&andromeda_core::ProviderId::new("anthropic").unwrap())
        .unwrap()
        .clone();
    let quota = Arc::new(tokio::sync::Semaphore::new(1))
        .acquire_owned()
        .await
        .unwrap();
    let admitted = andromeda_gateway::proxy::Admitted {
        target,
        provider,
        models: Arc::clone(&harness.models),
        prepared: Prepared {
            provider: andromeda_core::ProviderId::new("anthropic").unwrap(),
            family: andromeda_gateway::registry::Family::Anthropic,
            model: Some("claude-mock-smoke".into()),
            stream: false,
            body: anthropic_body("claude-mock-smoke", false).into_bytes(),
            limits: andromeda_gateway::proxy::body::OutputLimits::default(),
        },
        token: andromeda_gateway::TokenMatch {
            id: uuid::Uuid::new_v4(),
            label: TokenLabel::Lisa,
            uid: None,
            budget: None,
        },
        headers: http::HeaderMap::new(),
        remote: "127.0.0.1:1".parse().unwrap(),
        quota,
    };
    harness.stop.set(true);
    let response = harness.upstream.forward(admitted).await;
    assert_eq!(response.status(), 503);
    assert_eq!(take(&seen).outcomes, vec![Outcome::NotSent]);
    assert!(harness.mock.requests().is_empty(), "nothing was sent");
}

/// T05 §4.6.6: while the name resolves or the connection is made, nothing
/// has been sent and nothing can be billed. A client that leaves then, the
/// emergency stop and the first-byte timeout all finish the request
/// `NotSent`. Once a connection has the request it may have been: `stall`
/// accepts it and never answers.
#[tokio::test]
async fn nothing_is_charged_before_a_connection_has_the_request() {
    let config = GatewayConfig {
        first_byte_timeout_seconds: 2,
        ..GatewayConfig::default()
    };
    for (provider, stuck, sent) in [
        // The lookup never ends.
        ("mute", true, false),
        // TCP is accepted; the TLS handshake is never answered.
        ("mute", false, false),
        ("stall", false, true),
    ] {
        let when = |ended: Outcome| if sent { ended } else { Outcome::NotSent };
        let (seen, taps) = recording();
        let harness = start_with("local", None, config.clone(), Some(taps)).await;
        harness.resolver.stuck.store(stuck, Ordering::SeqCst);
        let path = format!("/compat/{provider}/chat/completions");
        let bearer = format!("Bearer {}", harness.token);
        let headers = [
            ("authorization", bearer.as_str()),
            ("content-type", "application/json"),
        ];
        let body = r#"{"model":"m","messages":[]}"#;
        let what = format!("{provider}, stuck lookup: {stuck}");

        let leaving = write_request(harness.address, &path, &headers, body).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        drop(leaving);
        assert_eq!(
            finished(&seen).await,
            [when(Outcome::ClientAborted)],
            "{what}"
        );

        let reply = send(harness.address, &path, &headers, body).await;
        assert_eq!(reply.status, 504, "{what}: {}", reply.body);
        assert_eq!(finished(&seen).await, [when(Outcome::TimedOut)], "{what}");

        let waiting = write_request(harness.address, &path, &headers, body).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        harness.stop.set(true);
        let reply = read_reply(waiting, Vec::new()).await;
        assert_eq!(reply.status, 503, "{what}: {}", reply.body);
        assert_eq!(finished(&seen).await, [when(Outcome::Stopped)], "{what}");
    }
}

/// A request given to a kept idle connection may have been written at
/// once: a client that leaves before the answer is charged, although no
/// connection was made for it.
#[tokio::test]
async fn a_request_on_a_kept_connection_counts_as_sent() {
    let (seen, taps) = recording();
    let harness = start_with("local", None, GatewayConfig::default(), Some(taps)).await;
    let headers = [
        ("x-api-key", harness.token.as_str()),
        ("content-type", "application/json"),
        ("anthropic-version", "2023-06-01"),
    ];
    let path = "/anthropic/v1/messages";
    let first = anthropic_body("claude-mock-smoke", false);
    assert_eq!(
        send(harness.address, path, &headers, &first).await.status,
        200
    );
    assert_eq!(finished(&seen).await, [Outcome::Complete]);
    // Let the finished connection reach the pool.
    tokio::time::sleep(Duration::from_millis(50)).await;
    // A new connection could not be made any more.
    harness.resolver.stuck.store(true, Ordering::SeqCst);
    let arrived = harness.mock.arrived();
    let held = anthropic_body("claude-mock-held_head", false);
    let leaving = write_request(harness.address, path, &headers, &held).await;
    let since = std::time::Instant::now();
    while harness.mock.arrived() == arrived {
        assert!(since.elapsed() < Duration::from_secs(30), "never arrived");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(leaving);
    assert_eq!(finished(&seen).await, [Outcome::ClientAborted]);
    assert_eq!(harness.resolver.lookups.load(Ordering::SeqCst), 1);
}

/// T05 §4.6.6: resolving the name is part of connecting: a resolver that
/// never answers ends at the connect timeout (502 `dns`), long before the
/// first-byte one.
#[tokio::test]
async fn a_lookup_that_never_ends_is_cut_at_the_connect_timeout() {
    let (seen, taps) = recording();
    let config = GatewayConfig {
        connect_timeout_seconds: 1,
        first_byte_timeout_seconds: 20,
        ..GatewayConfig::default()
    };
    let harness = start_with("local", None, config, Some(taps)).await;
    harness.resolver.stuck.store(true, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let reply = send(
        harness.address,
        "/compat/mute/chat/completions",
        &[
            ("authorization", &format!("Bearer {}", harness.token)),
            ("content-type", "application/json"),
        ],
        r#"{"model":"m","messages":[]}"#,
    )
    .await;
    assert_eq!(reply.status, 502, "{}", reply.body);
    assert_eq!(json(&reply.body)["details"]["reason"], "dns");
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(finished(&seen).await, [Outcome::NotSent]);
}

/// A secret file on a slow disk: writing metadata says it began, then waits
/// for the test (10 s at most), and notes whether the test answered.
struct SlowDisk {
    files: FileBackend,
    began: tokio::sync::mpsc::UnboundedSender<()>,
    go_on: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    answered: Arc<AtomicBool>,
}

impl SecretBackend for SlowDisk {
    fn kind(&self) -> BackendKind {
        self.files.kind()
    }
    fn writable_by(&self, principal: Principal) -> bool {
        self.files.writable_by(principal)
    }
    fn load_all(&self) -> Result<Vec<(SecretMeta, SecretValue)>, SecretError> {
        self.files.load_all()
    }
    fn put(&self, meta: &SecretMeta, value: &SecretValue) -> Result<(), SecretError> {
        self.files.put(meta, value)
    }
    fn update_meta(&self, meta: &SecretMeta) -> Result<(), SecretError> {
        let _ = self.began.send(());
        let waited = self
            .go_on
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(10));
        self.answered.store(waited.is_ok(), Ordering::SeqCst);
        self.files.update_meta(meta)
    }
    fn delete(&self, name: &SecretName) -> Result<bool, SecretError> {
        self.files.delete(name)
    }
}

/// A probe's `last_probe` is written (and another writer waited for) off
/// the async threads: the only one here goes on while the disk is slow.
#[tokio::test]
async fn a_probe_result_is_written_off_the_async_threads() {
    let harness = start_metered(Arc::new(Kept::default()), Arc::new(Audited::default())).await;
    let dir = tempfile::TempDir::new().unwrap();
    let (files, _) = FileBackend::open(&dir.path().join("secrets")).unwrap();
    let (began, mut writing) = tokio::sync::mpsc::unbounded_channel();
    let (go_on, waits) = std::sync::mpsc::channel();
    let answered = Arc::new(AtomicBool::new(false));
    let slow = SlowDisk {
        files,
        began,
        go_on: std::sync::Mutex::new(waits),
        answered: Arc::clone(&answered),
    };
    let secrets = Arc::new(SecretStore::open(Box::new(slow)).unwrap());
    let key = SecretName::new("anthropic_api_key").unwrap();
    secrets
        .put(
            key.clone(),
            SecretValue::new(ANTHROPIC_KEY.as_bytes().to_vec()).unwrap(),
            Principal::Operator,
            SecretSource::Stdin,
            Utc::now(),
        )
        .unwrap();
    let metering = Arc::clone(harness.metering.as_ref().unwrap());
    let prober = andromeda_gateway::probe::Prober::new(metering, Arc::clone(&secrets));
    let provider = andromeda_core::ProviderId::new("anthropic").unwrap();
    let (result, ()) = tokio::join!(
        prober.probe(
            &harness.models,
            &provider,
            None,
            Principal::Operator,
            Utc::now()
        ),
        async {
            writing.recv().await;
            let _ = go_on.send(());
        }
    );
    assert!(result.unwrap().ok);
    assert!(answered.load(Ordering::SeqCst), "the write held the thread");
    assert!(secrets.meta(&key).unwrap().last_probe.unwrap().ok);
}

/// T05-12 (T05 §4.11.3): probes through the metered gateway against the
/// mock: a model list (listed or not, Gemini's `models/` names), a chat
/// probe charged as an unattributed request, the 5 s cache, `last_probe`,
/// a key that is wrong or missing, a silent provider, and the endpoint's
/// refusals.
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one walk through every probe outcome against one mock"
)]
async fn probes_report_what_the_provider_said() {
    use andromeda_core::ProviderId;
    use andromeda_gateway::meter::Attribution;
    use andromeda_gateway::probe::Prober;
    use andromeda_gateway::secrets::ProbeErrorKind;

    let ledger = Arc::new(Kept::default());
    let audit = Arc::new(Audited::default());
    let harness = start_metered(
        Arc::clone(&ledger) as Arc<dyn UsageLedger>,
        Arc::clone(&audit) as Arc<dyn GatewayAudit>,
    )
    .await;
    let metering = Arc::clone(harness.metering.as_ref().unwrap());
    let prober = Prober::new(Arc::clone(&metering), Arc::clone(&harness.secrets));
    let id = |name: &str| ProviderId::new(name).unwrap();
    let now = Utc::now();

    let listed = prober
        .probe(
            &harness.models,
            &id("anthropic"),
            Some("claude-mock-smoke"),
            Principal::Operator,
            now,
        )
        .await
        .unwrap();
    assert!(listed.ok && listed.route_ok(), "{listed:?}");
    assert_eq!(
        (listed.http_status, listed.model_listed),
        (Some(200), Some(true))
    );
    let sample = listed.models_sample.clone().unwrap();
    assert!(sample.contains(&"claude-mock-smoke".to_owned()));
    assert!(sample.len() <= 50);
    let key = SecretName::new("anthropic_api_key").unwrap();
    let last = harness.secrets.meta(&key).unwrap().last_probe.unwrap();
    assert!(last.ok && last.http_status == Some(200));

    let unlisted = prober
        .probe(
            &harness.models,
            &id("anthropic"),
            Some("claude-nope"),
            Principal::Operator,
            now,
        )
        .await
        .unwrap();
    assert!(unlisted.ok && !unlisted.route_ok());
    assert_eq!(unlisted.model_listed, Some(false));

    let gemini = prober
        .probe(
            &harness.models,
            &id("gemini"),
            Some("gemini-mock-smoke"),
            Principal::Operator,
            now,
        )
        .await
        .unwrap();
    assert_eq!(gemini.model_listed, Some(true), "{gemini:?}");

    // A chat probe: one output token, charged as an unattributed request.
    let chat = prober
        .probe(
            &harness.models,
            &id("openai"),
            None,
            Principal::Operator,
            now,
        )
        .await
        .unwrap();
    assert!(chat.ok && chat.model_listed.is_none(), "{chat:?}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let records = ledger.0.lock().unwrap().clone();
    assert_eq!(
        records.len(),
        1,
        "the chat probe only; a list costs nothing"
    );
    assert_eq!(
        records[0].attribution,
        Attribution::Unattributed {
            label: TokenLabel::Probe
        }
    );
    assert_eq!(records[0].usage.requests, 1);

    // The cache: the same probe within 5 s does not ask again.
    let asked = harness.mock.requests().len();
    let again = prober
        .probe(
            &harness.models,
            &id("anthropic"),
            Some("claude-mock-smoke"),
            Principal::Operator,
            now,
        )
        .await
        .unwrap();
    assert_eq!(again, listed);
    assert_eq!(harness.mock.requests().len(), asked);

    // Each exchange is audited as the probe's.
    let audited = audit
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|entry| entry.data["token_label"] == "probe")
        .count();
    // One Anthropic list (for both of its models), Gemini's list, the chat.
    assert_eq!(audited, 3);

    // A wrong key: the provider refuses it, and `last_probe` says so.
    harness
        .secrets
        .put(
            key.clone(),
            SecretValue::new(b"sk-ant-wrong-0123456789".to_vec()).unwrap(),
            Principal::Operator,
            SecretSource::Stdin,
            Utc::now(),
        )
        .unwrap();
    let refused = prober
        .probe(
            &harness.models,
            &id("anthropic"),
            None,
            Principal::Operator,
            now,
        )
        .await
        .unwrap();
    assert!(!refused.ok);
    assert_eq!(refused.http_status, Some(401));
    assert_eq!(refused.error.unwrap().kind, ProbeErrorKind::AuthFailed);
    let last = harness.secrets.meta(&key).unwrap().last_probe.unwrap();
    assert!(!last.ok);

    // No key: nothing is sent.
    harness.secrets.delete(&key, Principal::Operator).unwrap();
    let asked = harness.mock.requests().len();
    let missing = prober
        .probe(
            &harness.models,
            &id("anthropic"),
            Some("claude-x"),
            Principal::Operator,
            now,
        )
        .await
        .unwrap();
    assert_eq!(missing.error.unwrap().kind, ProbeErrorKind::SecretMissing);
    assert_eq!(harness.mock.requests().len(), asked);

    // A provider that never answers: the probe's own time limit.
    let quick = Prober::new(Arc::clone(&metering), Arc::clone(&harness.secrets))
        .with_timeout(Duration::from_millis(300));
    let silent = quick
        .probe(
            &harness.models,
            &id("stall"),
            None,
            Principal::Operator,
            now,
        )
        .await
        .unwrap();
    assert_eq!(silent.error.unwrap().kind, ProbeErrorKind::Timeout);

    // The endpoint: a bad body, an unknown provider, and the sample only
    // for the operator and the host.
    let bad = prober
        .handle(
            &harness.models,
            br#"{"provider":"gemini","x":1}"#,
            Principal::Operator,
            now,
        )
        .await
        .unwrap_err();
    assert_eq!((bad.status, bad.code), (400, "bad_request"));
    let unknown = prober
        .handle(
            &harness.models,
            br#"{"provider":"nobody"}"#,
            Principal::Operator,
            now,
        )
        .await
        .unwrap_err();
    assert_eq!((unknown.status, unknown.code), (422, "provider_unknown"));
    for (caller, sample) in [(Principal::Harness, false), (Principal::Operator, true)] {
        let reply = prober
            .handle(
                &harness.models,
                br#"{"provider":"gemini","model":"gemini-mock-smoke"}"#,
                caller,
                now,
            )
            .await
            .unwrap();
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body.models_sample.is_some(), sample, "{caller:?}");
    }
}

/// #210 review: a probe is audited under its caller; the harness's probes
/// pass route admission (G11) like its requests, the operator's do not;
/// a replaced key is probed again at once; a `models` probe lists once for
/// every model; a disabled provider and a key replaced mid-probe write
/// nothing.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one walk through the review's cases")]
async fn probes_are_the_callers_and_the_cache_follows_the_key() {
    use andromeda_core::ProviderId;
    use andromeda_gateway::probe::Prober;
    use andromeda_gateway::secrets::ProbeErrorKind;

    let ledger = Arc::new(Kept::default());
    let audit = Arc::new(Audited::default());
    let harness = start_metered(
        Arc::clone(&ledger) as Arc<dyn UsageLedger>,
        Arc::clone(&audit) as Arc<dyn GatewayAudit>,
    )
    .await;
    let metering = Arc::clone(harness.metering.as_ref().unwrap());
    let prober = Prober::new(Arc::clone(&metering), Arc::clone(&harness.secrets));
    let id = |name: &str| ProviderId::new(name).unwrap();
    let now = Utc::now();

    // The audit names the caller.
    for caller in [Principal::Operator, Principal::Host] {
        let reply = prober
            .handle(
                &harness.models,
                br#"{"provider":"anthropic","model":"claude-mock-smoke"}"#,
                caller,
                now,
            )
            .await
            .unwrap();
        assert!(reply.body.ok, "{caller:?}");
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let principals: Vec<Principal> = audit
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|entry| entry.data["token_label"] == "probe")
        .map(|entry| entry.principal)
        .collect();
    assert_eq!(principals, [Principal::Operator], "the second was cached");

    // G11: the openai chat probe's model is in no route. The operator's
    // probe asks anyway; the harness's is refused before anything is sent,
    // and leaves the key's `last_probe` alone (#210 re-review): the key was
    // not tested, so it must not show as failed.
    let openai_key = andromeda_core::SecretName::new("openai_api_key").unwrap();
    let last_before = harness.secrets.meta(&openai_key).unwrap().last_probe;
    let asked = harness.mock.requests().len();
    let refused = prober
        .probe(
            &harness.models,
            &id("openai"),
            None,
            Principal::Harness,
            now,
        )
        .await
        .unwrap();
    assert!(!refused.ok, "{refused:?}");
    assert_eq!(
        harness.mock.requests().len(),
        asked,
        "nothing reached the provider"
    );
    assert_eq!(
        harness.secrets.meta(&openai_key).unwrap().last_probe,
        last_before,
        "a probe the gateway refused itself is not the key's last probe"
    );
    // G11 is skipped for the people and the kernel only: a tool or a viewer
    // is admitted as a route too (an allowlist, #210 re-review).
    for caller in [Principal::Tool, Principal::Viewer] {
        let refused = prober
            .probe(&harness.models, &id("openai"), None, caller, now)
            .await
            .unwrap();
        assert!(!refused.ok, "{caller:?}: {refused:?}");
        assert_eq!(harness.mock.requests().len(), asked, "{caller:?}");
    }
    let operator = prober
        .probe(
            &harness.models,
            &id("openai"),
            None,
            Principal::Operator,
            now,
        )
        .await
        .unwrap();
    assert!(operator.ok, "{operator:?}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let harness_entry = audit
        .0
        .lock()
        .unwrap()
        .iter()
        .find(|entry| entry.principal == Principal::Harness && entry.data["token_label"] == "probe")
        .map(|entry| entry.data.clone())
        .expect("the harness's refused probe is audited as the harness's");
    assert_eq!(harness_entry["reason"], "model_not_routed");

    // One list for every model of a `models` probe within 5 s.
    let lists = || {
        harness
            .mock
            .requests()
            .iter()
            .filter(|request| request.host == "generativelanguage.googleapis.com")
            .count()
    };
    let before = lists();
    let known = prober
        .probe(
            &harness.models,
            &id("gemini"),
            Some("gemini-mock-smoke"),
            Principal::Operator,
            now,
        )
        .await
        .unwrap();
    let other = prober
        .probe(
            &harness.models,
            &id("gemini"),
            Some("gemini-nope"),
            Principal::Operator,
            now,
        )
        .await
        .unwrap();
    assert_eq!(lists(), before + 1, "one list for both models");
    assert_eq!(
        (known.model_listed, other.model_listed),
        (Some(true), Some(false))
    );
    assert_eq!(other.model.as_deref(), Some("gemini-nope"));

    // A replaced key is probed again at once, the same model too.
    let key = SecretName::new("anthropic_api_key").unwrap();
    let anthropic = || {
        harness
            .mock
            .requests()
            .iter()
            .filter(|request| request.host == "api.anthropic.com")
            .count()
    };
    let before = anthropic();
    harness
        .secrets
        .put(
            key.clone(),
            SecretValue::new(b"sk-ant-wrong-0123456789".to_vec()).unwrap(),
            Principal::Operator,
            SecretSource::Stdin,
            Utc::now(),
        )
        .unwrap();
    let replaced = prober
        .probe(
            &harness.models,
            &id("anthropic"),
            Some("claude-mock-smoke"),
            Principal::Operator,
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        anthropic(),
        before + 1,
        "not the cached answer of the old key"
    );
    assert!(!replaced.ok);
    assert_eq!(replaced.error.unwrap().kind, ProbeErrorKind::AuthFailed);

    // A disabled provider: nothing is sent, nothing is written.
    let disabled = andromeda_gateway::registry::compile_models(
        "schema = 1\n[[provider]]\nid = \"anthropic\"\ndisplay_name = \"Anthropic\"\nfamily = \"anthropic\"\n\
         base_url = \"https://api.anthropic.com\"\nsecret = \"anthropic_api_key\"\n\
         auth = { header = \"x-api-key\", value = \"{secret}\" }\nenabled = false\n",
        None,
        None,
        &SecretIndex::default(),
    )
    .unwrap()
    .0;
    let asked = harness.mock.requests().len();
    let before = harness.secrets.meta(&key).unwrap().last_probe;
    let off = prober
        .probe(
            &Arc::new(disabled),
            &id("anthropic"),
            None,
            Principal::Operator,
            Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(off.error.unwrap().kind, ProbeErrorKind::Disabled);
    assert_eq!(harness.mock.requests().len(), asked);
    assert_eq!(harness.secrets.meta(&key).unwrap().last_probe, before);

    // A key replaced while the probe runs: its result is not written. The
    // OpenAI probe is a chat; `fault_stall` answers after 300 ms.
    let openai_key = SecretName::new("openai_api_key").unwrap();
    let replace = || {
        harness
            .secrets
            .put(
                openai_key.clone(),
                SecretValue::new(OPENAI_KEY.as_bytes().to_vec()).unwrap(),
                Principal::Operator,
                SecretSource::Stdin,
                Utc::now(),
            )
            .unwrap();
    };
    // Control: left alone, the stalled probe writes its result.
    replace();
    let control = prober
        .probe(
            &harness.models,
            &id("openai"),
            Some("gpt-mock-fault_stall"),
            Principal::Operator,
            Utc::now(),
        )
        .await
        .unwrap();
    assert!(control.ok, "{control:?}");
    assert!(
        harness
            .secrets
            .meta(&openai_key)
            .unwrap()
            .last_probe
            .is_some()
    );
    replace();
    let racing = {
        let prober = Prober::new(Arc::clone(&metering), Arc::clone(&harness.secrets));
        let models = Arc::clone(&harness.models);
        tokio::spawn(async move {
            prober
                .probe(
                    &models,
                    &id("openai"),
                    Some("gpt-mock-fault_stall"),
                    Principal::Operator,
                    Utc::now(),
                )
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    replace();
    let raced = racing.await.unwrap().unwrap();
    assert!(raced.ok, "the provider answered: {raced:?}");
    assert_eq!(
        harness.secrets.meta(&openai_key).unwrap().last_probe,
        None,
        "the key replaced mid-probe has no probe of the one before"
    );
}

/// T05-14: a reload applies to new requests at once, while a request in
/// flight finishes on the generation it started with; LISA's environment
/// changes, and `lisa` is to restart, only when the routes do.
#[tokio::test]
async fn a_reload_applies_to_new_requests_only() {
    use andromeda_gateway::config::SecretsConfig;
    use andromeda_gateway::registry::LisaModelEnv;
    use andromeda_gateway::reload::reload;

    let ledger = Arc::new(Kept::default());
    let audit = Arc::new(Audited::default());
    let harness = start_metered(
        Arc::clone(&ledger) as Arc<dyn UsageLedger>,
        Arc::clone(&audit) as Arc<dyn GatewayAudit>,
    )
    .await;
    let metering = Arc::clone(harness.metering.as_ref().unwrap());
    let deploy = andromeda_gateway::GatewayDeploy::new(
        "127.0.0.1:7780",
        SecretsConfig::default(),
        GatewayConfig::default(),
    )
    .unwrap();
    let running = LisaModelEnv::build(&harness.models, &deploy);
    let token = harness.token.clone();
    let address = harness.address;
    let before = harness.mock.requests().len();
    let streaming = tokio::spawn(async move {
        let headers = [
            ("x-api-key", token.as_str()),
            ("content-type", "application/json"),
            ("anthropic-version", "2023-06-01"),
        ];
        send(
            address,
            "/anthropic/v1/messages",
            &headers,
            &anthropic_body("claude-mock-slow_stream", true),
        )
        .await
    });
    // In flight once the provider has it (#213 review: not a fixed sleep).
    for _ in 0..1000 {
        if harness.mock.requests().len() > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(harness.mock.requests().len() > before, "the stream started");
    // The next generation has no routes.
    let next = compile_models(
        &harness.registry_text,
        None,
        Some("schema = 1\n"),
        &SecretIndex::default(),
    )
    .unwrap()
    .0;
    let outcome = reload(
        &harness.gateway,
        &metering,
        &deploy,
        running.digest(),
        next,
        Budgets::default(),
    );
    assert!(outcome.lisa_env_changed, "LISA_MODEL is gone");
    let headers = [
        ("x-api-key", harness.token.as_str()),
        ("content-type", "application/json"),
        ("anthropic-version", "2023-06-01"),
    ];
    let refused = send(
        harness.address,
        "/anthropic/v1/messages",
        &headers,
        &anthropic_body("claude-mock-smoke", false),
    )
    .await;
    assert_eq!(refused.status, 403, "{}", refused.body);
    assert_eq!(json(&refused.body)["details"]["reason"], "no_routes");
    let streamed = streaming.await.unwrap();
    assert_eq!(streamed.status, 200);
    assert!(
        streamed.body.contains("message_stop"),
        "the old generation's request finished: {}",
        streamed.body
    );
    // The same generation again: nothing for LISA to pick up.
    let same = compile_models(
        &harness.registry_text,
        None,
        Some("schema = 1\n"),
        &SecretIndex::default(),
    )
    .unwrap()
    .0;
    let again = reload(
        &harness.gateway,
        &metering,
        &deploy,
        outcome.lisa_env.digest(),
        same,
        Budgets::default(),
    );
    assert!(!again.lisa_env_changed);
}

/// T05-14 (#213 review): the probe cache keys on the registry a result was
/// made with. Within its 5 s the same generation is answered from it; a new
/// one asks the provider again, with no `forget` to call.
#[tokio::test]
async fn the_probe_cache_does_not_cross_generations() {
    let ledger = Arc::new(Kept::default());
    let audit = Arc::new(Audited::default());
    let harness = start_metered(
        Arc::clone(&ledger) as Arc<dyn UsageLedger>,
        Arc::clone(&audit) as Arc<dyn GatewayAudit>,
    )
    .await;
    let metering = Arc::clone(harness.metering.as_ref().unwrap());
    let prober =
        andromeda_gateway::probe::Prober::new(Arc::clone(&metering), Arc::clone(&harness.secrets));
    let anthropic = andromeda_core::ProviderId::new("anthropic").unwrap();
    let asked = || harness.mock.requests().len();
    let now = Utc::now();
    let old = Arc::clone(&harness.models);
    prober
        .probe(&old, &anthropic, None, Principal::Operator, now)
        .await
        .unwrap();
    let after_first = asked();
    prober
        .probe(&old, &anthropic, None, Principal::Operator, now)
        .await
        .unwrap();
    assert_eq!(asked(), after_first, "the same generation: cached");
    let newer = Arc::new(
        compile_models(&harness.registry_text, None, None, &SecretIndex::default())
            .unwrap()
            .0,
    );
    prober
        .probe(&newer, &anthropic, None, Principal::Operator, now)
        .await
        .unwrap();
    assert_eq!(asked(), after_first + 1, "a new generation asks again");
}

/// A coordinator finding (item 39): a `models` probe's list request names no
/// model, so G11 never saw the probed one, and the harness was told
/// `model_listed` for any name, routed or not. Now, for a caller admitted
/// as a route, the list request carries the probed model:
/// - unrouted: refused before anything is sent, audited as the harness's
///   (`model_not_routed`); the result has no `model_listed`, and the key's
///   `last_probe` is left alone;
/// - routed: listed as before;
/// - no model: the list alone, nothing to judge;
/// - the operator's probe of the same unrouted model is still asked (G11 is
///   not its), and its cached list never answers the harness.
#[tokio::test]
async fn a_harness_list_probe_is_route_admitted_by_its_model() {
    use andromeda_core::ProviderId;
    use andromeda_gateway::probe::Prober;

    let ledger = Arc::new(Kept::default());
    let audit = Arc::new(Audited::default());
    let harness = start_metered(
        Arc::clone(&ledger) as Arc<dyn UsageLedger>,
        Arc::clone(&audit) as Arc<dyn GatewayAudit>,
    )
    .await;
    let metering = Arc::clone(harness.metering.as_ref().unwrap());
    let prober = Prober::new(Arc::clone(&metering), Arc::clone(&harness.secrets));
    let anthropic = ProviderId::new("anthropic").unwrap();
    let now = Utc::now();
    let lists = || {
        harness
            .mock
            .requests()
            .iter()
            .filter(|request| request.host == "api.anthropic.com")
            .count()
    };
    let key = SecretName::new("anthropic_api_key").unwrap();

    // The operator's list (G11 is not its) is cached for every model.
    let operator = prober
        .probe(
            &harness.models,
            &anthropic,
            Some("claude-not-routed"),
            Principal::Operator,
            now,
        )
        .await
        .unwrap();
    assert!(operator.ok, "{operator:?}");
    assert!(operator.model_listed.is_some(), "{operator:?}");
    let last_probe = harness.secrets.meta(&key).unwrap().last_probe;

    // The harness, an unrouted model: refused, nothing sent, nothing listed.
    let before = lists();
    let refused = prober
        .probe(
            &harness.models,
            &anthropic,
            Some("claude-not-routed"),
            Principal::Harness,
            now,
        )
        .await
        .unwrap();
    assert!(!refused.ok, "{refused:?}");
    assert_eq!(refused.model_listed, None, "{refused:?}");
    assert_eq!(lists(), before, "nothing reached the provider");
    assert_eq!(
        harness.secrets.meta(&key).unwrap().last_probe,
        last_probe,
        "a probe the gateway refused itself is not the key's last probe"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    let entry = audit
        .0
        .lock()
        .unwrap()
        .iter()
        .find(|entry| {
            entry.principal == Principal::Harness
                && entry.data["token_label"] == "probe"
                && entry.data["reason"] == "model_not_routed"
        })
        .map(|entry| entry.data.clone())
        .expect("the harness's refused list probe is audited as the harness's");
    assert_eq!(entry["model"], "claude-not-routed");

    // The harness, the routed model: the list, and the model in it.
    let routed = prober
        .probe(
            &harness.models,
            &anthropic,
            Some("claude-mock-smoke"),
            Principal::Harness,
            now,
        )
        .await
        .unwrap();
    assert!(routed.ok, "{routed:?}");
    assert_eq!(routed.model_listed, Some(true), "{routed:?}");

    // The harness, no model: the list alone, nothing to judge or claim.
    let bare = prober
        .probe(&harness.models, &anthropic, None, Principal::Harness, now)
        .await
        .unwrap();
    assert!(bare.ok, "{bare:?}");
    assert_eq!(bare.model_listed, None, "{bare:?}");

    // Asked again within 5 s, the unrouted model is still refused: no list
    // fetched for another model (or by the operator) answers it.
    let again = prober
        .probe(
            &harness.models,
            &anthropic,
            Some("claude-not-routed"),
            Principal::Harness,
            now,
        )
        .await
        .unwrap();
    assert!(!again.ok, "{again:?}");
    assert_eq!(again.model_listed, None, "{again:?}");
}
