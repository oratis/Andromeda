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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use andromeda_core::{Principal, SecretName};
use andromeda_gateway::proxy::{Forward, Gateway, GatewayParts, PeerUid};
use andromeda_gateway::registry::compile_models;
use andromeda_gateway::upstream::{Client, Outcome, Resolve, Roots, Tap, TapFactory, Upstream};
use andromeda_gateway::{
    FileBackend, GatewayConfig, SecretIndex, SecretSource, SecretStore, SecretValue, TokenLabel,
    TokenStore,
};
use andromeda_mock_upstream::{HOSTS, Mock, scenario, serve, tls, upstream};
use chrono::Utc;
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const ANTHROPIC_KEY: &str = "sk-ant-ANDROMEDA-CANARY-0123456789abcdef";
const OPENAI_KEY: &str = "sk-oai-ANDROMEDA-CANARY-0123456789abcdef";
const PEER: u32 = 1001;

/// Maps every name to `127.0.0.1` on the asked port, counting lookups (one
/// per new connection).
struct Loopback(AtomicUsize);

impl Resolve for Loopback {
    fn resolve(
        &self,
        _: &str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + '_>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]) })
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
fn registry(mock_port: u16, network: &str, stall_port: u16, trickle_port: u16) -> String {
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

[[provider]]
id = "stall"
display_name = "Stall"
family = "openai"
base_url = "http://127.0.0.1:{stall_port}/v1"
network = "local"
require_stream_usage = false

[[provider]]
id = "trickle"
display_name = "Trickle"
family = "openai"
base_url = "http://127.0.0.1:{trickle_port}/v1"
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
    let dir = tempfile::TempDir::new().unwrap();
    let pki = tls::generate(HOSTS).unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, &pki.ca_pem).unwrap();
    let keys = Mock::parse_keys(&format!(
        "schema = 1\n[keys]\n\"api.anthropic.com\" = \"{ANTHROPIC_KEY}\"\n\"api.openai.com\" = \"{OPENAI_KEY}\"\n"
    ))
    .unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/mock-upstream/scenarios");
    let mock = Mock::new(scenario::load_dir(&root).unwrap(), keys);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = listener.local_addr().unwrap().port();
    let app = upstream(Arc::clone(&mock));
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&pki.server));
    tokio::spawn(async move { match serve::tls(listener, app, acceptor).await {} });
    let (stall_port, trickle_port) = fake_providers().await;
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
    let models = compile_models(
        &registry(mock_port, network, stall_port, trickle_port),
        None,
        None,
        &SecretIndex::default(),
    )
    .unwrap()
    .0;
    let resolver = Arc::new(Loopback(AtomicUsize::new(0)));
    let roots = roots.unwrap_or_else(|| Roots::load(Some(&ca)));
    let client = Client::new(
        roots,
        Arc::clone(&resolver) as Arc<dyn Resolve>,
        Duration::from_secs(config.connect_timeout_seconds),
    );
    let mut forward = Upstream::new(client, Arc::clone(&secrets), config.clone());
    if let Some(taps) = taps {
        forward = forward.with_taps(taps);
    }
    let gateway = Gateway::new(GatewayParts {
        config,
        models: Arc::new(models),
        tokens: Arc::new(tokens),
        secrets,
        peer: Some(Arc::new(FixedPeer)),
        forward: Arc::new(forward) as Arc<dyn Forward>,
        handoff: None,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(gateway.serve(listener));
    Harness {
        address,
        token,
        mock,
        resolver,
        _dir: dir,
    }
}

/// Two plain-HTTP providers on loopback: one accepts and never answers, the
/// other sends a streamed head and one chunk, then stops. Returns their
/// ports.
async fn fake_providers() -> (u16, u16) {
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

    (stall_port, trickle_port)
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

/// One request on its own connection; reads the whole response.
async fn send(address: SocketAddr, path: &str, headers: &[(&str, &str)], body: &str) -> Reply {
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

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|_| panic!("not JSON: {text:?}"))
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
    assert_eq!(harness.resolver.0.load(Ordering::SeqCst), 1);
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
    outcomes: Vec<Outcome>,
}

struct Recording(Arc<std::sync::Mutex<Seen>>);

impl Tap for Recording {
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
