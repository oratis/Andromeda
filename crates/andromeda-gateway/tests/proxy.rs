//! The gateway listener (T05-7) on a real loopback socket: G1–G9 in order,
//! the hand-off of proxy requests, and what reaches the forwarder.

use std::fmt::Write as _;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::{Principal, SecretName};
use andromeda_gateway::audit::{AuditEntry, AuditFuture, AuditPipe, GatewayAudit};
use andromeda_gateway::proxy::{
    Admitted, ConnectionSlot, Forward, Gateway, GatewayBody, GatewayParts, Handoff, PeerUid,
};
use andromeda_gateway::registry::{BUILTIN_PROVIDERS, compile_models};
use andromeda_gateway::upstream::StopSwitch;
use andromeda_gateway::{
    FileBackend, GatewayConfig, SecretIndex, SecretSource, SecretStore, SecretValue, TokenLabel,
    TokenStore,
};
use bytes::Bytes;
use chrono::Utc;
use http::Response;
use http_body_util::{BodyExt as _, Full};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const PEER: u32 = 1001;

/// Answers 200 with what it was given.
/// Answers 200 with what it was given, after holding the request (and so its
/// body quota) for `hold_ms`.
struct Echo(Mutex<Vec<Value>>, std::sync::atomic::AtomicU64);

impl Forward for Echo {
    fn forward(
        &self,
        request: Admitted,
    ) -> Pin<Box<dyn Future<Output = Response<GatewayBody>> + Send + '_>> {
        let debug = format!("{request:?}");
        let names: Vec<String> = request
            .headers
            .keys()
            .map(|n| n.as_str().to_owned())
            .collect();
        let seen = json!({
            "debug": debug,
            "headers": names,
            "query_key": request.target.query_key,
            "provider": request.prepared.provider.as_str(),
            "model": request.prepared.model,
            "stream": request.prepared.stream,
            "body": String::from_utf8_lossy(&request.prepared.body),
            "query": request.target.query,
            "label": request.token.label.as_str(),
        });
        self.0.lock().unwrap().push(seen.clone());
        let hold = Duration::from_millis(self.1.load(std::sync::atomic::Ordering::SeqCst));
        Box::pin(async move {
            tokio::time::sleep(hold).await;
            drop(request);
            Response::new(
                Full::new(Bytes::from(seen.to_string()))
                    .map_err(|never| match never {})
                    .boxed(),
            )
        })
    }
}

/// Claims CONNECT and absolute URIs, and answers with what it was handed.
struct Proxy;

impl Handoff for Proxy {
    fn claims(&self, request_line: &[u8]) -> bool {
        request_line.starts_with(b"CONNECT ")
            || request_line
                .split(|b| *b == b' ')
                .nth(1)
                .is_some_and(|t| t.starts_with(b"http://"))
    }

    /// Like T06's proxy: the gateway's place is kept until the whole head
    /// has arrived (where the real proxy checks credentials and takes its
    /// lease), then released.
    fn handle(
        &self,
        mut stream: TcpStream,
        already_read: Vec<u8>,
        slot: ConnectionSlot,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let mut head = already_read.clone();
            let mut chunk = [0_u8; 256];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut chunk).await {
                    Ok(n) if n > 0 => head.extend_from_slice(&chunk[..n]),
                    _ => return,
                }
            }
            slot.release();
            let body = format!("proxy got {} bytes", already_read.len());
            let _ = stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
            // Like a tunnel: open until the client goes away.
            let mut rest = [0_u8; 64];
            while matches!(stream.read(&mut rest).await, Ok(n) if n > 0) {}
        })
    }
}

struct FixedPeer(Option<u32>);

impl PeerUid for FixedPeer {
    fn peer_uid(&self, _: SocketAddr, _: SocketAddr) -> Option<u32> {
        self.0
    }
}

/// The audit log: keeps its entries.
#[derive(Default)]
struct Kept(Mutex<Vec<AuditEntry>>);

impl GatewayAudit for Kept {
    fn record(&self, entry: AuditEntry) -> AuditFuture<'_> {
        self.0.lock().unwrap().push(entry);
        Box::pin(async { Ok(()) })
    }
}

struct Harness {
    address: SocketAddr,
    token: String,
    gateway: Arc<Gateway>,
    seen: Arc<Echo>,
    audit: Arc<Kept>,
    pipe: Arc<AuditPipe>,
    _dir: tempfile::TempDir,
}

async fn start(peer: Option<u32>, config: GatewayConfig) -> Harness {
    let dir = tempfile::TempDir::new().unwrap();
    let (backend, _) = FileBackend::open(&dir.path().join("secrets")).unwrap();
    let (tokens, _) = TokenStore::open(&backend, Utc::now()).unwrap();
    let token = tokens
        .issue(TokenLabel::Lisa, Some(PEER), None, None, Utc::now())
        .unwrap()
        .value()
        .to_owned();
    let (backend, _) = FileBackend::open(&dir.path().join("secrets")).unwrap();
    let secrets = SecretStore::open(Box::new(backend)).unwrap();
    secrets
        .put(
            SecretName::new("anthropic_api_key").unwrap(),
            SecretValue::new(b"sk-ant-real-key".to_vec()).unwrap(),
            Principal::Operator,
            SecretSource::Stdin,
            Utc::now(),
        )
        .unwrap();
    secrets
        .put(
            SecretName::new("openrouter_api_key").unwrap(),
            SecretValue::new(b"sk-or-real-key".to_vec()).unwrap(),
            Principal::Operator,
            SecretSource::Stdin,
            Utc::now(),
        )
        .unwrap();
    let models = compile_models(BUILTIN_PROVIDERS, None, None, &SecretIndex::default())
        .unwrap()
        .0;
    secrets
        .put(
            SecretName::new("gemini_api_key").unwrap(),
            SecretValue::new(b"AIza-real-key".to_vec()).unwrap(),
            Principal::Operator,
            SecretSource::Stdin,
            Utc::now(),
        )
        .unwrap();
    let seen = Arc::new(Echo(Mutex::default(), std::sync::atomic::AtomicU64::new(0)));
    let audit = Arc::new(Kept::default());
    let pipe = AuditPipe::new(Arc::clone(&audit) as Arc<dyn GatewayAudit>);
    let gateway = Gateway::new(GatewayParts {
        config,
        models: Arc::new(models),
        tokens: Arc::new(tokens),
        secrets: Arc::new(secrets),
        peer: Some(Arc::new(FixedPeer(peer))),
        forward: Arc::clone(&seen) as Arc<dyn Forward>,
        handoff: Some(Arc::new(Proxy)),
        stop: StopSwitch::default(),
        audit: Arc::clone(&pipe),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(Arc::clone(&gateway).serve(listener));
    tokio::task::yield_now().await;
    Harness {
        address,
        token,
        gateway,
        seen,
        audit,
        pipe,
        _dir: dir,
    }
}

/// Sends raw bytes and reads until the server closes or answers once.
async fn exchange(address: SocketAddr, request: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut response = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut chunk))
            .await
            .expect("an answer within 15 s")
            .unwrap();
        if read == 0 {
            break;
        }
        response.extend_from_slice(&chunk[..read]);
        let text = String::from_utf8_lossy(&response);
        if let Some((head, body)) = text.split_once("\r\n\r\n")
            && let Some(length) = head.lines().find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length: ")
                    .map(str::to_owned)
            })
            && body.len() >= length.trim().parse::<usize>().unwrap()
        {
            break;
        }
    }
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default();
    (status, body)
}

fn post(path: &str, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut request = format!("POST {path} HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n");
    for (name, value) in headers {
        let _ = write!(request, "{name}: {value}\r\n");
    }
    let _ = write!(request, "content-length: {}\r\n\r\n{body}", body.len());
    request.into_bytes()
}

/// The gateway's own part of an answer: the 00 shape, which a
/// provider-shaped refusal carries as `andromeda` (T05 §4.9).
fn json_body(text: &str) -> Value {
    let value: Value = serde_json::from_str(text).unwrap_or_else(|_| panic!("not JSON: {text:?}"));
    ours(&value)
}

#[tokio::test]
async fn an_admitted_request_reaches_the_forwarder() {
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let body = r#"{"model":"claude-sonnet-4-5","stream":true,"messages":[]}"#;
    let (status, answer) = exchange(
        harness.address,
        &post(
            "/anthropic/v1/messages?beta=true",
            &[
                ("x-api-key", &harness.token),
                ("content-type", "application/json"),
            ],
            body,
        ),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    let seen = json_body(&answer);
    assert_eq!(seen["provider"], "anthropic");
    assert_eq!(seen["model"], "claude-sonnet-4-5");
    assert_eq!(seen["stream"], true);
    assert_eq!(seen["body"], body);
    assert_eq!(seen["query"], "beta=true");
    assert_eq!(seen["label"], "lisa");

    // `_auto` rewrites the model for the forwarder.
    let (status, answer) = exchange(
        harness.address,
        &post(
            "/compat/_auto/chat/completions",
            &[
                ("authorization", &format!("Bearer {}", harness.token)),
                ("content-type", "application/json"),
            ],
            r#"{"model":"@openrouter/x-ai/grok-4","messages":[]}"#,
        ),
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(
        json_body(&answer)["body"],
        r#"{"model":"x-ai/grok-4","messages":[]}"#
    );
}

/// Adversarial (G4): no token, an unknown token, another account's
/// connection, and a peer that cannot be identified are all 401, and none
/// reaches the forwarder.
#[tokio::test]
async fn tokens_are_checked_against_the_peer() {
    let body = r#"{"model":"claude-sonnet-4-5","messages":[]}"#;
    let json = ("content-type", "application/json");
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let fake = format!("agw_{}", "0".repeat(64));
    for headers in [vec![json], vec![json, ("x-api-key", fake.as_str())]] {
        let (status, answer) = exchange(
            harness.address,
            &post("/anthropic/v1/messages", &headers, body),
        )
        .await;
        assert_eq!(status, 401, "{answer}");
        assert_eq!(json_body(&answer)["error"], "principal_unknown");
    }
    for peer in [Some(PEER + 1), None] {
        let other = start(peer, GatewayConfig::default()).await;
        let (status, answer) = exchange(
            other.address,
            &post(
                "/anthropic/v1/messages",
                &[json, ("x-api-key", &other.token)],
                body,
            ),
        )
        .await;
        assert_eq!(status, 401, "peer {peer:?}: {answer}");
        assert!(other.seen.0.lock().unwrap().is_empty());
    }
    assert!(harness.seen.0.lock().unwrap().is_empty());
}

/// G3 before G4: an emergency stop answers 503 even with a valid token.
/// G9: a provider without a stored key is 422 `secret_missing`.
#[tokio::test]
async fn stop_and_missing_keys_are_answered_by_the_gateway() {
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let auth = format!("Bearer {}", harness.token);
    let request = post(
        "/openai/chat/completions",
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
        ],
        r#"{"model":"gpt-5","messages":[]}"#,
    );
    let (status, answer) = exchange(harness.address, &request).await;
    assert_eq!(status, 422, "{answer}");
    assert_eq!(json_body(&answer)["error"], "secret_missing");
    // T05 §4.9: in OpenAI's shape, with the fix in the message.
    let body: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(body["error"]["type"], "invalid_request_error");
    assert_eq!(body["error"]["code"], "secret_missing");
    assert_eq!(
        body["error"]["message"],
        "[andromeda:secret_missing] provider \"openai\" has no API key configured. \
         Operator: run \"andromeda keys add openai\" or \"andromeda setup\"."
    );
    harness.gateway.set_stopped(true).unwrap();
    let (status, answer) = exchange(harness.address, &request).await;
    assert_eq!(status, 503);
    assert_eq!(json_body(&answer)["error"], "stopped");
    assert!(harness.seen.0.lock().unwrap().is_empty());
    // T05 §4.9: the stop revoked every token; clearing it brings none back.
    harness.gateway.set_stopped(false).unwrap();
    let (status, answer) = exchange(harness.address, &request).await;
    assert_eq!(status, 401, "{answer}");
}

/// G6: the size limit holds with and without `content-length`, and a POST
/// must be JSON.
#[tokio::test]
async fn bodies_are_bounded_and_typed() {
    let config = GatewayConfig {
        request_body_bytes: 1024,
        body_memory_bytes: 4096,
        ..GatewayConfig::default()
    };
    let harness = start(Some(PEER), config).await;
    let key = ("x-api-key", harness.token.as_str());
    let big = format!(r#"{{"model":"m","pad":"{}"}}"#, "x".repeat(2000));
    let (status, answer) = exchange(
        harness.address,
        &post(
            "/anthropic/v1/messages",
            &[key, ("content-type", "application/json")],
            &big,
        ),
    )
    .await;
    assert_eq!(
        (status, json_body(&answer)["details"]["reason"].clone()),
        (400, json!("body_too_large"))
    );
    let chunked = format!(
        "POST /anthropic/v1/messages HTTP/1.1\r\nhost: x\r\nconnection: close\r\nx-api-key: {}\r\n\
         content-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{big}\r\n0\r\n\r\n",
        harness.token,
        big.len()
    );
    let (status, answer) = exchange(harness.address, chunked.as_bytes()).await;
    assert_eq!(
        (status, json_body(&answer)["details"]["reason"].clone()),
        (400, json!("body_too_large"))
    );
    let (status, answer) = exchange(
        harness.address,
        &post(
            "/anthropic/v1/messages",
            &[key, ("content-type", "text/plain")],
            "{}",
        ),
    )
    .await;
    assert_eq!(
        (status, json_body(&answer)["details"]["reason"].clone()),
        (400, json!("content_type"))
    );
    assert!(harness.seen.0.lock().unwrap().is_empty());
}

/// The shared listener (T05 §4.6.1): CONNECT and absolute URIs go to the
/// egress proxy with the bytes already read; anything else that is not
/// origin-form is 400; a proxy request later on a gateway connection is
/// refused too.
#[tokio::test]
async fn proxy_requests_are_handed_off() {
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let connect = b"CONNECT api.example.com:443 HTTP/1.1\r\nhost: api.example.com:443\r\n\r\n";
    let (status, answer) = exchange(harness.address, connect).await;
    assert_eq!(
        (status, answer),
        (200, format!("proxy got {} bytes", connect.len()))
    );
    let absolute = b"GET http://example.com/ HTTP/1.1\r\nhost: example.com\r\n\r\n";
    let (status, answer) = exchange(harness.address, absolute).await;
    assert_eq!(status, 200, "{answer}");
    let (status, _) = exchange(harness.address, b"GET ftp://x/ HTTP/1.1\r\n\r\n").await;
    assert_eq!(status, 400);
    let long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(9000));
    let (status, _) = exchange(harness.address, long.as_bytes()).await;
    assert_eq!(status, 400);
    // Kept alive: the second request is absolute-form inside hyper.
    let pipelined = format!(
        "GET /openai/models HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {}\r\n\r\n\
         GET http://example.com/ HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n",
        harness.token
    );
    let mut stream = TcpStream::connect(harness.address).await.unwrap();
    stream.write_all(pipelined.as_bytes()).await.unwrap();
    let mut all = String::new();
    tokio::time::timeout(Duration::from_secs(15), stream.read_to_string(&mut all))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(all.matches("HTTP/1.1 ").count(), 2, "{all}");
    assert!(all.contains("not a gateway request"), "{all}");
}

/// T11 §9 #13 (way 1): LISA's model call through its proxy agent, the line
/// `lisa-proxy-call.json` pins against LISA 016c44cf (absolute form to the
/// gateway's own origin, the proxy credential in `Proxy-Authorization`),
/// is the gateway's: the token decides, the forwarder gets it, the egress
/// hand-off never sees it, and the credential is not forwarded.
/// Adversarial: were it handed off (classified as the proxy's), the answer
/// would be the proxy's.
#[tokio::test]
async fn lisas_proxied_model_call_is_the_gateways() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../integrations/lisa/conformance/upgrade/lisa-proxy-call.json"
    ))
    .unwrap();
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let port = harness.address.port().to_string();
    let line = fixture["line"].as_str().unwrap().replace("<port>", &port);
    let body = r#"{"model":"claude-sonnet-4-5","messages":[]}"#;
    let request = format!(
        "{line}\r\nhost: 127.0.0.1:{port}\r\nproxy-authorization: Basic aGFybmVzcy14OnB3\r\n\
         x-api-key: {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{body}",
        harness.token,
        body.len()
    );
    let (status, answer) = exchange(harness.address, request.as_bytes()).await;
    assert_eq!(status, 200, "{answer}");
    assert!(!answer.starts_with("proxy got"), "{answer}");
    let seen = json_body(&answer);
    assert_eq!(seen["provider"], "anthropic");
    assert_eq!(seen["body"], body);
    let headers: Vec<&str> = seen["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h.as_str().unwrap())
        .collect();
    assert!(!headers.contains(&"proxy-authorization"), "{headers:?}");
    // Without the token, the proxy credential is no substitute: 401.
    let anonymous = format!(
        "{line}\r\nhost: 127.0.0.1:{port}\r\nproxy-authorization: Basic aGFybmVzcy14OnB3\r\n\
         content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let (status, answer) = exchange(harness.address, anonymous.as_bytes()).await;
    assert_eq!(status, 401, "{answer}");
    // `localhost` names the same origin.
    let named = String::from_utf8(post(
        &format!("http://localhost:{port}/anthropic/v1/messages"),
        &[
            ("x-api-key", &harness.token),
            ("content-type", "application/json"),
        ],
        body,
    ))
    .unwrap();
    let (status, answer) = exchange(harness.address, named.as_bytes()).await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(json_body(&answer)["provider"], "anthropic");
}

/// T11 §9 #13 (way 1), adversarial: nothing loops back into a local
/// service through the listener. `CONNECT` to the gateway's own origin or
/// any loopback address, and absolute form to another loopback port,
/// `localhost` elsewhere or `[::1]`, are 403 from the gateway, never handed
/// to the proxy; another host still is. On a kept-alive gateway
/// connection, a later absolute-form request to the own origin is served,
/// one to elsewhere is not the gateway's, one to loopback is 403.
#[tokio::test]
async fn loopback_destinations_never_reach_the_proxy() {
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let port = harness.address.port();
    let other = port.wrapping_add(1);
    for request in [
        format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\n\r\n"),
        format!("CONNECT localhost:{port} HTTP/1.1\r\nhost: localhost\r\n\r\n"),
        "CONNECT [::1]:22 HTTP/1.1\r\nhost: x\r\n\r\n".to_owned(),
        format!("GET http://127.0.0.1:{other}/ HTTP/1.1\r\nhost: x\r\n\r\n"),
        "GET http://localhost:6379/ HTTP/1.1\r\nhost: x\r\n\r\n".to_owned(),
        format!("GET http://[::1]:{port}/ HTTP/1.1\r\nhost: x\r\n\r\n"),
        format!("GET http://harness-x:pw@127.0.0.1:{port}/ HTTP/1.1\r\nhost: x\r\n\r\n"),
    ] {
        let (status, answer) = exchange(harness.address, request.as_bytes()).await;
        assert_eq!(status, 403, "{request}: {answer}");
        assert!(!answer.contains("proxy got"), "{request}: {answer}");
        assert_eq!(json_body(&answer)["error"], "forbidden", "{answer}");
    }
    let (status, answer) = exchange(
        harness.address,
        b"GET http://example.com/ HTTP/1.1\r\nhost: example.com\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    assert!(answer.starts_with("proxy got"), "{answer}");

    let pipelined = format!(
        "GET http://127.0.0.1:{port}/openai/models HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {token}\r\n\r\n\
         GET http://127.0.0.1:{port}/openai/models HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {token}\r\n\r\n\
         GET http://127.0.0.1:{other}/ HTTP/1.1\r\nhost: x\r\n\r\n\
         GET http://example.com/ HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n",
        token = harness.token
    );
    let mut stream = TcpStream::connect(harness.address).await.unwrap();
    stream.write_all(pipelined.as_bytes()).await.unwrap();
    let mut all = String::new();
    tokio::time::timeout(Duration::from_secs(15), stream.read_to_string(&mut all))
        .await
        .unwrap()
        .unwrap();
    let statuses: Vec<&str> = all
        .match_indices("HTTP/1.1 ")
        .map(|(i, _)| &all[i + 9..i + 12])
        .collect();
    // The first two are the gateway's own answer (this harness stores no
    // OpenAI key): served, not handed off.
    assert_eq!(statuses, ["422", "422", "403", "400"], "{all}");
    assert!(all.matches("secret_missing").count() >= 2, "{all}");
    assert!(!all.contains("proxy got"), "{all}");
}

/// Linux: `/proc/net/tcp` names the uid of the client end of a loopback
/// connection: this process's own.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn proc_net_tcp_finds_this_process_as_the_peer() {
    use std::os::unix::fs::MetadataExt as _;

    use andromeda_gateway::proxy::ProcNetTcp;
    let dir = tempfile::TempDir::new().unwrap();
    let probe = dir.path().join("uid");
    std::fs::write(&probe, b"").unwrap();
    let uid = std::fs::metadata(&probe).unwrap().uid();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, remote) = listener.accept().await.unwrap();
    let local = server.local_addr().unwrap();
    assert_eq!(remote, client.local_addr().unwrap());
    assert_eq!(ProcNetTcp.peer_uid(local, remote), Some(uid));
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

/// Adversarial (#180 review, G8): a disabled provider is unknown, even
/// without a key to check (the built-in `local` is disabled and has none).
#[tokio::test]
async fn a_disabled_provider_is_refused() {
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let auth = bearer(&harness.token);
    let (status, answer) = exchange(
        harness.address,
        &post(
            "/compat/local/chat/completions",
            &[
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            r#"{"model":"llama","messages":[]}"#,
        ),
    )
    .await;
    assert_eq!(status, 422, "{answer}");
    assert_eq!(json_body(&answer)["error"], "provider_unknown");
    assert!(harness.seen.0.lock().unwrap().is_empty());
}

/// Adversarial (#180 review): the forwarder never gets the gateway token:
/// not in the headers, not as Gemini's `key`, not through `Debug`.
#[tokio::test]
async fn the_token_does_not_reach_the_forwarder() {
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let auth = bearer(&harness.token);
    for (path, headers, body) in [
        (
            "/compat/_auto/chat/completions".to_owned(),
            vec![
                ("authorization", auth.as_str()),
                ("content-type", "application/json"),
            ],
            r#"{"model":"@openrouter/m","messages":[]}"#,
        ),
        (
            "/anthropic/v1/messages".to_owned(),
            vec![
                ("x-api-key", harness.token.as_str()),
                ("authorization", auth.as_str()),
                ("content-type", "application/json"),
            ],
            r#"{"model":"claude-x","messages":[]}"#,
        ),
        (
            // Gemini: the header and the `key` query parameter.
            format!(
                "/gemini/v1beta/models/gemini-x:generateContent?alt=sse&key={}",
                harness.token
            ),
            vec![
                ("x-goog-api-key", harness.token.as_str()),
                ("content-type", "application/json"),
            ],
            r#"{"contents":[]}"#,
        ),
    ] {
        let (status, answer) = exchange(harness.address, &post(&path, &headers, body)).await;
        assert_eq!(status, 200, "{path}: {answer}");
        let seen = json_body(&answer);
        assert!(!seen["debug"].as_str().unwrap().contains("agw_"), "{seen}");
        assert_eq!(seen["query_key"], Value::Null, "{seen}");
        for name in ["authorization", "x-api-key", "x-goog-api-key"] {
            assert!(
                !seen["headers"].as_array().unwrap().contains(&json!(name)),
                "{seen}"
            );
        }
        assert!(!answer.contains(&harness.token));
    }
}

/// G1: past `max_connections` a connection is closed at once; a tunnel
/// handed to the egress proxy does not count (#180 review, Track B).
#[tokio::test]
async fn connections_are_limited_and_tunnels_do_not_count() {
    let config = GatewayConfig {
        max_connections: 1,
        ..GatewayConfig::default()
    };
    let harness = start(Some(PEER), config).await;
    // A tunnel stays open; the gateway still serves.
    let mut tunnel = TcpStream::connect(harness.address).await.unwrap();
    tunnel
        .write_all(b"CONNECT api.example.com:443 HTTP/1.1\r\nhost: api.example.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0_u8; 64];
    let _ = tunnel.read(&mut buf).await.unwrap();
    let (status, _) = exchange(
        harness.address,
        format!(
            "GET /anthropic/v1/models HTTP/1.1\r\nhost: x\r\nx-api-key: {}\r\nconnection: close\r\n\r\n",
            harness.token
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(status, 200);
    // A gateway connection that has not sent its line holds the one place.
    let held = TcpStream::connect(harness.address).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut refused = TcpStream::connect(harness.address).await.unwrap();
    let read = tokio::time::timeout(Duration::from_secs(2), refused.read(&mut buf))
        .await
        .expect("closed at once");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    drop((held, tunnel));
}

/// G1: a client that sends nothing is closed after the header timeout.
#[tokio::test]
async fn a_silent_client_is_closed() {
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let mut silent = TcpStream::connect(harness.address).await.unwrap();
    let started = std::time::Instant::now();
    let mut buf = [0_u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(20), silent.read(&mut buf))
        .await
        .expect("closed by the gateway");
    assert!(matches!(read, Ok(0) | Err(_)));
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(9) && waited < Duration::from_secs(15),
        "{waited:?}"
    );
}

/// G6: when the body memory is taken, a request waits `queue_timeout` and
/// gets 503 `gateway_busy`.
#[tokio::test]
async fn a_full_body_quota_is_busy() {
    let config = GatewayConfig {
        request_body_bytes: 2048,
        body_memory_bytes: 2048,
        queue_timeout_seconds: 1,
        ..GatewayConfig::default()
    };
    let harness = start(Some(PEER), config).await;
    let key = ("x-api-key", harness.token.as_str());
    let json = ("content-type", "application/json");
    // Announces 2000 bytes and sends ten: its share stays taken.
    let mut slow = TcpStream::connect(harness.address).await.unwrap();
    slow.write_all(
        format!(
            "POST /anthropic/v1/messages HTTP/1.1\r\nhost: x\r\nx-api-key: {}\r\n\
             content-type: application/json\r\ncontent-length: 2000\r\n\r\n{{\"model\":",
            harness.token
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (status, answer) = exchange(
        harness.address,
        &post(
            "/anthropic/v1/messages",
            &[key, json],
            r#"{"model":"claude-x","messages":[]}"#,
        ),
    )
    .await;
    assert_eq!(status, 503, "{answer}");
    assert_eq!(json_body(&answer)["error"], "gateway_busy");
    drop(slow);
    // A GET takes no share: it is served even now.
    let (status, _) = exchange(
        harness.address,
        format!(
            "GET /anthropic/v1/models HTTP/1.1\r\nhost: x\r\nx-api-key: {}\r\nconnection: close\r\n\r\n",
            harness.token
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(status, 200);
}

/// G4: past 20 failures a minute each failure is answered after a delay.
#[tokio::test]
async fn failed_tokens_are_slowed_down() {
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let fake = format!("agw_{}", "0".repeat(64));
    let request = post(
        "/anthropic/v1/messages",
        &[("x-api-key", &fake), ("content-type", "application/json")],
        "{}",
    );
    for _ in 0..20 {
        let started = std::time::Instant::now();
        assert_eq!(exchange(harness.address, &request).await.0, 401);
        assert!(started.elapsed() < Duration::from_millis(900));
    }
    let started = std::time::Instant::now();
    assert_eq!(exchange(harness.address, &request).await.0, 401);
    assert!(started.elapsed() >= Duration::from_secs(1));
}

/// The gateway refuses to serve anywhere but loopback (T05 §4.6.1).
#[tokio::test]
async fn the_gateway_serves_only_on_loopback() {
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let wide = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let refused = Arc::clone(&harness.gateway).serve(wide).await;
    assert_eq!(
        refused.unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

/// Adversarial (#180 re-review): a connection that only sends a `CONNECT`
/// line keeps its place under `max_connections` (the proxy frees it only
/// once the head is in), so bare lines cannot pile up past both limits.
#[tokio::test]
async fn a_bare_connect_line_keeps_its_place() {
    let config = GatewayConfig {
        max_connections: 1,
        ..GatewayConfig::default()
    };
    let harness = start(Some(PEER), config).await;
    let mut bare = TcpStream::connect(harness.address).await.unwrap();
    bare.write_all(b"CONNECT x:1 HTTP/1.1\r\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut next = TcpStream::connect(harness.address).await.unwrap();
    let mut buf = [0_u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(2), next.read(&mut buf))
        .await
        .expect("closed at once");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    drop(bare);
}

/// G6 (#180 re-review): a compressed body and a repeated `content-type` are
/// refused.
#[tokio::test]
async fn compressed_or_ambiguous_bodies_are_refused() {
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let key = ("x-api-key", harness.token.as_str());
    let json = ("content-type", "application/json");
    let body = r#"{"model":"claude-x","messages":[]}"#;
    for (headers, reason) in [
        (
            vec![key, json, ("content-encoding", "gzip")],
            "content_encoding",
        ),
        (
            vec![key, json, ("content-type", "application/json")],
            "content_type",
        ),
    ] {
        let (status, answer) = exchange(
            harness.address,
            &post("/anthropic/v1/messages", &headers, body),
        )
        .await;
        assert_eq!(status, 400, "{answer}");
        assert_eq!(json_body(&answer)["details"]["reason"], reason);
    }
    let (status, _) = exchange(
        harness.address,
        &post(
            "/anthropic/v1/messages",
            &[key, json, ("content-encoding", "identity")],
            body,
        ),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(harness.seen.0.lock().unwrap().len(), 1);
}

/// G6 (#180 re-review): a body that does not arrive in time is refused and
/// gives its quota back.
#[tokio::test]
async fn a_slow_body_times_out() {
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    harness.gateway.set_body_timeout(Duration::from_secs(1));
    let started = std::time::Instant::now();
    let (status, answer) = exchange(
        harness.address,
        format!(
            "POST /anthropic/v1/messages HTTP/1.1\r\nhost: x\r\nx-api-key: {}\r\n\
             content-type: application/json\r\ncontent-length: 100\r\n\r\n{{\"model\":",
            harness.token
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(status, 400, "{answer}");
    assert_eq!(json_body(&answer)["details"]["reason"], "body_timeout");
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// G1 (#180 re-review): after the request line, headers that stop coming
/// are cut by hyper's header timeout too.
#[tokio::test]
async fn slow_headers_are_closed() {
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let mut slow = TcpStream::connect(harness.address).await.unwrap();
    slow.write_all(b"POST /anthropic/v1/messages HTTP/1.1\r\nhost: x\r\n")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), slow.read_to_end(&mut answer))
        .await
        .expect("closed by the gateway")
        .ok();
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(9) && waited < Duration::from_secs(15),
        "{waited:?}"
    );
    assert!(harness.seen.0.lock().unwrap().is_empty());
}

/// G6 (#180 re-review): a chunked body takes the limit while it is read,
/// then only what it used, so a second request fits beside it.
#[tokio::test]
async fn a_chunked_body_gives_back_what_it_did_not_use() {
    let config = GatewayConfig {
        request_body_bytes: 2048,
        body_memory_bytes: 2048,
        queue_timeout_seconds: 1,
        ..GatewayConfig::default()
    };
    let harness = start(Some(PEER), config).await;
    // The forwarder holds each request (and its share) for three seconds.
    harness
        .seen
        .1
        .store(3000, std::sync::atomic::Ordering::SeqCst);
    let body = r#"{"model":"claude-x","messages":[]}"#;
    let chunked = format!(
        "POST /anthropic/v1/messages HTTP/1.1\r\nhost: x\r\nconnection: close\r\nx-api-key: {}\r\n\
         content-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
        harness.token,
        body.len()
    );
    let address = harness.address;
    let first = tokio::spawn(async move { exchange(address, chunked.as_bytes()).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let second = format!(r#"{{"model":"claude-x","pad":"{}"}}"#, "x".repeat(900));
    let (status, answer) = exchange(
        harness.address,
        &post(
            "/anthropic/v1/messages",
            &[
                ("x-api-key", harness.token.as_str()),
                ("content-type", "application/json"),
            ],
            &second,
        ),
    )
    .await;
    assert_eq!(status, 200, "1 KiB fits beside the shrunk share: {answer}");
    assert_eq!(first.await.unwrap().0, 200);
}

/// T05 §4.10: a request refused after G4 (here at G6) is audited as one
/// `model.request` without its token; requests refused before G4 are only
/// counted, and summed into one record per minute.
#[tokio::test]
async fn refusals_are_audited_after_the_token_and_counted_before_it() {
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let key = ("x-api-key", harness.token.as_str());
    let json = ("content-type", "application/json");
    let body =
        r#"{"model":"claude-x","messages":[{"role":"user","content":"canary-prompt-7f3a"}]}"#;
    let (status, _) = exchange(
        harness.address,
        &post(
            "/anthropic/v1/messages",
            &[key, json, ("content-encoding", "gzip")],
            body,
        ),
    )
    .await;
    assert_eq!(status, 400);
    for _ in 0..3 {
        let (status, _) = exchange(
            harness.address,
            &post(
                "/anthropic/v1/messages",
                &[("x-api-key", "agw_wrong"), json],
                body,
            ),
        )
        .await;
        assert_eq!(status, 401);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    {
        let entries = harness.audit.0.lock().unwrap();
        assert_eq!(entries.len(), 1, "only the request that passed G4");
        let data = &entries[0].data;
        assert_eq!(entries[0].kind, "model.request");
        assert_eq!(data["outcome"], "refused");
        assert_eq!(data["error"], "bad_request");
        assert_eq!(data["reason"], "content_encoding");
        assert_eq!(data["status"], 400);
        assert_eq!(data["provider"], "anthropic");
        assert_eq!(data["path"], "/v1/messages");
        assert_eq!(data["token_label"], "lisa");
        let all = format!("{entries:?}");
        assert!(!all.contains(&harness.token), "no token in the audit");
        assert!(!all.contains("canary-prompt-7f3a"), "no content");
    }
    harness.pipe.flush_unauthenticated();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let entries = harness.audit.0.lock().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].data["outcome"], "unauthenticated");
    assert_eq!(entries[1].data["count"], 3);
    assert_eq!(entries[1].data["window_seconds"], 60);
}

/// T05 §4.9: a refusal takes the shape of the family whose route was
/// asked for, even before the token is checked; a path that names no
/// family keeps the general shape.
#[tokio::test]
async fn refusals_take_the_shape_of_the_route_asked_for() {
    let harness = start(Some(PEER), GatewayConfig::default()).await;
    let json = ("content-type", "application/json");
    let (status, answer) = exchange(
        harness.address,
        &post(
            "/gemini/v1beta/models/gemini-x:generateContent",
            &[("x-goog-api-key", "agw_wrong"), json],
            "{}",
        ),
    )
    .await;
    assert_eq!(status, 401);
    let body: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(body["error"]["code"], 401);
    assert_eq!(body["error"]["status"], "UNAUTHENTICATED");
    assert_eq!(body["andromeda"]["error"], "principal_unknown");
    let (status, answer) = exchange(
        harness.address,
        &post(
            "/anthropic/v1/messages",
            &[("x-api-key", "agw_wrong"), json],
            "{}",
        ),
    )
    .await;
    assert_eq!(status, 401);
    let body: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(
        (&body["type"], &body["error"]["type"]),
        (&json!("error"), &json!("authentication_error"))
    );
    let (status, answer) = exchange(harness.address, &post("/nowhere", &[json], "{}")).await;
    assert_eq!(status, 404);
    let body: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(body["error"], "not_found");
    // #207 review: refused after the prefix is known (route whitelist,
    // query, an unknown compat id), still in that family's shape.
    for (path, status, shape) in [
        (
            "/gemini/v1beta/models/gemini-x:embedContent",
            404,
            "NOT_FOUND",
        ),
        (
            "/gemini/v1beta/models/gemini-x:generateContent?debug=1",
            400,
            "INVALID_ARGUMENT",
        ),
    ] {
        let (got, answer) = exchange(harness.address, &post(path, &[json], "{}")).await;
        assert_eq!(got, status, "{path}: {answer}");
        let body: Value = serde_json::from_str(&answer).unwrap();
        assert_eq!(body["error"]["status"], shape, "{path}");
        assert_eq!(body["error"]["code"], status, "{path}");
    }
    let (status, answer) = exchange(
        harness.address,
        &post("/compat/nobody/chat/completions", &[json], "{}"),
    )
    .await;
    assert_eq!(status, 422, "{answer}");
    let body: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(body["error"]["code"], "provider_unknown");
    assert_eq!(body["error"]["type"], "invalid_request_error");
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
