//! The egress proxy end to end over TCP (T06 §4.9.3, §6): credentials,
//! the policy, forbidden addresses, DNS answers, tunnels and absolute
//! URIs, against an origin server on loopback.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use andromeda_executor::backend::BoxFut;
use andromeda_executor::egress::{
    CredentialKind, CredentialTable, Decision, EgressGrant, EgressPolicy, EgressProxy, Holder,
    Resolver, Timeouts,
};
use andromeda_executor::envbuild::ProxyUrl;
use andromeda_executor::proto::SpawnId;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

/// A public address a `deny_host` rule names.
const DENIED: &str = "198.41.0.4";

/// Allows the test names, the public denied address and the loopback and
/// metadata literals (as deliberate grants of those IPs); refuses
/// everything else as `not_granted`. `deny_host` (`ring0_deny`) names
/// [`DENIED`].
struct Policy;

impl EgressPolicy for Policy {
    fn decide(&self, _: &Holder, host: &str, _: u16) -> Decision {
        match host {
            "127.0.0.1" | "169.254.169.254" => Decision::Allow {
                literal: Some(host.parse().unwrap()),
            },
            "allowed.test" | "rebind.test" | "private.test" | "evil.test" | "nat64.test"
            | "error.test" | "slow.test" | "3324575748" | DENIED => {
                Decision::Allow { literal: None }
            }
            _ => Decision::Deny {
                rule: "not_granted".into(),
            },
        }
    }

    fn deny_address(&self, addr: IpAddr, _: u16) -> Option<String> {
        (addr == DENIED.parse::<IpAddr>().unwrap()).then(|| "ring0_deny".to_owned())
    }
}

/// `allowed.test` → the origin (a public-looking answer is not possible on
/// loopback, so the test grants the loopback literal instead);
/// `private.test` → 10.0.0.1; `rebind.test` → a public and a private one.
struct Fake;

impl Resolver for Fake {
    fn resolve(&self, host: &str, port: u16) -> BoxFut<'_, io::Result<Vec<SocketAddr>>> {
        let at = |ip: &str| SocketAddr::new(ip.parse().unwrap(), port);
        let answer: Vec<SocketAddr> = match host {
            "private.test" => vec![at("10.0.0.1")],
            "rebind.test" => vec![at("93.184.216.34"), at("127.0.0.1")],
            // A name whose A record is a denied public address, and the
            // numeric spelling getaddrinfo turns into it.
            "evil.test" | "3324575748" => vec![at(DENIED)],
            // NAT64 on an IPv6-only host reaches 10.0.0.5.
            "nat64.test" => vec![at("64:ff9b::a00:5")],
            "error.test" => {
                return Box::pin(async { Err(io::Error::other("SERVFAIL")) });
            }
            // A resolver that never answers.
            "slow.test" => return Box::pin(std::future::pending()),
            _ => vec![],
        };
        Box::pin(async move { Ok(answer) })
    }
}

struct Setup {
    proxy: SocketAddr,
    origin: SocketAddr,
    table: Arc<CredentialTable>,
    user: String,
    password: String,
    seen: Arc<Mutex<Vec<String>>>,
}

/// An origin that records each request head and answers `200 hello`; a
/// proxy listener that routes every connection to the egress proxy.
async fn setup() -> Setup {
    setup_with(Timeouts::default()).await
}

/// [`setup`] with other proxy deadlines.
async fn setup_with(timeouts: Timeouts) -> Setup {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = origin_listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = origin_listener.accept().await else {
                return;
            };
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                    .await;
            });
        }
    });
    let table = Arc::new(CredentialTable::default());
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = proxy_listener.local_addr().unwrap();
    let ProxyUrl(url) = table.issue(
        CredentialKind::Exec,
        SpawnId::new(),
        EgressGrant::Any,
        proxy,
    );
    let rest = url.strip_prefix("http://").unwrap();
    let (user, rest) = rest.split_once(':').unwrap();
    let (password, _) = rest.split_once('@').unwrap();
    let server = Arc::new(
        EgressProxy::new(Arc::clone(&table), Arc::new(Policy), Arc::new(Fake))
            .with_timeouts(timeouts),
    );
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = proxy_listener.accept().await else {
                return;
            };
            let server = Arc::clone(&server);
            tokio::spawn(async move {
                let _ = server.handle(socket, Vec::new(), ()).await;
            });
        }
    });
    Setup {
        proxy,
        origin,
        table,
        user: user.to_owned(),
        password: password.to_owned(),
        seen,
    }
}

fn auth(user: &str, password: &str) -> String {
    format!(
        "Proxy-Authorization: Basic {}\r\n",
        andromeda_executor::api::base64(format!("{user}:{password}").as_bytes())
    )
}

/// Send `head` and return everything the proxy sends back.
async fn exchange(proxy: SocketAddr, head: &str, then: &[u8]) -> String {
    let mut socket = TcpStream::connect(proxy).await.unwrap();
    socket.write_all(head.as_bytes()).await.unwrap();
    socket.write_all(then).await.unwrap();
    // Our side is done: the tunnel ends once the origin is done too.
    let _ = socket.shutdown().await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        socket.read_to_end(&mut out),
    )
    .await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn missing_or_wrong_credentials_get_407() {
    let s = setup().await;
    let target = format!("CONNECT {} HTTP/1.1\r\n", s.origin);
    let none = exchange(s.proxy, &format!("{target}\r\n"), b"").await;
    assert!(none.starts_with("HTTP/1.1 407"), "{none}");
    assert!(none.contains("Proxy-Authenticate: Basic realm=\"andromeda-egress\""));
    let wrong = exchange(
        s.proxy,
        &format!("{target}{}\r\n", auth(&s.user, "nope")),
        b"",
    )
    .await;
    assert!(wrong.starts_with("HTTP/1.1 407"), "{wrong}");
    // A revoked credential is as good as none.
    let id: SpawnId = s.user.strip_prefix("exec-").unwrap().parse().unwrap();
    s.table.revoke(CredentialKind::Exec, id);
    let revoked = exchange(
        s.proxy,
        &format!("{target}{}\r\n", auth(&s.user, &s.password)),
        b"",
    )
    .await;
    assert!(revoked.starts_with("HTTP/1.1 407"), "{revoked}");
}

#[tokio::test]
async fn a_granted_tunnel_reaches_the_origin_and_is_counted() {
    let s = setup().await;
    let head = format!(
        "CONNECT {} HTTP/1.1\r\n{}\r\n",
        s.origin,
        auth(&s.user, &s.password)
    );
    let out = exchange(s.proxy, &head, b"GET /x HTTP/1.1\r\nHost: o\r\n\r\n").await;
    assert!(
        out.starts_with("HTTP/1.1 200 Connection Established\r\n\r\nHTTP/1.1 200 OK"),
        "{out}"
    );
    assert!(out.ends_with("hello"));
    // The proxy counts the bytes when the tunnel closes.
    let mut counted = None;
    for _ in 0..100 {
        counted = s.table.stats(&s.user).filter(|st| st.bytes > 0);
        if counted.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let stats = counted.expect("bytes were never counted");
    assert_eq!(stats.connections, 1);
}

#[tokio::test]
async fn absolute_uris_are_forwarded_without_proxy_headers() {
    let s = setup().await;
    let head = format!(
        "GET http://{}/path?q=1 HTTP/1.1\r\nHost: {}\r\n{}Proxy-Connection: keep-alive\r\n\r\n",
        s.origin,
        s.origin,
        auth(&s.user, &s.password)
    );
    let out = exchange(
        s.proxy,
        &head.replace(&format!("Host: {}", s.origin), "Host: elsewhere.test"),
        b"",
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 200 OK"), "{out}");
    let seen = s.seen.lock().unwrap().clone();
    let request = &seen[0];
    assert!(
        request.starts_with(&format!("GET /path?q=1 HTTP/1.1\r\nHost: {}\r\n", s.origin)),
        "{request}"
    );
    assert!(
        !request.contains("elsewhere.test"),
        "the URI's authority wins: {request}"
    );
    assert!(
        !request.to_ascii_lowercase().contains("proxy-"),
        "{request}"
    );
    assert!(request.contains("Connection: close\r\n"));
}

#[tokio::test]
async fn refusals_are_403_with_the_rule_and_are_counted() {
    let s = setup().await;
    let ask = |host: &str| {
        format!(
            "CONNECT {host}:443 HTTP/1.1\r\n{}\r\n",
            auth(&s.user, &s.password)
        )
    };
    // The policy refuses.
    let out = exchange(s.proxy, &ask("denied.test"), b"").await;
    assert!(out.starts_with("HTTP/1.1 403"), "{out}");
    assert!(out.contains(r#""rule":"not_granted""#), "{out}");
    // Allowed by the policy, but it resolves to a private address.
    let out = exchange(s.proxy, &ask("private.test"), b"").await;
    assert!(out.contains(r#""rule":"forbidden_address""#), "{out}");
    // One private answer among public ones is enough to refuse (rebinding).
    let out = exchange(s.proxy, &ask("rebind.test"), b"").await;
    assert!(out.contains(r#""rule":"forbidden_address""#), "{out}");
    // A forbidden IP literal the grant does not name.
    let out = exchange(s.proxy, &ask("10.0.0.1"), b"").await;
    assert!(out.starts_with("HTTP/1.1 403"), "{out}");
    let id: SpawnId = s.user.strip_prefix("exec-").unwrap().parse().unwrap();
    assert_eq!(s.table.revoke(CredentialKind::Exec, id).denied, 4);
    let _: IpAddr = s.origin.ip();
}

/// The #158 review, blocker 1: `deny_host` applies to what a name resolves
/// to, to the numeric spelling `getaddrinfo` accepts, and to an
/// IPv4-mapped literal. Blocker 2: NAT64 to a private address. And no
/// grant reaches the cloud metadata address.
#[tokio::test]
async fn resolved_and_literal_addresses_meet_deny_host_and_the_ranges() {
    let s = setup().await;
    let ask = |host: &str| {
        format!(
            "CONNECT {host}:443 HTTP/1.1\r\n{}\r\n",
            auth(&s.user, &s.password)
        )
    };
    for host in ["evil.test", "3324575748", "[::ffff:198.41.0.4]", DENIED] {
        let out = exchange(s.proxy, &ask(host), b"").await;
        assert!(out.starts_with("HTTP/1.1 403"), "{host}: {out}");
        assert!(out.contains(r#""rule":"ring0_deny""#), "{host}: {out}");
    }
    for host in ["nat64.test", "169.254.169.254", "[::ffff:169.254.169.254]"] {
        let out = exchange(s.proxy, &ask(host), b"").await;
        assert!(out.starts_with("HTTP/1.1 403"), "{host}: {out}");
        assert!(
            out.contains(r#""rule":"forbidden_address""#),
            "{host}: {out}"
        );
    }
}

/// The #158 review, minor 3: a resolver error is `502`, a full tunnel
/// table `429`, a used-up byte budget `403`, a head over 16 KiB `400`.
#[tokio::test]
async fn resolver_errors_slots_budgets_and_large_heads() {
    let s = setup().await;
    let ask = |host: &str| {
        format!(
            "CONNECT {host}:443 HTTP/1.1\r\n{}\r\n",
            auth(&s.user, &s.password)
        )
    };
    let out = exchange(s.proxy, &ask("error.test"), b"").await;
    assert!(out.starts_with("HTTP/1.1 502"), "{out}");

    let leases: Vec<_> = (0..andromeda_executor::egress::credentials::MAX_TUNNELS)
        .map(|_| s.table.lease(&s.user).unwrap())
        .collect();
    let out = exchange(s.proxy, &ask("allowed.test"), b"").await;
    assert!(out.starts_with("HTTP/1.1 429"), "{out}");
    drop(leases);

    let id: SpawnId = s.user.strip_prefix("exec-").unwrap().parse().unwrap();
    s.table.set_byte_limit(CredentialKind::Exec, id, Some(0));
    let out = exchange(s.proxy, &ask("allowed.test"), b"").await;
    assert!(out.starts_with("HTTP/1.1 403"), "{out}");
    assert!(out.contains(r#""rule":"egress_budget""#), "{out}");
    s.table.set_byte_limit(CredentialKind::Exec, id, None);

    let big = format!(
        "CONNECT allowed.test:443 HTTP/1.1\r\n{}X-Pad: {}\r\n\r\n",
        auth(&s.user, &s.password),
        "a".repeat(20 * 1024)
    );
    let out = exchange(s.proxy, &big, b"").await;
    assert!(out.starts_with("HTTP/1.1 400"), "{out}");
}

/// The #158 review, minor 2: revoking a credential ends its open tunnels,
/// and the bytes they carried are already counted.
#[tokio::test]
async fn revoking_a_credential_ends_its_tunnels() {
    let s = setup().await;
    // An origin that echoes and never closes.
    let hold = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hold_addr = hold.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = hold.accept().await.unwrap();
        let mut buf = [0_u8; 64];
        while let Ok(n) = socket.read(&mut buf).await {
            if n == 0 || socket.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        std::future::pending::<()>().await;
    });
    let mut socket = TcpStream::connect(s.proxy).await.unwrap();
    let head = format!(
        "CONNECT {hold_addr} HTTP/1.1\r\n{}\r\n",
        auth(&s.user, &s.password)
    );
    socket.write_all(head.as_bytes()).await.unwrap();
    socket.write_all(b"ping").await.unwrap();
    let mut seen = Vec::new();
    let mut buf = [0_u8; 256];
    while !seen.ends_with(b"ping") {
        let n = socket.read(&mut buf).await.unwrap();
        assert_ne!(n, 0, "{}", String::from_utf8_lossy(&seen));
        seen.extend_from_slice(&buf[..n]);
    }
    let id: SpawnId = s.user.strip_prefix("exec-").unwrap().parse().unwrap();
    let stats = s.table.revoke(CredentialKind::Exec, id);
    assert_eq!(stats.bytes, 8, "4 bytes each way, counted before the end");
    let end = tokio::time::timeout(std::time::Duration::from_secs(5), socket.read(&mut buf));
    assert_eq!(end.await.unwrap().unwrap(), 0, "the tunnel was closed");
}

/// Each malformed request gets exactly `400`; without a credential the
/// same request is `407` first (#158 review: both used to be accepted).
#[tokio::test]
async fn malformed_requests_get_400() {
    let s = setup().await;
    let with = auth(&s.user, &s.password);
    for line in [
        "CONNECT nohostport HTTP/1.1",
        "CONNECT a:b:443 HTTP/1.1",
        "GET https://x/ HTTP/1.1",
        "GET http://user@x/ HTTP/1.1",
    ] {
        let out = exchange(s.proxy, &format!("{line}\r\n{with}\r\n"), b"").await;
        assert!(out.starts_with("HTTP/1.1 400"), "{line}: {out}");
        let out = exchange(s.proxy, &format!("{line}\r\n\r\n"), b"").await;
        assert!(out.starts_with("HTTP/1.1 407"), "{line}: {out}");
    }
    let out = exchange(s.proxy, "GARBAGE\r\n\r\n", b"").await;
    assert!(out.starts_with("HTTP/1.1 400"), "{out}");
}

/// Deadlines short enough for a test.
fn short() -> Timeouts {
    let short = std::time::Duration::from_millis(300);
    Timeouts {
        head: short,
        resolve: short,
        idle: short,
        ..Timeouts::default()
    }
}

/// Send `head` and read whatever comes back until the proxy closes.
async fn ask(proxy: SocketAddr, head: &[u8]) -> String {
    let mut socket = TcpStream::connect(proxy).await.unwrap();
    socket.write_all(head).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        socket.read_to_end(&mut out),
    )
    .await;
    String::from_utf8_lossy(&out).into_owned()
}

/// The #158 re-review, minor 3: a head that never ends is `408`, a
/// resolver that never answers is `504`.
#[tokio::test]
async fn slow_heads_and_slow_resolvers_time_out() {
    let s = setup_with(short()).await;
    let out = ask(s.proxy, b"CONNECT allowed.test:443 HTTP/1.1\r\n").await;
    assert!(out.starts_with("HTTP/1.1 408"), "{out}");
    let head = format!(
        "CONNECT slow.test:443 HTTP/1.1\r\n{}\r\n",
        auth(&s.user, &s.password)
    );
    let out = ask(s.proxy, head.as_bytes()).await;
    assert!(out.starts_with("HTTP/1.1 504"), "{out}");
}

/// An origin that accepts and then neither reads nor writes.
async fn silent_origin() -> SocketAddr {
    let hold = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = hold.local_addr().unwrap();
    tokio::spawn(async move {
        let mut kept = Vec::new();
        while let Ok((socket, _)) = hold.accept().await {
            kept.push(socket);
        }
    });
    addr
}

/// The #158 re-review, minor 3: a tunnel where nothing moves is closed
/// after the idle timeout.
#[tokio::test]
async fn an_idle_tunnel_is_closed() {
    let s = setup_with(short()).await;
    let origin = silent_origin().await;
    let head = format!(
        "CONNECT {origin} HTTP/1.1\r\n{}\r\n",
        auth(&s.user, &s.password)
    );
    let mut socket = TcpStream::connect(s.proxy).await.unwrap();
    socket.write_all(head.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    // The #158 re-review, minor 1: the proxy closes it, well before the
    // test would give up.
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        socket.read_to_end(&mut out),
    )
    .await;
    assert!(matches!(read, Ok(Ok(_))), "the idle tunnel stayed open");
    assert_eq!(out, b"HTTP/1.1 200 Connection Established\r\n\r\n");
}

/// The #158 re-review, blocker: the upstream never reads, so the proxy's
/// write to it blocks once the socket buffers are full. Revoking the
/// credential still ends the tunnel; the write used to block forever,
/// out of reach of revocation and of the idle timeout, and leak the
/// descriptors.
#[tokio::test]
async fn a_stalled_write_ends_with_the_credential() {
    let s = setup().await;
    let origin = silent_origin().await;
    let socket = TcpStream::connect(s.proxy).await.unwrap();
    let (mut rd, mut wr) = socket.into_split();
    let head = format!(
        "CONNECT {origin} HTTP/1.1\r\n{}\r\n",
        auth(&s.user, &s.password)
    );
    wr.write_all(head.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n\r\n") {
        let mut byte = [0_u8; 1];
        assert_eq!(rd.read(&mut byte).await.unwrap(), 1);
        answer.push(byte[0]);
    }
    let written = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counter = Arc::clone(&written);
    let writer = tokio::spawn(async move {
        let chunk = vec![0_u8; 64 * 1024];
        while wr.write_all(&chunk).await.is_ok() {
            counter.fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::SeqCst);
        }
    });
    // Until every buffer on the way is full: our writes stop moving, so
    // the proxy is blocked in its write to the upstream.
    let mut last = u64::MAX;
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let now = written.load(std::sync::atomic::Ordering::SeqCst);
        if now == last {
            break;
        }
        last = now;
    }
    let id: SpawnId = s.user.strip_prefix("exec-").unwrap().parse().unwrap();
    s.table.revoke(CredentialKind::Exec, id);
    let mut rest = [0_u8; 64];
    // Promptly: revocation, not some later timeout or reset, ends it.
    let end = tokio::time::timeout(std::time::Duration::from_secs(2), rd.read(&mut rest)).await;
    assert!(
        matches!(end, Ok(Ok(0) | Err(_))),
        "the tunnel stayed open: {end:?}"
    );
    writer.abort();
}

/// The listener's place (#180's `ConnectionSlot`): sets its flag when
/// dropped.
struct Slot(Arc<AtomicBool>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// The proxy's side of one connection; notes, when the proxy writes its
/// first answer byte, whether the listener's place had gone back yet.
struct Watched {
    inner: TcpStream,
    freed: Arc<AtomicBool>,
    at_answer: Arc<Mutex<Option<bool>>>,
}

impl AsyncRead for Watched {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let freed = self.freed.load(Ordering::SeqCst);
        self.at_answer.lock().unwrap().get_or_insert(freed);
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// One connection, handed to `proxy` with a [`Slot`].
struct Handed {
    at: SocketAddr,
    freed: Arc<AtomicBool>,
    at_answer: Arc<Mutex<Option<bool>>>,
    task: tokio::task::JoinHandle<()>,
}

async fn hand_one(proxy: EgressProxy) -> Handed {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let freed = Arc::new(AtomicBool::new(false));
    let at_answer = Arc::new(Mutex::new(None));
    let (flag, seen) = (Arc::clone(&freed), Arc::clone(&at_answer));
    let task = tokio::spawn(async move {
        let (inner, _) = listener.accept().await.unwrap();
        let slot = Slot(Arc::clone(&flag));
        let stream = Watched {
            inner,
            freed: flag,
            at_answer: seen,
        };
        let _ = proxy.handle(stream, Vec::new(), slot).await;
    });
    Handed {
        at,
        freed,
        at_answer,
        task,
    }
}

fn proxy_for(s: &Setup, timeouts: Timeouts) -> EgressProxy {
    EgressProxy::new(Arc::clone(&s.table), Arc::new(Policy), Arc::new(Fake)).with_timeouts(timeouts)
}

/// #180's hand-off: the shared listener's place is kept while the head is
/// still coming, and given back once the proxy counts the connection
/// (credential checked, tunnel lease taken), with the tunnel still open.
#[tokio::test]
async fn the_listeners_place_goes_back_once_the_tunnel_is_counted() {
    let s = setup().await;
    let origin = silent_origin().await;
    let h = hand_one(proxy_for(&s, Timeouts::default())).await;
    let mut client = TcpStream::connect(h.at).await.unwrap();
    // A bare request line, then nothing: still the listener's.
    client
        .write_all(format!("CONNECT {origin} HTTP/1.1\r\n").as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !h.freed.load(Ordering::SeqCst),
        "freed before the head ended"
    );
    client
        .write_all(format!("{}\r\n", auth(&s.user, &s.password)).as_bytes())
        .await
        .unwrap();
    let mut answer = vec![0_u8; 64];
    let n = client.read(&mut answer).await.unwrap();
    assert!(
        answer[..n].starts_with(b"HTTP/1.1 200"),
        "{:?}",
        &answer[..n]
    );
    assert_eq!(*h.at_answer.lock().unwrap(), Some(true));
    assert!(!h.task.is_finished(), "the tunnel is still open");
    h.task.abort();
}

/// #180's hand-off: a connection the proxy refuses, or whose head never
/// ends, keeps the listener's place until it is over.
#[tokio::test]
async fn refused_and_stalled_connections_keep_the_listeners_place() {
    let s = setup().await;
    let cases = [
        // No credential.
        (
            "CONNECT allowed.test:443 HTTP/1.1\r\n\r\n".to_owned(),
            "407",
        ),
        // A destination the policy does not grant.
        (
            format!(
                "CONNECT nowhere.test:443 HTTP/1.1\r\n{}\r\n",
                auth(&s.user, &s.password)
            ),
            "403",
        ),
        // A head that never ends.
        ("CONNECT allowed.test:443 HTTP/1.1\r\n".to_owned(), "408"),
    ];
    for (head, status) in cases {
        let h = hand_one(proxy_for(&s, short())).await;
        let out = ask(h.at, head.as_bytes()).await;
        assert!(out.starts_with(&format!("HTTP/1.1 {status}")), "{out}");
        h.task.await.unwrap();
        assert_eq!(*h.at_answer.lock().unwrap(), Some(false), "{status}");
        assert!(h.freed.load(Ordering::SeqCst), "{status}: never given back");
    }
}

/// T06-17: the apt channel's credential reaches the `os_packages` hosts
/// on their ports only. The proxy checks the port before the policy, so
/// even a host the policy allows is refused on another port, and the
/// refusal is counted.
#[tokio::test]
async fn an_apt_credential_reaches_only_its_ports() {
    let s = setup().await;
    let id = SpawnId::new();
    let ProxyUrl(url) = s.table.issue(
        CredentialKind::Apt,
        id,
        EgressGrant::HostsOnPorts {
            hosts: vec!["allowed.test".into(), "127.0.0.1".into()],
            ports: vec![s.origin.port()],
        },
        s.proxy,
    );
    let rest = url.strip_prefix(&format!("http://apt-{id}:")).unwrap();
    let (password, _) = rest.split_once('@').unwrap();
    let user = format!("apt-{id}");
    // The granted port reaches the origin.
    let head = format!(
        "CONNECT {} HTTP/1.1\r\n{}\r\n",
        s.origin,
        auth(&user, password)
    );
    let out = exchange(s.proxy, &head, b"GET /x HTTP/1.1\r\nHost: o\r\n\r\n").await;
    assert!(
        out.starts_with("HTTP/1.1 200 Connection Established"),
        "{out}"
    );
    // Another port of an allowed host is refused with its own rule.
    let other = s.origin.port().wrapping_add(1).max(1);
    let head = format!(
        "CONNECT 127.0.0.1:{other} HTTP/1.1\r\n{}\r\n",
        auth(&user, password)
    );
    let out = exchange(s.proxy, &head, b"").await;
    assert!(out.starts_with("HTTP/1.1 403"), "{out}");
    assert!(out.contains(r#""rule":"port_not_granted""#), "{out}");
    let head = format!(
        "GET http://allowed.test:{other}/ HTTP/1.1\r\nHost: allowed.test\r\n{}\r\n",
        auth(&user, password)
    );
    let out = exchange(s.proxy, &head, b"").await;
    assert!(out.contains(r#""rule":"port_not_granted""#), "{out}");
    // A host the policy would allow but the grant does not name: the
    // proxy refuses it itself (#187 review).
    let head = format!(
        "CONNECT evil.test:{} HTTP/1.1\r\n{}\r\n",
        s.origin.port(),
        auth(&user, password)
    );
    let out = exchange(s.proxy, &head, b"").await;
    assert!(out.contains(r#""rule":"host_not_granted""#), "{out}");
    assert_eq!(s.table.revoke(CredentialKind::Apt, id).denied, 3);
    assert!(EgressGrant::Any.port_allowed(22));
    assert!(EgressGrant::Any.host_allowed("anything.test"));
}
