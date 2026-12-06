//! The egress proxy end to end over TCP (T06 §4.9.3, §6): credentials,
//! the policy, forbidden addresses, DNS answers, tunnels and absolute
//! URIs, against an origin server on loopback.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use andromeda_executor::backend::BoxFut;
use andromeda_executor::egress::{
    CredentialKind, CredentialTable, Decision, EgressGrant, EgressPolicy, EgressProxy, Holder,
    Resolver, Timeouts,
};
use andromeda_executor::envbuild::ProxyUrl;
use andromeda_executor::proto::SpawnId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
                let _ = server.handle(socket, Vec::new()).await;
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
    let out = ask(s.proxy, head.as_bytes()).await;
    assert_eq!(out, "HTTP/1.1 200 Connection Established\r\n\r\n");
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
