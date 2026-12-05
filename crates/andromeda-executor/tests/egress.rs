//! The egress proxy end to end over TCP (T06 §4.9.3, §6): credentials,
//! the policy, forbidden addresses, DNS answers, tunnels and absolute
//! URIs, against an origin server on loopback.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use andromeda_executor::backend::BoxFut;
use andromeda_executor::egress::{
    CredentialKind, CredentialTable, Decision, EgressGrant, EgressPolicy, EgressProxy, Holder,
    Resolver,
};
use andromeda_executor::envbuild::ProxyUrl;
use andromeda_executor::proto::SpawnId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Allows `allowed.test` and the loopback literal (as a deliberate grant of
/// that IP); refuses everything else as `not_granted`.
struct Policy;

impl EgressPolicy for Policy {
    fn decide(&self, _: &Holder, host: &str, _: u16) -> Decision {
        match host {
            "127.0.0.1" => Decision::Allow {
                literal: Some("127.0.0.1".parse().unwrap()),
            },
            "allowed.test" | "rebind.test" | "private.test" => Decision::Allow { literal: None },
            _ => Decision::Deny {
                rule: "not_granted".into(),
            },
        }
    }
}

/// `allowed.test` → the origin (a public-looking answer is not possible on
/// loopback, so the test grants the loopback literal instead);
/// `private.test` → 10.0.0.1; `rebind.test` → a public and a private one.
struct Fake;

impl Resolver for Fake {
    fn resolve(&self, host: &str, port: u16) -> BoxFut<'_, io::Result<Vec<SocketAddr>>> {
        let answer: Vec<SocketAddr> = match host {
            "private.test" => vec![SocketAddr::new("10.0.0.1".parse().unwrap(), port)],
            "rebind.test" => vec![
                SocketAddr::new("93.184.216.34".parse().unwrap(), port),
                SocketAddr::new("127.0.0.1".parse().unwrap(), port),
            ],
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
    let server = Arc::new(EgressProxy::new(
        Arc::clone(&table),
        Arc::new(Policy),
        Arc::new(Fake),
    ));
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
    let out = exchange(s.proxy, &head, b"").await;
    assert!(out.starts_with("HTTP/1.1 200 OK"), "{out}");
    let seen = s.seen.lock().unwrap().clone();
    let request = &seen[0];
    assert!(
        request.starts_with("GET /path?q=1 HTTP/1.1\r\n"),
        "{request}"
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

#[tokio::test]
async fn malformed_requests_get_400() {
    let s = setup().await;
    for head in [
        "CONNECT nohostport HTTP/1.1\r\n".to_owned(),
        format!("GET https://x/ HTTP/1.1\r\n{}", auth(&s.user, &s.password)),
        "GARBAGE\r\n".to_owned(),
    ] {
        let out = exchange(s.proxy, &format!("{head}\r\n"), b"").await;
        assert!(
            out.starts_with("HTTP/1.1 400") || out.starts_with("HTTP/1.1 407"),
            "{head}: {out}"
        );
    }
}
