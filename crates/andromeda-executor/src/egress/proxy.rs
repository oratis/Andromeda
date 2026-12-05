//! The controlled egress proxy (T06 §4.9.3). It shares `127.0.0.1:7780`
//! with T05's model gateway: the listener reads the request line and calls
//! [`route`]; `CONNECT host:port` (authority-form) and absolute URIs
//! (`GET http://…`) are handed to [`EgressProxy::handle`] together with the
//! bytes already read, origin-form requests (`/…`) stay with the gateway.
//!
//! Order of checks: credentials (`407`) → the policy (host normalization,
//! `deny_host`, the credential's grant; `403`) → a tunnel slot (`429`) →
//! DNS inside `andromedad` → every resolved address outside the forbidden
//! ranges unless the grant names that IP literal (`403`) → connect only to
//! the checked addresses (no second resolution: no DNS rebinding).

use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use super::addr::is_forbidden;
use super::credentials::{CredentialTable, Holder};
use crate::backend::BoxFut;

/// Largest request head (request line and headers).
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// How long connecting to the destination may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Who handles a request on the shared listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// `CONNECT` or an absolute URI: the egress proxy.
    Egress,
    /// Origin-form (`/v1/messages`): the model gateway.
    Gateway,
}

/// Classify a request line.
#[must_use]
pub fn route(request_line: &str) -> Route {
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let absolute = target
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        || target
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"));
    if method == "CONNECT" || absolute {
        Route::Egress
    } else {
        Route::Gateway
    }
}

/// The policy's answer for one destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Allowed. `literal` is set when the matching grant names this exact
    /// IP address, which may then be a forbidden one (a deliberate grant).
    Allow { literal: Option<IpAddr> },
    /// Refused by `rule` (a `deny_host` entry, `not_granted`, …).
    Deny { rule: String },
}

/// What `andromedad` decides from T02: host normalization (`hosts.rs`),
/// `deny_host` of Ring 0 and Ring 1, and the grant of the credential
/// (`EgressGrant::Hosts` against the snapshot, `Live` against the current
/// generation and envelopes).
pub trait EgressPolicy: Send + Sync {
    fn decide(&self, holder: &Holder, host: &str, port: u16) -> Decision;
}

/// Name resolution, replaceable in tests.
pub trait Resolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> BoxFut<'_, io::Result<Vec<SocketAddr>>>;
}

/// The system resolver (`getaddrinfo` through tokio).
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str, port: u16) -> BoxFut<'_, io::Result<Vec<SocketAddr>>> {
        let host = host.to_owned();
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host.as_str(), port))
                .await?
                .collect())
        })
    }
}

/// The proxy `andromedad` shares with the gateway's listener.
pub struct EgressProxy {
    credentials: Arc<CredentialTable>,
    policy: Arc<dyn EgressPolicy>,
    resolver: Arc<dyn Resolver>,
}

/// A parsed request head.
struct Head {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
}

impl Head {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Read until the blank line; returns the head and whatever followed it.
async fn read_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(end + 4);
            return Ok(Some((buf, rest)));
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Ok(None);
        }
        let mut chunk = [0_u8; 4096];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn parse_head(bytes: &[u8]) -> Option<Head> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target, version) = (first.next()?, first.next()?, first.next()?);
    if first.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        let (name, value) = line.split_once(':')?;
        if name.is_empty()
            || name
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return None;
        }
        headers.push((name.to_owned(), value.trim().to_owned()));
    }
    Some(Head {
        method: method.to_owned(),
        target: target.to_owned(),
        version: version.to_owned(),
        headers,
    })
}

/// Standard base64 without line breaks.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        }))
    };
    let bytes = text.trim_end_matches('=').as_bytes();
    if !text.len().is_multiple_of(4) || text.len() - bytes.len() > 2 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0_u32;
        for (i, c) in chunk.iter().enumerate() {
            n |= value(*c)? << (18 - 6 * i);
        }
        let [_, a, b, c] = n.to_be_bytes();
        out.push(a);
        if chunk.len() > 2 {
            out.push(b);
        }
        if chunk.len() > 3 {
            out.push(c);
        }
    }
    Some(out)
}

fn credentials(head: &Head) -> Option<(String, String)> {
    let value = head.header("proxy-authorization")?;
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(base64_decode(encoded.trim())?).ok()?;
    let (user, password) = decoded.split_once(':')?;
    Some((user.to_owned(), password.to_owned()))
}

/// `host:port`, with brackets around an IPv6 literal.
fn split_authority(authority: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(port) => port.parse().ok()?,
            None if after.is_empty() => default_port?,
            None => return None,
        };
        return Some((host.to_owned(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Some((host.to_owned(), port.parse().ok()?)),
        Some(_) => None,
        None => Some((authority.to_owned(), default_port?)),
    }
}

/// The destination and, for an absolute URI, the origin-form target.
fn destination(head: &Head) -> Option<(String, u16, Option<String>)> {
    if head.method == "CONNECT" {
        let (host, port) = split_authority(&head.target, None)?;
        return Some((host, port, None));
    }
    let rest = head
        .target
        .get(..7)
        .filter(|s| s.eq_ignore_ascii_case("http://"))
        .map(|_| &head.target[7..])?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return None;
    }
    let (host, port) = split_authority(authority, Some(80))?;
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    Some((host, port, Some(path)))
}

async fn respond<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: &str,
    extra: &[(&str, &str)],
    body: Option<serde_json::Value>,
) -> io::Result<()> {
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let mut text = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !body.is_empty() {
        text.push_str("Content-Type: application/json\r\n");
    }
    for (name, value) in extra {
        let _ = write!(text, "{name}: {value}\r\n");
    }
    text.push_str("\r\n");
    text.push_str(&body);
    stream.write_all(text.as_bytes()).await?;
    stream.shutdown().await
}

fn forbidden(host: &str, rule: &str, message: &str) -> serde_json::Value {
    json!({"error": "forbidden", "message": message, "details": {"host": host, "rule": rule}})
}

/// Hop-by-hop and proxy headers are not forwarded.
const DROPPED: &[&str] = &[
    "proxy-authorization",
    "proxy-connection",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
];

impl EgressProxy {
    #[must_use]
    pub fn new(
        credentials: Arc<CredentialTable>,
        policy: Arc<dyn EgressPolicy>,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        Self {
            credentials,
            policy,
            resolver,
        }
    }

    /// Serve one connection the listener routed here; `read` holds the
    /// bytes it already read. Returns when the connection ends.
    ///
    /// # Errors
    /// I/O errors on the client side.
    pub async fn handle<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut stream: S,
        read: Vec<u8>,
    ) -> io::Result<()> {
        let Some((head_bytes, rest)) = read_head(&mut stream, read).await? else {
            return respond(&mut stream, "400 Bad Request", &[], None).await;
        };
        let Some(head) = parse_head(&head_bytes) else {
            return respond(&mut stream, "400 Bad Request", &[], None).await;
        };
        let holder = credentials(&head)
            .and_then(|(user, password)| self.credentials.authenticate(&user, &password));
        let Some(holder) = holder else {
            return respond(
                &mut stream,
                "407 Proxy Authentication Required",
                &[("Proxy-Authenticate", "Basic realm=\"andromeda-egress\"")],
                None,
            )
            .await;
        };
        let Some((host, port, path)) = destination(&head) else {
            return respond(&mut stream, "400 Bad Request", &[], None).await;
        };
        let refuse = |rule: &str, message: &str| {
            self.credentials.denied(&holder.user);
            forbidden(&host, rule, message)
        };
        let literal = match self.policy.decide(&holder, &host, port) {
            Decision::Allow { literal } => literal,
            Decision::Deny { rule } => {
                let body = refuse(&rule, "the destination is not granted");
                return respond(&mut stream, "403 Forbidden", &[], Some(body)).await;
            }
        };
        let Some(lease) = self.credentials.lease(&holder.user) else {
            return respond(&mut stream, "429 Too Many Requests", &[], None).await;
        };
        let addresses = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => match self.resolver.resolve(&host, port).await {
                Ok(addresses) if !addresses.is_empty() => addresses,
                _ => return respond(&mut stream, "502 Bad Gateway", &[], None).await,
            },
        };
        // Every answer must pass: one private address among public ones is
        // how rebinding attacks start.
        if addresses
            .iter()
            .any(|a| is_forbidden(a.ip()) && literal != Some(a.ip()))
        {
            let body = refuse(
                "forbidden_address",
                "the destination resolves to a forbidden address",
            );
            return respond(&mut stream, "403 Forbidden", &[], Some(body)).await;
        }
        let mut upstream = None;
        for address in &addresses {
            if let Ok(Ok(connected)) =
                tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await
            {
                upstream = Some(connected);
                break;
            }
        }
        let Some(mut upstream) = upstream else {
            return respond(&mut stream, "502 Bad Gateway", &[], None).await;
        };
        match path {
            None => {
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
            }
            Some(path) => {
                let mut forwarded = format!("{} {path} {}\r\n", head.method, head.version);
                for (name, value) in &head.headers {
                    if !DROPPED.iter().any(|d| name.eq_ignore_ascii_case(d)) {
                        let _ = write!(forwarded, "{name}: {value}\r\n");
                    }
                }
                forwarded.push_str("Connection: close\r\n\r\n");
                upstream.write_all(forwarded.as_bytes()).await?;
            }
        }
        upstream.write_all(&rest).await?;
        let carried = tokio::io::copy_bidirectional(&mut stream, &mut upstream)
            .await
            .map_or(0, |(up, down)| up.saturating_add(down));
        lease.add_bytes(carried.saturating_add(rest.len() as u64));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_request_line_decides_the_route() {
        assert_eq!(route("CONNECT example.com:443 HTTP/1.1"), Route::Egress);
        assert_eq!(route("GET http://example.com/ HTTP/1.1"), Route::Egress);
        assert_eq!(route("GET HTTPS://example.com/ HTTP/1.1"), Route::Egress);
        assert_eq!(route("POST /v1/messages HTTP/1.1"), Route::Gateway);
        assert_eq!(route("GET / HTTP/1.1"), Route::Gateway);
        assert_eq!(route(""), Route::Gateway);
    }

    #[test]
    fn base64_round_trips_with_the_encoder() {
        for text in ["", "a", "ab", "abc", "exec-x:0123456789abcdef"] {
            let encoded = crate::api::base64(text.as_bytes());
            assert_eq!(base64_decode(&encoded).unwrap(), text.as_bytes(), "{text}");
        }
        assert!(base64_decode("abc").is_none());
        assert!(base64_decode("a===").is_none());
        assert!(base64_decode("ab!=").is_none());
    }

    #[test]
    fn destinations_parse_strictly() {
        let head =
            |line: &str| parse_head(format!("{line}\r\nHost: x\r\n\r\n").as_bytes()).unwrap();
        let d = |line: &str| destination(&head(line));
        assert_eq!(
            d("CONNECT example.com:443 HTTP/1.1"),
            Some(("example.com".into(), 443, None))
        );
        assert_eq!(
            d("CONNECT [2001:db8::1]:443 HTTP/1.1"),
            Some(("2001:db8::1".into(), 443, None))
        );
        assert_eq!(d("CONNECT example.com HTTP/1.1"), None);
        assert_eq!(
            d("GET http://example.com/a?b HTTP/1.1"),
            Some(("example.com".into(), 80, Some("/a?b".into())))
        );
        assert_eq!(
            d("GET http://example.com:8080 HTTP/1.1"),
            Some(("example.com".into(), 8080, Some("/".into())))
        );
        assert_eq!(d("GET http://user@example.com/ HTTP/1.1"), None);
        assert_eq!(d("GET https://example.com/ HTTP/1.1"), None);
        assert!(parse_head(b"GET / HTTP/2\r\n\r\n").is_none());
        assert!(parse_head(b"GET / HTTP/1.1\r\nBad Header: x\r\n\r\n").is_none());
    }
}
