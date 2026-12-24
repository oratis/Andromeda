//! The controlled egress proxy (T06 §4.9.3). It shares `127.0.0.1:7780`
//! with T05's model gateway: the listener reads the request line and calls
//! [`route`]; `CONNECT host:port` (authority-form) and absolute URIs
//! (`GET http://…`) are handed to [`EgressProxy::handle`] together with the
//! bytes already read, origin-form requests (`/…`) stay with the gateway.
//!
//! Order of checks: credentials (`407`) → the policy (host normalization,
//! `deny_host`, the credential's grant; `403`) → the byte budget (`403`) →
//! a tunnel slot (`429`) → DNS inside `andromedad` → every resolved address
//! against `deny_host` and outside the forbidden ranges, the latter unless
//! the grant names that IP literal (`403`; the cloud metadata addresses
//! even then) → connect only to the checked addresses (no second
//! resolution: no DNS rebinding).

use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::addr::{is_forbidden, is_metadata};
use super::credentials::{CredentialTable, Holder, Lease};
use crate::backend::BoxFut;

/// Largest request head (request line and headers).
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// How long connecting to the destination may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the request head may take to arrive; it is read before the
/// credential is checked (#158 review).
pub const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// How long name resolution may take.
pub const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
/// A tunnel with no traffic either way for this long is closed.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Bytes copied per read in a tunnel, and so the most a revocation can
/// leave uncounted per direction.
const CHUNK: usize = 16 * 1024;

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
    /// The proxy checks an `EgressGrant::HostsOnPorts` grant's ports and
    /// hosts itself before asking; for it, `decide` adds `deny_host` and
    /// may refuse further.
    fn decide(&self, holder: &Holder, host: &str, port: u16) -> Decision;
    /// The `deny_host` rule (Ring 0 or Ring 1) one resolved address hits
    /// on `port`, if any: T02's `denied_address`. Called for every address
    /// before connecting, so a granted name, or any name under `full`,
    /// cannot reach an address a rule denies (#158 review).
    fn deny_address(&self, addr: IpAddr, port: u16) -> Option<String>;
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

/// The proxy's deadlines. [`Timeouts::default`] is the deployed set;
/// tests shorten them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    pub head: Duration,
    pub resolve: Duration,
    pub connect: Duration,
    pub idle: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            head: HEAD_TIMEOUT,
            resolve: RESOLVE_TIMEOUT,
            connect: CONNECT_TIMEOUT,
            idle: IDLE_TIMEOUT,
        }
    }
}

/// The proxy `andromedad` shares with the gateway's listener.
pub struct EgressProxy {
    credentials: Arc<CredentialTable>,
    policy: Arc<dyn EgressPolicy>,
    resolver: Arc<dyn Resolver>,
    timeouts: Timeouts,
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
    // A lone CR or LF inside a line would be forwarded as is and read as a
    // line break upstream (#158 review); NUL, form feed and the other
    // controls are no better (RFC 9110 §5.5). A value may hold a tab.
    if text
        .split("\r\n")
        .any(|line| line.chars().any(|c| c.is_ascii_control() && c != '\t'))
    {
        return None;
    }
    let mut first = lines.next()?.split(' ');
    let (method, target, version) = (first.next()?, first.next()?, first.next()?);
    // The request line is visible ASCII around its two spaces (RFC 9112
    // §3): a tab or a non-ASCII space in the target is a word break to a
    // lenient upstream, and a host the policy would see with it (T06-19
    // fuzzing).
    let visible = |word: &str| !word.is_empty() && word.bytes().all(|b| b.is_ascii_graphic());
    if first.next().is_some()
        || !version.starts_with("HTTP/1.")
        || ![method, target, version].into_iter().all(visible)
    {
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

/// `host:port`, with brackets around an IPv6 literal. The host is never
/// empty (RFC 9110 §4.2.1).
fn split_authority(authority: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(port) => port.parse().ok()?,
            None if after.is_empty() => default_port?,
            None => return None,
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, port.parse().ok()?),
            Some(_) => return None,
            None => (authority, default_port?),
        }
    };
    (!host.is_empty()).then(|| (host.to_owned(), port))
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
    let (host, port) = split_authority(authority, andromeda_core::default_port("http"))?;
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

/// An IP literal host in its canonical form (`::ffff:a.b.c.d` becomes
/// `a.b.c.d`), so the policy sees one spelling; names are left alone.
fn canonical_host(host: &str) -> String {
    host.parse::<IpAddr>()
        .map_or_else(|_| host.to_owned(), |ip| ip.to_canonical().to_string())
}

/// The `Host` header for an absolute URI's authority: a proxy replaces
/// whatever the client sent (RFC 9112 §3.2.2).
fn host_header(host: &str, port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if Some(port) == andromeda_core::default_port("http") {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// When something last moved through a tunnel, in either direction.
struct Activity(Mutex<Instant>);

impl Activity {
    fn new() -> Self {
        Self(Mutex::new(Instant::now()))
    }

    fn last(&self) -> MutexGuard<'_, Instant> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn moved(&self) {
        *self.last() = Instant::now();
    }

    /// Resolves once nothing has moved for `idle`.
    async fn stopped_for(&self, idle: Duration) {
        loop {
            let until = *self.last() + idle;
            if until <= Instant::now() {
                return;
            }
            tokio::time::sleep_until(until).await;
        }
    }
}

/// One direction of a tunnel: what `from` sends goes to `to`, counted as
/// it is written, and the end of `from` closes `to` for writing. An error
/// ends the whole tunnel: a side failed, or the lease is over.
async fn carry<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut from: R,
    mut to: W,
    lease: &Lease<'_>,
    activity: &Activity,
) -> io::Result<()> {
    let mut buf = vec![0_u8; CHUNK];
    loop {
        let n = from.read(&mut buf).await?;
        activity.moved();
        if n == 0 {
            return to.shutdown().await;
        }
        let mut left = &buf[..n];
        while !left.is_empty() {
            let written = to.write(left).await?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            activity.moved();
            left = &left[written..];
            if !lease.add_bytes(written as u64) {
                return Err(io::Error::other("the credential's lease is over"));
            }
        }
    }
}

/// Copy both ways, counting bytes as they pass, until both sides close,
/// either side fails, nothing moves for the idle timeout, the credential is
/// revoked or its byte limit is used up (#158 review). Each direction has
/// a loop of its own: a side that does not read for now stops only what is
/// sent to it, while what it sends goes on (one that writes before it
/// reads would otherwise wait for the tunnel, and the tunnel for it, until
/// the idle timeout).
async fn tunnel<C, U>(client: &mut C, upstream: &mut U, lease: &Lease<'_>, idle: Duration)
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let activity = Activity::new();
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    let both = async {
        tokio::try_join!(
            carry(client_read, upstream_write, lease, &activity),
            carry(upstream_read, client_write, lease, &activity),
        )
    };
    tokio::select! {
        _ = both => {}
        () = activity.stopped_for(idle) => {}
        () = lease.revoked() => {}
    }
}

/// What goes out between the lease and the tunnel: `200` to the client
/// for `CONNECT`, or the rewritten head to the upstream for an absolute
/// URI; then whatever the client sent after its head. Each write is
/// [`bounded`] like the tunnel's: an upstream that accepts and never reads
/// would otherwise keep the lease, one of the 256, until `andromedad`
/// restarts (#158 re-review).
async fn opening<C: AsyncWrite + Unpin, U: AsyncWrite + Unpin>(
    client: &mut C,
    upstream: &mut U,
    forwarded: Option<&[u8]>,
    rest: &[u8],
    lease: &mut Lease<'_>,
    idle: Duration,
) -> io::Result<()> {
    match forwarded {
        None => bounded(client.write_all(ESTABLISHED), lease, idle).await?,
        Some(head) => bounded(upstream.write_all(head), lease, idle).await?,
    }
    bounded(upstream.write_all(rest), lease, idle).await
}

/// The answer to a granted `CONNECT`.
const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

/// A write that ends with the tunnel's limits: a peer that keeps its
/// window at zero would otherwise hold it, and its descriptor, forever,
/// out of reach of the idle timeout and of revocation (#158 re-review).
async fn bounded<F: std::future::Future<Output = io::Result<()>>>(
    write: F,
    lease: &mut Lease<'_>,
    idle: Duration,
) -> io::Result<()> {
    tokio::select! {
        written = write => written,
        () = tokio::time::sleep(idle) => {
            Err(io::Error::new(io::ErrorKind::TimedOut, "the write stalled"))
        }
        () = lease.revoked() => Err(io::Error::other("the credential was revoked")),
    }
}

fn forbidden(host: &str, rule: &str, message: &str) -> serde_json::Value {
    json!({"error": "forbidden", "message": message, "details": {"host": host, "rule": rule}})
}

/// Hop-by-hop and proxy headers are not forwarded; `Host` is replaced by
/// the URI's authority.
const DROPPED: &[&str] = &[
    "host",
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
            timeouts: Timeouts::default(),
        }
    }

    /// The same proxy with other deadlines.
    #[must_use]
    pub const fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    /// Serve one connection the listener routed here; `read` holds the
    /// bytes it already read. Returns when the connection ends.
    ///
    /// `slot` is the connection's place under the shared listener's
    /// `max_connections` (T05's `ConnectionSlot`, #180; anything whose drop
    /// frees the place). It is dropped once the connection is counted by
    /// the proxy's own limits: the head read, the credential checked and
    /// a tunnel lease taken. A connection that never gets that far (a bare
    /// `CONNECT` line, a stalled head, a refusal) keeps it until it ends,
    /// so no local process can hold connections outside both limits.
    ///
    /// # Errors
    /// I/O errors on the client side.
    pub async fn handle<S: AsyncRead + AsyncWrite + Unpin, Slot: Send>(
        &self,
        mut stream: S,
        read: Vec<u8>,
        slot: Slot,
    ) -> io::Result<()> {
        let head = tokio::time::timeout(self.timeouts.head, read_head(&mut stream, read)).await;
        let Ok(head) = head else {
            return respond(&mut stream, "408 Request Timeout", &[], None).await;
        };
        let Some((head_bytes, rest)) = head? else {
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
        let host = canonical_host(&host);
        let refuse = |rule: &str, message: &str| {
            self.credentials.denied(&holder.user);
            forbidden(&host, rule, message)
        };
        // A grant with ports (the apt channel's `os_packages`) is checked
        // here, before the policy: a port outside it is never reached.
        if !holder.grant.port_allowed(port) {
            let body = refuse("port_not_granted", "the destination port is not granted");
            return respond(&mut stream, "403 Forbidden", &[], Some(body)).await;
        }
        if !holder.grant.host_allowed(&host) {
            let body = refuse("host_not_granted", "the destination host is not granted");
            return respond(&mut stream, "403 Forbidden", &[], Some(body)).await;
        }
        let literal = match self.policy.decide(&holder, &host, port) {
            Decision::Allow { literal } => literal,
            Decision::Deny { rule } => {
                let body = refuse(&rule, "the destination is not granted");
                return respond(&mut stream, "403 Forbidden", &[], Some(body)).await;
            }
        };
        if self.credentials.over_budget(&holder.user) {
            let body = refuse("egress_budget", "the egress byte budget is used up");
            return respond(&mut stream, "403 Forbidden", &[], Some(body)).await;
        }
        let Some(mut lease) = self.credentials.lease(&holder.user) else {
            return respond(&mut stream, "429 Too Many Requests", &[], None).await;
        };
        // Counted by the proxy from here on (64 per credential, 256 for
        // executions): the listener's place goes back.
        drop(slot);
        // From here on everything ends with the credential or the idle
        // timeout, since the lease is one of the 256 (#158 re-review).
        let idle = self.timeouts.idle;
        let addresses = match self.checked_addresses(&host, port, literal).await {
            Ok(addresses) => addresses,
            Err(Refused::Status(status)) => {
                return bounded(respond(&mut stream, status, &[], None), &mut lease, idle).await;
            }
            Err(Refused::Rule(rule, message)) => {
                let body = refuse(&rule, message);
                let answer = respond(&mut stream, "403 Forbidden", &[], Some(body));
                return bounded(answer, &mut lease, idle).await;
            }
        };
        let connect = async {
            for address in &addresses {
                if let Ok(Ok(connected)) =
                    tokio::time::timeout(self.timeouts.connect, TcpStream::connect(address)).await
                {
                    // Small writes (a TLS handshake, an interactive
                    // protocol) are passed on at once. The listener sets
                    // it on the client's side.
                    let _ = connected.set_nodelay(true);
                    return Some(connected);
                }
            }
            None
        };
        let upstream = tokio::select! {
            upstream = connect => upstream,
            () = lease.revoked() => return Ok(()),
        };
        let Some(mut upstream) = upstream else {
            let answer = respond(&mut stream, "502 Bad Gateway", &[], None);
            return bounded(answer, &mut lease, idle).await;
        };
        let forwarded = path.map(|path| forwarded_head(&head, &path, &host, port));
        let forwarded = forwarded.as_ref().map(String::as_bytes);
        opening(
            &mut stream,
            &mut upstream,
            forwarded,
            &rest,
            &mut lease,
            idle,
        )
        .await?;
        if lease.add_bytes(rest.len() as u64) {
            tunnel(&mut stream, &mut upstream, &lease, idle).await;
        }
        Ok(())
    }

    /// Resolve `host` (an IP literal stands for itself) and check every
    /// answer: `deny_host` first, so a name that resolves to a denied
    /// address, or a numeric spelling the resolver turns into one, is
    /// refused by that rule; then the forbidden ranges, unless the grant
    /// names that literal, and the metadata addresses always. One bad
    /// answer among good ones is how rebinding attacks start, so every
    /// answer must pass.
    async fn checked_addresses(
        &self,
        host: &str,
        port: u16,
        literal: Option<IpAddr>,
    ) -> Result<Vec<SocketAddr>, Refused> {
        let addresses = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => {
                match tokio::time::timeout(self.timeouts.resolve, self.resolver.resolve(host, port))
                    .await
                {
                    Ok(Ok(addresses)) if !addresses.is_empty() => addresses,
                    Ok(_) => return Err(Refused::Status("502 Bad Gateway")),
                    Err(_) => return Err(Refused::Status("504 Gateway Timeout")),
                }
            }
        };
        let addresses: Vec<SocketAddr> = addresses
            .into_iter()
            .map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()))
            .collect();
        if let Some(rule) = addresses
            .iter()
            .find_map(|a| self.policy.deny_address(a.ip(), port))
        {
            return Err(Refused::Rule(
                rule,
                "the destination resolves to a denied address",
            ));
        }
        if addresses
            .iter()
            .any(|a| is_metadata(a.ip()) || (is_forbidden(a.ip()) && literal != Some(a.ip())))
        {
            return Err(Refused::Rule(
                "forbidden_address".to_owned(),
                "the destination resolves to a forbidden address",
            ));
        }
        Ok(addresses)
    }
}

/// Why [`EgressProxy::checked_addresses`] refused.
enum Refused {
    /// Answer with this status and no body.
    Status(&'static str),
    /// `403` with the rule and message.
    Rule(String, &'static str),
}

/// An absolute-form request rewritten to origin-form for the upstream.
fn forwarded_head(head: &Head, path: &str, host: &str, port: u16) -> String {
    let mut forwarded = format!("{} {path} {}\r\n", head.method, head.version);
    let _ = write!(forwarded, "Host: {}\r\n", host_header(host, port));
    for (name, value) in &head.headers {
        if !DROPPED.iter().any(|d| name.eq_ignore_ascii_case(d)) {
            let _ = write!(forwarded, "{name}: {value}\r\n");
        }
    }
    forwarded.push_str("Connection: close\r\n\r\n");
    forwarded
}

/// The fuzz entry for the head (T06-19): everything the proxy derives from
/// the bytes before the blank line, without a socket. A head that parses
/// and names an absolute URI yields a forwarded head that parses back to
/// the same request: nothing in the client's bytes splits it in two.
pub(crate) fn fuzz_head(bytes: &[u8]) {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let _ = route(text.split("\r\n").next().unwrap_or(""));
    }
    let Some(head) = parse_head(bytes) else {
        return;
    };
    let _ = credentials(&head);
    let Some((host, port, path)) = destination(&head) else {
        return;
    };
    let host = canonical_host(&host);
    // What the egress policy and the resolver get, `CONNECT` included
    // (#199 review: the early return skipped HTTPS, the main path).
    assert!(!host.is_empty(), "an empty host reaches the policy");
    assert!(
        host.bytes().all(|b| b.is_ascii_graphic()),
        "a host the policy cannot match exactly: {host:?}"
    );
    let Some(path) = path else {
        return;
    };
    let forwarded = forwarded_head(&head, &path, &host, port);
    assert_eq!(
        forwarded.find("\r\n\r\n"),
        Some(forwarded.len() - 4),
        "the forwarded head ends at its only blank line: {forwarded:?}"
    );
    let again = parse_head(forwarded.as_bytes()).expect("the forwarded head parses");
    assert_eq!(
        (again.method.as_str(), again.target.as_str()),
        (head.method.as_str(), path.as_str()),
        "the forwarded request line"
    );
    assert_eq!(again.version, head.version, "the forwarded version");
    let expected: Vec<(String, String)> =
        std::iter::once(("Host".to_owned(), host_header(&host, port)))
            .chain(
                head.headers
                    .iter()
                    .filter(|(name, _)| !DROPPED.iter().any(|d| name.eq_ignore_ascii_case(d)))
                    .cloned(),
            )
            .chain(std::iter::once((
                "Connection".to_owned(),
                "close".to_owned(),
            )))
            .collect();
    assert_eq!(again.headers, expected, "the forwarded headers");
    // The upstream sees the host the policy decided on.
    let named = again
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.as_str())
        .expect("a Host header");
    let named_host = named.strip_prefix('[').map_or_else(
        || named.rsplit_once(':').map_or(named, |(h, _)| h),
        |rest| rest.split_once(']').map_or(rest, |(h, _)| h),
    );
    assert_eq!(named_host, host, "the Host header names another host");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::{CredentialKind, EgressGrant};
    use crate::proto::SpawnId;

    /// A lease on a fresh `exec-` credential of `table`.
    fn leased(table: &CredentialTable) -> (Lease<'_>, SpawnId) {
        let id = SpawnId::new();
        let listen = SocketAddr::from(([127, 0, 0, 1], 7780));
        let _ = table.issue(CredentialKind::Exec, id, EgressGrant::Any, listen);
        (table.lease(&format!("exec-{id}")).unwrap(), id)
    }

    /// What goes out before the tunnel, and how much the client takes.
    type Case<'a> = (Option<&'a [u8]>, &'a [u8], usize);

    /// The #158 re-review, blocker 2: each write between the lease and the
    /// tunnel (`200` to the client, the forwarded head, the bytes after
    /// the head) to a peer that never reads ends when the credential is
    /// revoked, and with the idle timeout otherwise.
    #[tokio::test]
    async fn writes_before_the_tunnel_end_with_the_credential_or_idle() {
        let big = vec![0_u8; 64 * 1024];
        // Which write stalls: (forwarded head, rest, the client's buffer).
        let cases: [Case<'_>; 3] = [
            (None, b"", 8),
            (Some(&big), b"", 1 << 20),
            (None, &big, 1 << 20),
        ];
        for (i, (forwarded, rest, client_buffer)) in cases.into_iter().enumerate() {
            for revoke in [true, false] {
                let table = CredentialTable::default();
                let (mut lease, id) = leased(&table);
                // The far ends stay open and are never read.
                let (mut client, _client_far) = tokio::io::duplex(client_buffer);
                let (mut upstream, _upstream_far) = tokio::io::duplex(64);
                let idle = if revoke {
                    Duration::from_secs(300)
                } else {
                    Duration::from_millis(200)
                };
                let open = opening(
                    &mut client,
                    &mut upstream,
                    forwarded,
                    rest,
                    &mut lease,
                    idle,
                );
                let revoker = async {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if revoke {
                        let _ = table.revoke(CredentialKind::Exec, id);
                    }
                };
                let ended = tokio::time::timeout(Duration::from_secs(2), async {
                    tokio::join!(open, revoker).0
                })
                .await;
                assert!(
                    matches!(ended, Ok(Err(_))),
                    "case {i}, revoke {revoke}: {ended:?}"
                );
            }
        }
    }

    /// The same writes complete when the peers read.
    #[tokio::test]
    async fn writes_before_the_tunnel_complete_when_read() {
        let table = CredentialTable::default();
        let (mut lease, _) = leased(&table);
        let (mut client, mut client_far) = tokio::io::duplex(64);
        let (mut upstream, mut upstream_far) = tokio::io::duplex(64);
        let idle = Duration::from_secs(300);
        let open = async {
            opening(&mut client, &mut upstream, None, b"rest", &mut lease, idle).await?;
            opening(
                &mut client,
                &mut upstream,
                Some(b"head"),
                b"",
                &mut lease,
                idle,
            )
            .await
        };
        let read = async {
            let mut answer = vec![0_u8; ESTABLISHED.len()];
            client_far.read_exact(&mut answer).await.unwrap();
            let mut sent = [0_u8; 8];
            upstream_far.read_exact(&mut sent).await.unwrap();
            (answer, sent)
        };
        let (opened, (answer, sent)) = tokio::join!(open, read);
        opened.unwrap();
        assert_eq!(answer, ESTABLISHED);
        assert_eq!(&sent, b"resthead");
    }

    const BIG: usize = 1 << 20;

    /// The bug: a write that waited in one direction stopped the other
    /// one's reads. A destination that sends all of its answer before it
    /// reads on then waited for the tunnel and the tunnel for it, until
    /// the idle timeout.
    #[tokio::test]
    async fn a_direction_that_waits_does_not_stop_the_other() {
        let table = CredentialTable::default();
        let (lease, id) = leased(&table);
        let (mut client, client_far) = tokio::io::duplex(1024);
        let (mut upstream, mut upstream_far) = tokio::io::duplex(1024);
        let ends = async {
            let (mut read, mut write) = tokio::io::split(client_far);
            let client = async {
                let mut answer = Vec::new();
                let sent = async {
                    write.write_all(&vec![1_u8; BIG]).await.unwrap();
                    write.shutdown().await.unwrap();
                };
                let (read, ()) = tokio::join!(read.read_to_end(&mut answer), sent);
                read.unwrap()
            };
            let destination = async {
                upstream_far.write_all(&vec![2_u8; BIG]).await.unwrap();
                upstream_far.shutdown().await.unwrap();
                let mut request = Vec::new();
                upstream_far.read_to_end(&mut request).await.unwrap()
            };
            tokio::join!(client, destination)
        };
        let idle = Duration::from_secs(300);
        let done = tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(tunnel(&mut client, &mut upstream, &lease, idle), ends).1
        })
        .await
        .expect("the directions waited for each other");
        assert_eq!(done, (BIG, BIG));
        assert_eq!(
            table.stats(&format!("exec-{id}")).unwrap().bytes,
            2 * BIG as u64
        );
    }

    /// The idle time is the tunnel's: one direction that waits is fine
    /// while the other one moves; when neither does, the tunnel ends. The
    /// bytes written until then are counted.
    #[tokio::test(start_paused = true)]
    async fn a_tunnel_is_idle_only_when_neither_direction_moves() {
        let table = CredentialTable::default();
        let (lease, id) = leased(&table);
        let (mut client, mut client_far) = tokio::io::duplex(1024);
        let (mut upstream, mut upstream_far) = tokio::io::duplex(1024);
        let idle = Duration::from_secs(300);
        let started = Instant::now();
        let ends = async {
            // Never read by the destination: this direction waits.
            client_far.write_all(&[1; 1500]).await.unwrap();
            for _ in 0..5 {
                tokio::time::sleep(Duration::from_secs(200)).await;
                upstream_far.write_all(b"tick").await.unwrap();
                let mut tick = [0_u8; 4];
                client_far.read_exact(&mut tick).await.unwrap();
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = tunnel(&mut client, &mut upstream, &lease, idle) => {}
            () = ends => unreachable!(),
        }
        assert_eq!(started.elapsed(), Duration::from_secs(5 * 200) + idle);
        assert_eq!(
            table.stats(&format!("exec-{id}")).unwrap().bytes,
            1024 + 5 * 4
        );
    }

    /// Revoking the credential and using up its bytes end a tunnel whose
    /// two directions both wait or both move.
    #[tokio::test(start_paused = true)]
    async fn the_lease_ends_both_directions() {
        for revoke in [true, false] {
            let table = CredentialTable::default();
            let (lease, id) = leased(&table);
            if !revoke {
                table.set_byte_limit(CredentialKind::Exec, id, Some(100_000));
            }
            let (mut client, client_far) = tokio::io::duplex(1024);
            let (mut upstream, upstream_far) = tokio::io::duplex(1024);
            let pump = async |far: tokio::io::DuplexStream| {
                let (mut read, mut write) = tokio::io::split(far);
                let sent = async {
                    let chunk = [0_u8; 512];
                    for _ in 0..2048 {
                        write.write_all(&chunk).await.unwrap();
                    }
                };
                if revoke {
                    sent.await;
                } else {
                    let mut sink = tokio::io::sink();
                    let _ = tokio::join!(tokio::io::copy(&mut read, &mut sink), sent);
                }
            };
            let ends = async {
                tokio::join!(pump(client_far), pump(upstream_far));
            };
            let revoker = async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                if revoke {
                    let _ = table.revoke(CredentialKind::Exec, id);
                }
                std::future::pending::<()>().await;
            };
            let started = Instant::now();
            tokio::select! {
                () = tunnel(&mut client, &mut upstream, &lease, Duration::from_secs(300)) => {}
                () = ends => unreachable!(),
                () = revoker => unreachable!(),
            }
            assert!(started.elapsed() <= Duration::from_secs(10));
            if !revoke {
                let bytes = table.stats(&format!("exec-{id}")).unwrap().bytes;
                assert!((100_000..101_024).contains(&bytes), "{bytes}");
            }
        }
    }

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
        // A lone LF or CR inside the request line or a value.
        assert!(parse_head(b"GET / HTTP/1.1\nX: y\r\n\r\n").is_none());
        assert!(parse_head(b"GET / HTTP/1.1\r\nX: a\nInjected: b\r\n\r\n").is_none());
        assert!(parse_head(b"GET / HTTP/1.1\r\nX: a\rb\r\n\r\n").is_none());
    }

    /// Found by the `proxy_head` fuzz target (T06-19): a form feed in the
    /// authority reached the policy, the resolver and the forwarded `Host`
    /// header, and a NUL in a value was forwarded upstream.
    #[test]
    fn controls_spaces_and_empty_hosts_are_refused() {
        let found = b"GET http://debian\x0c/e HTTP/1.1\r\nHost: deb.debian.org\r\n\r\n";
        assert!(parse_head(found).is_none());
        assert!(parse_head(b"GET / HTTP/1.1\r\nX: a\0b\r\n\r\n").is_none());
        assert!(parse_head(b"GET / HTTP/1.1\r\nX: a\x7fb\r\n\r\n").is_none());
        assert!(parse_head(b"GET http://a\t/ HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_head("GET http://a\u{a0}b/ HTTP/1.1\r\n\r\n".as_bytes()).is_none());
        assert!(parse_head(b"GET  http://a/ HTTP/1.1\r\n\r\n").is_none());
        // A tab inside a value is allowed (RFC 9110 §5.5).
        let head = parse_head(b"GET http://a/ HTTP/1.1\r\nX: a\tb\r\n\r\n").unwrap();
        assert_eq!(head.header("x"), Some("a\tb"));
        for target in ["http://:80/", "http://[]/", "http:///x"] {
            let line = format!("GET {target} HTTP/1.1\r\n\r\n");
            let head = parse_head(line.as_bytes()).unwrap();
            assert_eq!(destination(&head), None, "{target}");
        }
        let connect = parse_head(b"CONNECT :443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(destination(&connect), None);
        crate::fuzzing::proxy_head(found);
    }

    #[test]
    fn literal_hosts_have_one_spelling() {
        assert_eq!(canonical_host("::ffff:93.184.216.34"), "93.184.216.34");
        assert_eq!(canonical_host("2001:DB8::1"), "2001:db8::1");
        assert_eq!(canonical_host("Example.com"), "Example.com");
        assert_eq!(host_header("2001:db8::1", 8080), "[2001:db8::1]:8080");
        assert_eq!(host_header("example.com", 80), "example.com");
    }
}
