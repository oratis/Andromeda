//! The listener and G1–G9 of the request pipeline (T05 §4.6.3). What comes
//! after admission (attribution, model admission, budgets, the upstream
//! request and metering, G10–G16) is a [`Forward`] that `andromedad` plugs
//! in (T05-8, T05-10); this module never talks to an upstream itself.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::Utc;
use http::{HeaderMap, Request, Response, StatusCode, header};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::auth::{FailureLimiter, Peer, PeerUid, authenticate, presented};
use super::body::{Prepared, check_content_type, prepare};
use super::handoff::{
    ConnectionSlot, FirstLine, Handoff, Rewind, origin_form, read_first_line, trim_line,
};
use super::own_origin::{Absolute, Class, OwnOrigin};
use super::refusal::Refusal;
use super::route::{ProviderRef, RouteKind, Target, family_of, parse_target, provider};
use crate::audit::{AuditPipe, RequestAudit};
use crate::config::GatewayConfig;
use crate::registry::{CompiledModels, Family, Provider};
use crate::secrets::{SecretError, SecretStore};
use crate::token::{TokenMatch, TokenStore};
use crate::upstream::StopSwitch;

/// G1: how long a client may take to send the request line and headers.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Bodies larger than this are parsed on the blocking pool (T05 §4.6.3).
const BLOCKING_PARSE_BYTES: usize = 256 * 1024;
/// The body memory quota is counted in KiB, so it fits a semaphore.
const QUOTA_UNIT: u64 = 1024;
/// How long a client may take to send a whole request body (G6): a slow
/// body would otherwise hold its quota share and a connection for ever.
pub const BODY_TIMEOUT: Duration = Duration::from_secs(60);
/// The headers that carry a gateway token (§4.6.2), removed after G4 so no
/// later stage can log or forward the token.
const TOKEN_HEADERS: [&str; 3] = ["authorization", "x-api-key", "x-goog-api-key"];

/// A response body: whole for the gateway's own answers, streamed for the
/// upstream's (T05-8).
pub type GatewayBody = BoxBody<Bytes, std::io::Error>;

/// A request that passed G1–G9. The gateway token is gone from it: its
/// headers and Gemini's `key` were removed after G4, and `Debug` prints
/// header names and the body's size only.
pub struct Admitted {
    pub target: Target,
    /// The provider as the request's registry generation has it.
    pub provider: Provider,
    /// That generation (T05-14 may install another while this request is
    /// in flight): routes and prices for G11 and G16.
    pub models: Arc<CompiledModels>,
    pub prepared: Prepared,
    pub token: TokenMatch,
    /// The client's headers without the token headers. The upstream request
    /// is rebuilt from an allowlist (T05 §4.6.5), never forwarded wholesale.
    pub headers: HeaderMap,
    pub remote: SocketAddr,
    /// Holds the request's share of the body memory quota until the
    /// forwarder drops it (G16 releases it).
    pub quota: OwnedSemaphorePermit,
}

impl std::fmt::Debug for Admitted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.headers.keys().map(http::HeaderName::as_str).collect();
        formatter
            .debug_struct("Admitted")
            .field("target", &self.target)
            .field("provider", &self.prepared.provider)
            .field("model", &self.prepared.model)
            .field("stream", &self.prepared.stream)
            .field("body_bytes", &self.prepared.body.len())
            .field("token", &(self.token.id, self.token.label))
            .field("headers", &names)
            .field("remote", &self.remote)
            .field("quota_kib", &self.quota.num_permits())
            .finish_non_exhaustive()
    }
}

/// G10–G16, provided by `andromedad`.
pub trait Forward: Send + Sync + 'static {
    fn forward(
        &self,
        request: Admitted,
    ) -> Pin<Box<dyn Future<Output = Response<GatewayBody>> + Send + '_>>;
}

/// What the gateway is built from.
pub struct GatewayParts {
    pub config: GatewayConfig,
    pub models: Arc<CompiledModels>,
    pub tokens: Arc<TokenStore>,
    pub secrets: Arc<SecretStore>,
    /// How the peer uid is found; `None` takes the platform's own
    /// (`/proc/net/tcp*` on Linux) and, where there is none, leaves tokens
    /// unbound (T05 §4.6.2: the posture report says so).
    pub peer: Option<Arc<dyn PeerUid>>,
    pub forward: Arc<dyn Forward>,
    /// The egress proxy sharing the listener; `None` answers every
    /// non-origin-form request 400.
    pub handoff: Option<Arc<dyn Handoff>>,
    /// The emergency stop, shared with `Upstream::with_stop` so that
    /// exchanges in flight end too (T05 §4.9).
    pub stop: StopSwitch,
    /// Where refusals are audited (T05 §4.10): a `model.request` for each
    /// after G4, a per-minute count for those before. The same pipe
    /// `Metering` has; required, so no wiring can leave it out.
    pub audit: Arc<AuditPipe>,
}

/// The model gateway on its listener.
pub struct Gateway {
    config: GatewayConfig,
    models: RwLock<Arc<CompiledModels>>,
    tokens: Arc<TokenStore>,
    secrets: Arc<SecretStore>,
    peer: Option<Arc<dyn PeerUid>>,
    forward: Arc<dyn Forward>,
    handoff: Option<Arc<dyn Handoff>>,
    audit: Arc<AuditPipe>,
    stop: StopSwitch,
    failures: FailureLimiter,
    connections: Arc<Semaphore>,
    body_memory: Arc<Semaphore>,
    /// [`BODY_TIMEOUT`], in milliseconds; tests shorten it.
    body_timeout_ms: std::sync::atomic::AtomicU64,
}

impl Gateway {
    #[must_use]
    pub fn new(parts: GatewayParts) -> Arc<Self> {
        let connections = usize::try_from(parts.config.max_connections).unwrap_or(usize::MAX);
        let memory = usize::try_from(parts.config.body_memory_bytes.div_ceil(QUOTA_UNIT))
            .unwrap_or(usize::MAX)
            .min(Semaphore::MAX_PERMITS);
        Arc::new(Self {
            config: parts.config,
            models: RwLock::new(parts.models),
            tokens: parts.tokens,
            secrets: parts.secrets,
            peer: parts.peer.or_else(platform_peer),
            forward: parts.forward,
            handoff: parts.handoff,
            audit: parts.audit,
            stop: parts.stop,
            failures: FailureLimiter::default(),
            connections: Arc::new(Semaphore::new(connections)),
            body_timeout_ms: std::sync::atomic::AtomicU64::new(
                u64::try_from(BODY_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
            ),
            body_memory: Arc::new(Semaphore::new(memory)),
        })
    }

    /// Shortens [`BODY_TIMEOUT`], for tests only.
    #[doc(hidden)]
    pub fn set_body_timeout(&self, timeout: Duration) {
        self.body_timeout_ms.store(
            u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }

    /// The emergency stop (T04 §4.9 step 4, T05 §4.9). Setting it refuses
    /// new requests at G3 (503 `stopped`), ends every exchange in flight
    /// through the shared [`StopSwitch`], and revokes every gateway token;
    /// LISA gets new ones when it restarts. Clearing it clears only the
    /// flag.
    ///
    /// # Errors
    /// When the revocation cannot be written; the stop applies anyway.
    pub fn set_stopped(&self, stopped: bool) -> Result<(), SecretError> {
        self.stop.set(stopped);
        if stopped {
            self.tokens.revoke_all()?;
        }
        Ok(())
    }

    /// Installs the registry of a new generation (T05-14); requests in
    /// flight keep the one they started with.
    pub fn set_models(&self, models: Arc<CompiledModels>) {
        *self.models.write().unwrap_or_else(PoisonError::into_inner) = models;
    }

    /// The registry new requests take (the last [`Gateway::set_models`]).
    #[must_use]
    pub fn models(&self) -> Arc<CompiledModels> {
        Arc::clone(&self.models.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Accepts connections until the task is dropped. G1: past
    /// `max_connections` a new connection is closed at once. A connection
    /// handed to the egress proxy takes its place along ([`ConnectionSlot`])
    /// and gives it back only after the proxy has counted it (head read,
    /// credentials checked, tunnel lease taken), since its tunnel can live
    /// long and from then on the proxy limits tunnels itself (T06 §4.9.3).
    ///
    /// # Errors
    /// When `listener` is not on a loopback address (the gateway is never
    /// reachable from outside the machine, T05 §4.6.1), or its address
    /// cannot be read.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        if !listener.local_addr()?.ip().to_canonical().is_loopback() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the model gateway listens on loopback only",
            ));
        }
        self.audit.start();
        loop {
            let Ok((stream, remote)) = listener.accept().await else {
                // EMFILE and the like: back off instead of spinning.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let Ok(permit) = Arc::clone(&self.connections).try_acquire_owned() else {
                drop(stream);
                // G1 drops count with the refusals before G4 (#203 review).
                self.audit.unauthenticated();
                continue;
            };
            // Small writes go out at once, a tunnel's too (T06 §4.9.3).
            let _ = stream.set_nodelay(true);
            let gateway = Arc::clone(&self);
            tokio::spawn(async move {
                gateway.connection(stream, remote, permit).await;
            });
        }
    }

    async fn connection(
        self: Arc<Self>,
        mut stream: TcpStream,
        remote: SocketAddr,
        permit: OwnedSemaphorePermit,
    ) {
        let Ok(local) = stream.local_addr() else {
            return;
        };
        let first = tokio::time::timeout(HEADER_TIMEOUT, read_first_line(&mut stream)).await;
        let (line, read) = match first {
            Ok(Ok((FirstLine::Line(line), read))) => (line, read),
            Ok(Ok((FirstLine::TooLong, _))) => {
                self.audit.unauthenticated();
                let _ = stream.write_all(&plain_400("request line too long")).await;
                return;
            }
            _ => return,
        };
        // The gateway's own origin in absolute form (LISA's proxy agent, T11
        // §9 #13) is the gateway's, in origin form; another loopback
        // destination is refused here, never handed to the proxy.
        let own = OwnOrigin::of(local);
        let (read, line) = match own.classify(trim_line(&line)) {
            Class::Own(origin) => {
                let ending: &[u8] = if line.ends_with(b"\r\n") {
                    b"\r\n"
                } else {
                    b"\n"
                };
                let mut rewritten = origin.clone();
                rewritten.extend_from_slice(ending);
                rewritten.extend_from_slice(&read[line.len()..]);
                (rewritten, origin)
            }
            Class::Refused => {
                self.audit.unauthenticated();
                let _ = stream.write_all(&plain_403(LOOPBACK_REFUSED)).await;
                return;
            }
            Class::Other => {
                let trimmed = trim_line(&line).to_vec();
                (read, trimmed)
            }
        };
        let line = line.as_slice();
        if let Some(handoff) = &self.handoff
            && handoff.claims(line)
        {
            // The proxy frees the place once it counts the connection itself.
            handoff
                .handle(stream, read, ConnectionSlot::new(permit))
                .await;
            return;
        }
        if !origin_form(line) {
            self.audit.unauthenticated();
            let _ = stream.write_all(&plain_400("not a gateway request")).await;
            return;
        }
        // Once per connection, off the async workers: the uid of a
        // connection does not change.
        let peer = match &self.peer {
            None => Peer::Unchecked,
            Some(lookup) => {
                let lookup = Arc::clone(lookup);
                Peer::Uid(
                    tokio::task::spawn_blocking(move || lookup.peer_uid(local, remote))
                        .await
                        .ok()
                        .flatten(),
                )
            }
        };
        let gateway = Arc::clone(&self);
        let service = service_fn(move |request| {
            let gateway = Arc::clone(&gateway);
            async move { Ok::<_, Infallible>(gateway.handle(request, remote, peer, own).await) }
        });
        let _ = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .serve_connection(TokioIo::new(Rewind::new(read, stream)), service)
            .await;
        drop(permit);
    }

    async fn handle(
        &self,
        request: Request<Incoming>,
        remote: SocketAddr,
        peer: Peer,
        own: OwnOrigin,
    ) -> Response<GatewayBody> {
        // A client that leaves after G4 while its body is read or waits for
        // memory quota is audited too (#203 review).
        let mut abandoned = Abandoned {
            audit: Arc::clone(&self.audit),
            seen: None,
        };
        let mut family = None;
        let admitted = self
            .admit(
                request,
                (remote, peer, own),
                &mut abandoned.seen,
                &mut family,
            )
            .await;
        let seen = abandoned.seen.take();
        match admitted {
            Ok(admitted) => self.forward.forward(admitted).await,
            Err(refusal) => {
                let mut response = refusal_response(&refusal, family);
                let audit = &self.audit;
                match seen {
                    // G5–G9: refused after the token was accepted.
                    Some(mut request) => {
                        let id = uuid::Uuid::new_v4().to_string();
                        if let Ok(value) = header::HeaderValue::from_str(&id) {
                            response
                                .headers_mut()
                                .insert("x-andromeda-request-id", value);
                        }
                        request.request_id = Some(id);
                        request.status = Some(refusal.status);
                        request.outcome = "refused";
                        request.error = Some(refusal.code);
                        request.reason = refusal.reason.map(str::to_owned);
                        audit.send(request.entry());
                    }
                    None => audit.unauthenticated(),
                }
                response
            }
        }
    }

    /// G2–G9. `seen` is filled once G4 has accepted the token, with what
    /// the audit may know of the request (never the token); `family` once
    /// the route is known, for the shape of a refusal.
    async fn admit(
        &self,
        request: Request<Incoming>,
        (remote, peer, own): (SocketAddr, Peer, OwnOrigin),
        seen: &mut Option<RequestAudit>,
        family: &mut Option<Family>,
    ) -> Result<Admitted, Refusal> {
        let (mut parts, body) = request.into_parts();
        own_target(own, &mut parts)?;
        let models = self.models();
        let path_and_query = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
        // G2 and G5 together: the route whitelist is public (T05 §4.6.4),
        // and the token's place (Gemini's `key`) depends on the query.
        *family = family_of(path_and_query);
        let mut target = parse_target(parts.method.as_str(), path_and_query, models.providers())?;
        *family = Some(target.family);
        // G3.
        if self.stop.is_stopped() {
            return Err(Refusal::new(
                503,
                "stopped",
                "Andromeda is in emergency stop",
            ));
        }
        // G4.
        let token = match self.authenticate(&target, &parts.headers, peer) {
            Ok(token) => token,
            Err(refusal) => {
                let delay = self.failures.failed(Instant::now());
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                return Err(refusal);
            }
        };
        // The token has done its job: no later stage sees it, logs it or
        // can forward it by mistake.
        for name in TOKEN_HEADERS {
            parts.headers.remove(name);
        }
        target.query_key = None;
        *seen = Some(audit_after_g4(&target, &token));
        // G6.
        let mut content_types = parts.headers.get_all(header::CONTENT_TYPE).iter();
        let content_type = content_types.next().and_then(|value| value.to_str().ok());
        if content_types.next().is_some() {
            return Err(Refusal::bad_request(
                "content_type",
                "content-type is given twice",
            ));
        }
        check_content_type(target.method, content_type)?;
        let encodings: Vec<&[u8]> = parts
            .headers
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .map(header::HeaderValue::as_bytes)
            .collect();
        if encodings
            .iter()
            .any(|value| !value.eq_ignore_ascii_case(b"identity"))
        {
            return Err(Refusal::bad_request(
                "content_encoding",
                "request bodies must not be compressed",
            ));
        }
        let (bytes, quota) = self.read_body(&parts.headers, body).await?;
        // G7 (G8 for `_auto`).
        let prepared = if bytes.len() > BLOCKING_PARSE_BYTES {
            let target = target.clone();
            let models = Arc::clone(&models);
            tokio::task::spawn_blocking(move || prepare(&target, bytes, models.providers()))
                .await
                .map_err(|_| Refusal::new(500, "internal_error", "the body parser failed"))??
        } else {
            prepare(&target, bytes, models.providers())?
        };
        if let Some(seen) = seen.as_mut() {
            seen.provider = Some(prepared.provider.to_string());
            seen.model.clone_from(&prepared.model);
            (seen.stream, seen.request_bytes) = (prepared.stream, prepared.body.len() as u64);
        }
        // G8, G9.
        let registered = provider(models.providers(), &prepared.provider)?;
        if let Some(secret) = &registered.secret
            && self.secrets.meta(secret).is_none()
        {
            return Err(Refusal::new(
                422,
                "secret_missing",
                format!(
                    "provider \"{}\" has no API key configured. Operator: run \"andromeda keys add {}\" or \"andromeda setup\".",
                    registered.id, registered.id
                ),
            ));
        }
        Ok(Admitted {
            provider: registered.clone(),
            models,
            target,
            prepared,
            token,
            headers: parts.headers,
            remote,
            quota,
        })
    }

    fn authenticate(
        &self,
        target: &Target,
        headers: &HeaderMap,
        peer: Peer,
    ) -> Result<TokenMatch, Refusal> {
        let token = presented(target.family, headers, target.query_key.as_deref())?;
        authenticate(&self.tokens, &token, peer, Utc::now())
    }

    /// G6: the body, within `request_body_bytes`, holding its share of the
    /// memory quota. With a `content-length` the share is that length;
    /// without one (chunked) it is the limit.
    async fn read_body(
        &self,
        headers: &HeaderMap,
        body: Incoming,
    ) -> Result<(Vec<u8>, OwnedSemaphorePermit), Refusal> {
        let limit = self.config.request_body_bytes;
        let too_large = || {
            Refusal::bad_request(
                "body_too_large",
                format!("the request body is larger than {limit} bytes"),
            )
        };
        let declared = match headers.get(header::CONTENT_LENGTH) {
            None => None,
            Some(value) => Some(
                value
                    .to_str()
                    .ok()
                    .and_then(|text| text.parse::<u64>().ok())
                    .ok_or_else(|| Refusal::bad_request("content_length", "bad content-length"))?,
            ),
        };
        if declared.is_some_and(|length| length > limit) {
            return Err(too_large());
        }
        // An empty body (a GET) takes no share; an unknown length (chunked)
        // takes the limit until the body is read.
        let expected = hyper::body::Body::size_hint(&body)
            .exact()
            .or(declared)
            .unwrap_or(limit);
        let share = u32::try_from(expected.div_ceil(QUOTA_UNIT)).unwrap_or(u32::MAX);
        let queue = Duration::from_secs(self.config.queue_timeout_seconds);
        let quota = tokio::time::timeout(
            queue,
            Arc::clone(&self.body_memory).acquire_many_owned(share),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| Refusal::new(503, "gateway_busy", "too many request bodies in memory"))?;
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let body_timeout = Duration::from_millis(self.body_timeout_ms.load(Ordering::SeqCst));
        let collected = tokio::time::timeout(body_timeout, Limited::new(body, limit).collect())
            .await
            .map_err(|_| {
                Refusal::bad_request("body_timeout", "the request body did not arrive in time")
            })?
            .map_err(|error| {
                if error.is::<http_body_util::LengthLimitError>() {
                    too_large()
                } else {
                    Refusal::bad_request("body", "the request body could not be read")
                }
            })?;
        let bytes = collected.to_bytes().to_vec();
        // Keep only the share the body really takes.
        let mut quota = quota;
        let used = usize::try_from((bytes.len() as u64).div_ceil(QUOTA_UNIT)).unwrap_or(usize::MAX);
        if quota.num_permits() > used {
            drop(quota.split(quota.num_permits() - used));
        }
        Ok((bytes, quota))
    }
}

/// Audits a request whose client left after G4, during G5–G9 (the future
/// was dropped): `client_aborted`, nothing forwarded.
struct Abandoned {
    audit: Arc<AuditPipe>,
    seen: Option<RequestAudit>,
}

impl Drop for Abandoned {
    fn drop(&mut self) {
        if let Some(mut request) = self.seen.take() {
            request.request_id = Some(uuid::Uuid::new_v4().to_string());
            request.outcome = "client_aborted";
            self.audit.send(request.entry());
        }
    }
}

/// What the audit may know of a request once G4 has accepted its token
/// (never the token itself).
fn audit_after_g4(target: &Target, token: &TokenMatch) -> RequestAudit {
    RequestAudit {
        provider: match &target.provider {
            ProviderRef::Fixed(id) => Some(id.to_string()),
            ProviderRef::Auto => None,
        },
        model: target.path_model.clone(),
        family: Some(target.family.as_str()),
        path: Some(target.suffix.clone()),
        aux: target.kind == RouteKind::Auxiliary,
        token_label: Some(token.label),
        ..RequestAudit::default()
    }
}

/// The gateway's own answer for a refusal, in `family`'s error shape when
/// it is known (T05 §4.9), with `x-andromeda-error`, `x-should-retry` and,
/// for a budget, `retry-after`.
#[must_use]
pub fn refusal_response(refusal: &Refusal, family: Option<Family>) -> Response<GatewayBody> {
    let body = Full::new(Bytes::from(refusal.body_for(family).to_string()))
        .map_err(|never| match never {})
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() =
        StatusCode::from_u16(refusal.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    let headers = response.headers_mut();
    if let Some(seconds) = refusal.retry_after {
        headers.insert(header::RETRY_AFTER, header::HeaderValue::from(seconds));
    }
    headers.insert(
        "x-andromeda-error",
        header::HeaderValue::from_static(refusal.code),
    );
    if refusal.should_retry() == Some(false) {
        headers.insert("x-should-retry", header::HeaderValue::from_static("false"));
    }
    response
}

/// The platform's own peer lookup: `/proc/net/tcp*` on Linux.
#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_wraps)] // The other platforms' version returns `None`.
fn platform_peer() -> Option<Arc<dyn PeerUid>> {
    Some(Arc::new(super::auth::ProcNetTcp))
}

/// No peer uids on this platform (T05 §4.6.2).
#[cfg(not(target_os = "linux"))]
fn platform_peer() -> Option<Arc<dyn PeerUid>> {
    None
}

/// A later request on a kept-alive connection is parsed by hyper: it must
/// be origin form, or this listener's own origin in absolute form (LISA's
/// proxy agent sends every request that way, T11 §9 #13); another loopback
/// destination is refused, anything else is not the gateway's. The proxy
/// credential LISA's agent adds is dropped: never the gateway's, never
/// read, never forwarded (the gateway token decides).
fn own_target(own: OwnOrigin, parts: &mut hyper::http::request::Parts) -> Result<(), Refusal> {
    match own.request(&parts.uri) {
        None | Some(Absolute::Own) => {}
        Some(Absolute::Refused) => return Err(Refusal::new(403, "forbidden", LOOPBACK_REFUSED)),
        Some(Absolute::Other) => {
            return Err(Refusal::bad_request("target", "not a gateway request"));
        }
    }
    parts.headers.remove(hyper::header::PROXY_AUTHORIZATION);
    Ok(())
}

/// Why a loopback destination other than the gateway's own origin is
/// refused on the shared listener (`own_origin`).
const LOOPBACK_REFUSED: &str =
    "a local destination other than the gateway is not served through this listener";

fn plain_403(reason: &str) -> Vec<u8> {
    let body = Refusal::new(403, "forbidden", reason).body().to_string();
    format!(
        "HTTP/1.1 403 Forbidden\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn plain_400(reason: &str) -> Vec<u8> {
    let body = Refusal::bad_request("target", reason).body().to_string();
    format!(
        "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::audit::{AuditEntry, AuditFuture, GatewayAudit};

    #[derive(Default)]
    struct Kept(Mutex<Vec<AuditEntry>>);

    impl GatewayAudit for Kept {
        fn record(&self, entry: AuditEntry) -> AuditFuture<'_> {
            self.0.lock().unwrap().push(entry);
            Box::pin(async { Ok(()) })
        }
    }

    /// #203 review: a request dropped after G4 (its client left while the
    /// body was read or waited for quota) is audited as `client_aborted`;
    /// one dropped before G4, or that ended normally, is not.
    #[tokio::test]
    async fn a_request_dropped_after_g4_is_audited() {
        let kept = Arc::new(Kept::default());
        let pipe = AuditPipe::new(Arc::clone(&kept) as Arc<dyn GatewayAudit>);
        pipe.start();
        drop(Abandoned {
            audit: Arc::clone(&pipe),
            seen: Some(RequestAudit {
                provider: Some("anthropic".to_owned()),
                token_label: Some(crate::token::TokenLabel::Lisa),
                ..RequestAudit::default()
            }),
        });
        drop(Abandoned {
            audit: Arc::clone(&pipe),
            seen: None,
        });
        assert!(pipe.drain(Duration::from_secs(1)).await);
        let entries = kept.0.lock().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].data["outcome"], "client_aborted");
        assert_eq!(entries[0].data["provider"], "anthropic");
        assert!(entries[0].data["request_id"].is_string());
    }
}
