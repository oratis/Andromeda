//! The listener and G1–G9 of the request pipeline (T05 §4.6.3). What comes
//! after admission (attribution, model admission, budgets, the upstream
//! request and metering, G10–G16) is a [`Forward`] that `andromedad` plugs
//! in (T05-8, T05-10); this module never talks to an upstream itself.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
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

use super::auth::{FailureLimiter, PeerCheck, PeerUid, authenticate, presented};
use super::body::{Prepared, check_content_type, prepare};
use super::handoff::{FirstLine, Handoff, Rewind, origin_form, read_first_line, trim_line};
use super::refusal::Refusal;
use super::route::{Target, parse_target, provider};
use crate::config::GatewayConfig;
use crate::registry::CompiledModels;
use crate::secrets::SecretStore;
use crate::token::{TokenMatch, TokenStore};

/// G1: how long a client may take to send the request line and headers.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Bodies larger than this are parsed on the blocking pool (T05 §4.6.3).
const BLOCKING_PARSE_BYTES: usize = 256 * 1024;
/// The body memory quota is counted in KiB, so it fits a semaphore.
const QUOTA_UNIT: u64 = 1024;

/// A response body: whole for the gateway's own answers, streamed for the
/// upstream's (T05-8).
pub type GatewayBody = BoxBody<Bytes, std::io::Error>;

/// A request that passed G1–G9.
#[derive(Debug)]
pub struct Admitted {
    pub target: Target,
    pub prepared: Prepared,
    pub token: TokenMatch,
    /// The client's headers, as received. The upstream request is rebuilt
    /// from an allowlist (T05 §4.6.5), never forwarded wholesale.
    pub headers: HeaderMap,
    pub remote: SocketAddr,
    /// Holds the request's share of the body memory quota until the
    /// forwarder drops it (G16 releases it).
    pub quota: OwnedSemaphorePermit,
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
    /// `None` on platforms without peer uids (T05 §4.6.2).
    pub peer: Option<Arc<dyn PeerUid>>,
    pub forward: Arc<dyn Forward>,
    /// The egress proxy sharing the listener; `None` answers every
    /// non-origin-form request 400.
    pub handoff: Option<Arc<dyn Handoff>>,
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
    stopped: AtomicBool,
    failures: FailureLimiter,
    connections: Arc<Semaphore>,
    body_memory: Arc<Semaphore>,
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
            peer: parts.peer,
            forward: parts.forward,
            handoff: parts.handoff,
            stopped: AtomicBool::new(false),
            failures: FailureLimiter::default(),
            connections: Arc::new(Semaphore::new(connections)),
            body_memory: Arc::new(Semaphore::new(memory)),
        })
    }

    /// G3: emergency stop (T04-8 sets it; requests get 503 `stopped`).
    pub fn set_stopped(&self, stopped: bool) {
        self.stopped.store(stopped, Ordering::SeqCst);
    }

    /// Installs the registry of a new generation (T05-14); requests in
    /// flight keep the one they started with.
    pub fn set_models(&self, models: Arc<CompiledModels>) {
        *self.models.write().unwrap_or_else(PoisonError::into_inner) = models;
    }

    fn models(&self) -> Arc<CompiledModels> {
        Arc::clone(&self.models.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Accepts connections until the task is dropped. G1: past
    /// `max_connections` a new connection is closed at once.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((stream, remote)) = listener.accept().await else {
                // EMFILE and the like: back off instead of spinning.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let Ok(permit) = Arc::clone(&self.connections).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let gateway = Arc::clone(&self);
            tokio::spawn(async move {
                let _permit = permit;
                gateway.connection(stream, remote).await;
            });
        }
    }

    async fn connection(self: Arc<Self>, mut stream: TcpStream, remote: SocketAddr) {
        let Ok(local) = stream.local_addr() else {
            return;
        };
        let first = tokio::time::timeout(HEADER_TIMEOUT, read_first_line(&mut stream)).await;
        let (line, read) = match first {
            Ok(Ok((FirstLine::Line(line), read))) => (line, read),
            Ok(Ok((FirstLine::TooLong, _))) => {
                let _ = stream.write_all(&plain_400("request line too long")).await;
                return;
            }
            _ => return,
        };
        let line = trim_line(&line);
        if let Some(handoff) = &self.handoff
            && handoff.claims(line)
        {
            handoff.handle(stream, read).await;
            return;
        }
        if !origin_form(line) {
            let _ = stream.write_all(&plain_400("not a gateway request")).await;
            return;
        }
        let gateway = Arc::clone(&self);
        let service = service_fn(move |request| {
            let gateway = Arc::clone(&gateway);
            async move { Ok::<_, Infallible>(gateway.handle(request, local, remote).await) }
        });
        let _ = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT)
            .serve_connection(TokioIo::new(Rewind::new(read, stream)), service)
            .await;
    }

    async fn handle(
        &self,
        request: Request<Incoming>,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Response<GatewayBody> {
        match self.admit(request, local, remote).await {
            Ok(admitted) => self.forward.forward(admitted).await,
            Err(refusal) => refusal_response(&refusal),
        }
    }

    /// G2–G9.
    async fn admit(
        &self,
        request: Request<Incoming>,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<Admitted, Refusal> {
        let (parts, body) = request.into_parts();
        // A later request on a kept-alive connection is parsed by hyper:
        // it must be origin-form too.
        if parts.uri.scheme().is_some() || parts.uri.authority().is_some() {
            return Err(Refusal::bad_request("target", "not a gateway request"));
        }
        let models = self.models();
        let path_and_query = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
        // G2 and G5 together: the route whitelist is public (T05 §4.6.4),
        // and the token's place (Gemini's `key`) depends on the query.
        let target = parse_target(parts.method.as_str(), path_and_query, models.providers())?;
        // G3.
        if self.stopped.load(Ordering::SeqCst) {
            return Err(Refusal::new(
                503,
                "stopped",
                "Andromeda is in emergency stop",
            ));
        }
        // G4.
        let token = match self.authenticate(&target, &parts.headers, local, remote) {
            Ok(token) => token,
            Err(refusal) => {
                let delay = self.failures.failed(Instant::now());
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                return Err(refusal);
            }
        };
        // G6.
        let content_type = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok());
        check_content_type(target.method, content_type)?;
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
        // G8, G9.
        let registered = provider(models.providers(), &prepared.provider)?;
        if let Some(secret) = &registered.secret
            && self.secrets.meta(secret).is_none()
        {
            return Err(Refusal::new(
                422,
                "secret_missing",
                format!(
                    "no API key for {}: add it with `andromeda keys add {}`",
                    registered.id, registered.id
                ),
            ));
        }
        Ok(Admitted {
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
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<TokenMatch, Refusal> {
        let token = presented(target.family, headers, target.query_key.as_deref())?;
        let peer = self
            .peer
            .as_deref()
            .map_or(PeerCheck::Unsupported, PeerCheck::Required);
        authenticate(&self.tokens, &token, peer, local, remote, Utc::now())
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
        let share = declared.unwrap_or(limit).div_ceil(QUOTA_UNIT).max(1);
        let share = u32::try_from(share).unwrap_or(u32::MAX);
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
        let collected = Limited::new(body, limit).collect().await.map_err(|error| {
            if error.is::<http_body_util::LengthLimitError>() {
                too_large()
            } else {
                Refusal::bad_request("body", "the request body could not be read")
            }
        })?;
        Ok((collected.to_bytes().to_vec(), quota))
    }
}

/// The gateway's own answer for a refusal.
#[must_use]
pub fn refusal_response(refusal: &Refusal) -> Response<GatewayBody> {
    let body = Full::new(Bytes::from(refusal.body().to_string()))
        .map_err(|never| match never {})
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() =
        StatusCode::from_u16(refusal.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    response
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
