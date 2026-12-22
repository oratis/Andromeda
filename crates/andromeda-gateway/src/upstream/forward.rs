//! G14 and G15 (T05 §4.6.3): the upstream request and the response on its
//! way back. Attribution, admission and budgets (G10–G13) and the ledger
//! (G16) wrap it: [`Metering`](crate::meter::Metering) is the listener's
//! [`Forward`](crate::proxy::Forward) and calls the [`TappedForward`] it
//! wraps with a tap of its own.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method as HttpMethod, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use tokio::time::Instant;

use super::body::{NoTap, Outcome, StopFuture, StopSwitch, Streamed, Tap};
use super::client::{Client, ConnectError};
use super::headers::{request_headers, response_headers};
use super::resolve::NoAddress;
use crate::config::GatewayConfig;
use crate::proxy::refusal::Refusal;
use crate::proxy::route::{Method, RouteKind, Target};
use crate::proxy::{Admitted, Forward, GatewayBody, refusal_response};
use crate::registry::url::Scheme;
use crate::registry::{Family, Provider};
use crate::secrets::SecretStore;
use crate::token::TokenMatch;
use crate::usage::RequestFacts;

/// How much of an error body is kept (and scanned for keys).
const ERROR_BODY_BYTES: usize = 64 * 1024;

/// What a tap is told about its request: no headers and no body, only what
/// metering needs (T05-9).
pub struct TapRequest<'a> {
    pub provider: &'a Provider,
    pub target: &'a Target,
    pub model: Option<&'a str>,
    pub stream: bool,
    pub token: &'a TokenMatch,
    /// The body's size and output limit, for the estimate (T05 §4.8.1).
    pub facts: RequestFacts,
}

/// Makes the tap of a response (T05-9 supplies the usage extractor).
pub type TapFactory = dyn Fn(&TapRequest<'_>) -> Box<dyn Tap> + Send + Sync;

/// Makes the tap of one request.
pub type MakeTap = Box<dyn FnOnce(&TapRequest<'_>) -> Box<dyn Tap> + Send>;

/// G14 and G15 with the caller's tap and request id: what
/// [`Metering`](crate::meter::Metering) wraps. [`Upstream`] is the one
/// implementation outside tests.
pub trait TappedForward: Send + Sync + 'static {
    /// Calls `make_tap` once, before anything is sent, and finishes the tap
    /// exactly once, whatever ends the exchange (T05-8).
    fn forward_tapped(
        &self,
        admitted: Admitted,
        request_id: String,
        make_tap: MakeTap,
    ) -> Pin<Box<dyn Future<Output = Response<GatewayBody>> + Send + '_>>;
}

/// A tap that has not been handed to a body yet. Whatever path ends the
/// exchange, `finish` runs exactly once: explicitly, or on drop (the client
/// left) with the outcome the exchange had reached.
struct Pending {
    tap: Option<Box<dyn Tap>>,
    /// Whether the request may have been written to the provider, which may
    /// then have billed it ([`Client::send`] says when).
    written: AtomicBool,
}

impl Pending {
    /// How an exchange that ends without an answer finishes: as `ended`
    /// when the provider may have the request, else as nothing sent, which
    /// is never charged.
    fn unanswered(&self, ended: Outcome) -> Outcome {
        if self.written.load(Ordering::Acquire) {
            ended
        } else {
            Outcome::NotSent
        }
    }

    fn finish(&mut self, outcome: Outcome) {
        if let Some(mut tap) = self.tap.take() {
            tap.finish(outcome);
        }
    }

    /// Tells the tap what the gateway answered instead, then finishes it.
    fn refuse(&mut self, refusal: &Refusal, outcome: Outcome) {
        if let Some(tap) = self.tap.as_mut() {
            tap.refused(refusal.status, refusal.code, refusal.reason);
        }
        self.finish(outcome);
    }

    fn take_tap(&mut self) -> Box<dyn Tap> {
        self.tap.take().unwrap_or_else(|| Box::new(NoTap))
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let outcome = self.unanswered(Outcome::ClientAborted);
        self.finish(outcome);
    }
}

/// The upstream side of the gateway.
pub struct Upstream {
    client: Client,
    secrets: Arc<SecretStore>,
    config: GatewayConfig,
    taps: Arc<TapFactory>,
    /// The emergency stop (T05 §4.9): ends every exchange in flight.
    stop: StopSwitch,
}

impl Upstream {
    /// `stop` is the listener's [`StopSwitch`] (`GatewayParts.stop`): when
    /// it is set, an exchange still waiting for its head gets 503
    /// `stopped` and a stream ends at once (T05 §4.9). Required, so no
    /// wiring can leave streams running through a stop (#207 review).
    #[must_use]
    pub fn new(
        client: Client,
        secrets: Arc<SecretStore>,
        config: GatewayConfig,
        stop: StopSwitch,
    ) -> Self {
        Self {
            client,
            secrets,
            config,
            taps: Arc::new(|_: &TapRequest<'_>| Box::new(NoTap) as Box<dyn Tap>),
            stop,
        }
    }

    #[must_use]
    pub fn with_taps(mut self, taps: Arc<TapFactory>) -> Self {
        self.taps = taps;
        self
    }

    /// G14 and G15 for `admitted`, with the tap `make_tap` makes and
    /// `request_id` in `x-andromeda-request-id`.
    async fn respond(
        &self,
        admitted: Admitted,
        request_id: &str,
        make_tap: impl FnOnce(&TapRequest<'_>) -> Box<dyn Tap> + Send,
    ) -> Response<GatewayBody> {
        let family = admitted.provider.family;
        let mut response = match self.exchange(admitted, make_tap).await {
            Ok(response) => response,
            Err(refusal) => refusal_response(&refusal, Some(family)),
        };
        if let Ok(value) = HeaderValue::from_str(request_id) {
            response
                .headers_mut()
                .insert("x-andromeda-request-id", value);
        }
        response
    }

    async fn exchange(
        &self,
        admitted: Admitted,
        make_tap: impl FnOnce(&TapRequest<'_>) -> Box<dyn Tap>,
    ) -> Result<Response<GatewayBody>, Refusal> {
        let mut pending = Pending {
            tap: Some(make_tap(&TapRequest {
                provider: &admitted.provider,
                target: &admitted.target,
                model: admitted.prepared.model.as_deref(),
                stream: admitted.prepared.stream,
                token: &admitted.token,
                facts: RequestFacts::of(
                    &admitted.prepared,
                    admitted.target.kind == RouteKind::Auxiliary,
                ),
            })),
            written: AtomicBool::new(false),
        };
        match self.answer(admitted, &mut pending).await {
            Ok(response) => Ok(response),
            Err((refusal, outcome)) => {
                pending.refuse(&refusal, outcome);
                Err(refusal)
            }
        }
    }

    /// G14 and the response head; a refusal comes back with the outcome
    /// its tap finishes with.
    async fn answer(
        &self,
        mut admitted: Admitted,
        pending: &mut Pending,
    ) -> Result<Response<GatewayBody>, (Refusal, Outcome)> {
        let provider = admitted.provider.clone();
        let request = self
            .request_for(&mut admitted)
            .map_err(|refusal| (refusal, Outcome::NotSent))?;
        let deadline = Instant::now() + self.total_time(&provider);
        let response = self.send(&provider, request, deadline, pending).await?;
        // The request body has been written: its memory share goes back.
        drop(admitted);

        let status = response.status();
        if let Some(tap) = pending.tap.as_mut() {
            tap.status(status.as_u16());
            tap.headers(response.headers());
        }
        if status.is_redirection() {
            // Never followed, never passed on: the client would carry its
            // token to wherever `location` points (T05 §4.6.5).
            return Err((
                unavailable(
                    "upstream_redirect",
                    format!("{} answered with a redirect", provider.id),
                ),
                Outcome::Complete,
            ));
        }
        let (parts, body) = response.into_parts();
        let headers = self.response_headers(&parts.headers);
        if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
            // The provider's text may echo part of the key (T05 §4.9).
            return Err((
                Refusal::new(
                    status.as_u16(),
                    "upstream_auth_failed",
                    format!(
                        "{} refused the stored API key; check it with `andromeda keys test {}`",
                        provider.id, provider.id
                    ),
                ),
                Outcome::Complete,
            ));
        }
        let idle = Duration::from_secs(self.config.idle_timeout_seconds);
        if !status.is_success() {
            let longest = self.secrets.longest_value();
            let (bytes, outcome) = read_error_body(body, idle, deadline, longest).await;
            if outcome == Outcome::TimedOut {
                return Err((
                    Refusal::new(
                        504,
                        "upstream_timeout",
                        format!("{} stopped sending its error", provider.id),
                    ),
                    outcome,
                ));
            }
            pending.finish(outcome);
            return Ok(self.error_reply(&provider, status, headers, &bytes));
        }
        let streamed = self.streamed(
            Streamed::new(body, pending.take_tap(), idle, deadline),
            provider.family,
            &headers,
        );
        let mut reply = Response::new(streamed.boxed());
        *reply.status_mut() = status;
        *reply.headers_mut() = headers;
        Ok(reply)
    }

    /// Sends `request`, within the first-byte time and unless the stop
    /// comes first; a refusal comes back with the outcome its tap
    /// finishes with: `NotSent` for as long as no connection had the
    /// request (T05 §4.6.6).
    async fn send(
        &self,
        provider: &Provider,
        request: Request<Full<Bytes>>,
        deadline: Instant,
        pending: &Pending,
    ) -> Result<Response<Incoming>, (Refusal, Outcome)> {
        let first_byte = Duration::from_secs(self.config.first_byte_timeout_seconds);
        // Stopped before anything was sent: nothing to charge (#207 review).
        if self.stop.is_stopped() {
            return Err((
                Refusal::new(503, "stopped", "Andromeda is in emergency stop"),
                Outcome::NotSent,
            ));
        }
        let sent = unless_stopped(
            tokio::time::timeout_at(
                deadline.min(Instant::now() + first_byte),
                self.client.send(provider, request, &pending.written),
            ),
            Some(self.stop.stopped()),
        )
        .await;
        let Some(sent) = sent else {
            return Err((
                Refusal::new(503, "stopped", "Andromeda is in emergency stop"),
                pending.unanswered(Outcome::Stopped),
            ));
        };
        match sent {
            Err(_) => Err((
                Refusal::new(
                    504,
                    "upstream_timeout",
                    format!("{} did not answer in time", provider.id),
                ),
                pending.unanswered(Outcome::TimedOut),
            )),
            Ok(Err(error)) => {
                // Only a failure before sending is `NotSent`: a request that
                // may have been written may also have been billed.
                let outcome = if matches!(error, ConnectError::Broken(_)) {
                    Outcome::UpstreamError
                } else {
                    Outcome::NotSent
                };
                Err((connect_refusal(&error, provider.id.as_str()), outcome))
            }
            Ok(Ok(response)) => Ok(response),
        }
    }

    /// A response body that ends at the emergency stop and, for an
    /// Anthropic event stream, ends a failure with an `event: error`.
    fn streamed(&self, mut streamed: Streamed, family: Family, headers: &HeaderMap) -> Streamed {
        streamed = streamed.with_stop(self.stop.stopped());
        let event_stream = headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/event-stream"));
        if family == Family::Anthropic && event_stream {
            streamed = streamed.with_error_event();
        }
        streamed
    }

    /// The upstream request, after the checks that guard the key: the
    /// provider is enabled (a second line behind G8) and its key is stored.
    fn request_for(&self, admitted: &mut Admitted) -> Result<Request<Full<Bytes>>, Refusal> {
        let provider = &admitted.provider;
        if !provider.enabled {
            return Err(Refusal::new(
                422,
                "provider_unknown",
                format!("provider {} is disabled", provider.id),
            ));
        }
        let secret = match &provider.secret {
            Some(name) => Some(self.secrets.value(name).ok_or_else(|| {
                // Deleted between G9 and here.
                Refusal::new(
                    422,
                    "secret_missing",
                    format!(
                        "provider \"{}\" has no API key configured. Operator: run \"andromeda keys add {}\" or \"andromeda setup\".",
                        provider.id, provider.id
                    ),
                )
            })?),
            None => None,
        };
        upstream_request(admitted, secret.as_deref())
    }

    /// The whole response's time: the gateway's, or the provider's own if
    /// that is shorter.
    fn total_time(&self, provider: &Provider) -> Duration {
        Duration::from_secs(
            provider
                .limits
                .total_timeout_seconds
                .map_or(self.config.total_timeout_seconds, |own| {
                    own.min(self.config.total_timeout_seconds)
                }),
        )
    }

    /// The provider's response headers without hop-by-hop and steering ones
    /// (T05 §4.6.5), and without any whose value holds a stored key.
    fn response_headers(&self, upstream: &HeaderMap) -> HeaderMap {
        let mut out = HeaderMap::new();
        for (name, value) in &response_headers(upstream) {
            if !self.secrets.appears_in(value.as_bytes()) {
                out.append(name.clone(), value.clone());
            }
        }
        out
    }

    /// A non-2xx answer: its first 64 KiB, passed on unless it echoes a key
    /// or is compressed (and so cannot be checked), in which case the
    /// gateway's own `upstream_error` replaces it.
    fn error_reply(
        &self,
        provider: &Provider,
        status: StatusCode,
        mut headers: HeaderMap,
        bytes: &Bytes,
    ) -> Response<GatewayBody> {
        let compressed = headers
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"));
        let kept = if compressed {
            None
        } else {
            scanned_and_cut(bytes, &self.secrets)
        };
        let Some(bytes) = kept else {
            let mut reply = refusal_response(
                &Refusal::new(
                    status.as_u16(),
                    "upstream_error",
                    format!("{} answered HTTP {}", provider.id, status.as_u16()),
                ),
                Some(provider.family),
            );
            *reply.status_mut() = status;
            // The provider's own back-off (a 429's) still reaches the SDK.
            if let Some(after) = headers.get(header::RETRY_AFTER) {
                reply
                    .headers_mut()
                    .insert(header::RETRY_AFTER, after.clone());
            }
            return reply;
        };
        headers.remove(header::CONTENT_LENGTH);
        let mut reply = Response::new(Full::new(bytes).map_err(|never| match never {}).boxed());
        *reply.status_mut() = status;
        *reply.headers_mut() = headers;
        reply
    }
}

/// An error body as it may be passed on: scanned whole (the kept part plus
/// the longest key less a byte, as [`read_error_body`] reads it), then cut
/// to [`ERROR_BODY_BYTES`]. `None` when it holds a stored key anywhere,
/// across the cut included, so no part of a key is passed on.
fn scanned_and_cut(bytes: &Bytes, secrets: &SecretStore) -> Option<Bytes> {
    if secrets.appears_in(bytes) {
        return None;
    }
    Some(bytes.slice(..bytes.len().min(ERROR_BODY_BYTES)))
}

/// Reads an error body: [`ERROR_BODY_BYTES`] plus `longest - 1` bytes, so
/// that a key straddling the cut is still whole for the scan (the reply
/// keeps only the first [`ERROR_BODY_BYTES`]). The outcome is `TimedOut`
/// when the provider stops sending, `UpstreamError` when its body breaks,
/// else `Complete`.
async fn read_error_body(
    mut body: Incoming,
    idle: Duration,
    deadline: Instant,
    longest: usize,
) -> (Bytes, Outcome) {
    let limit = ERROR_BODY_BYTES + longest.saturating_sub(1);
    let mut kept = BytesMut::new();
    loop {
        let next = tokio::time::timeout_at(deadline.min(Instant::now() + idle), body.frame()).await;
        match next {
            Err(_) => return (kept.freeze(), Outcome::TimedOut),
            Ok(None) => return (kept.freeze(), Outcome::Complete),
            Ok(Some(Err(_))) => return (kept.freeze(), Outcome::UpstreamError),
            Ok(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let room = limit - kept.len();
                    kept.extend_from_slice(&data[..data.len().min(room)]);
                    if kept.len() == limit {
                        return (kept.freeze(), Outcome::Complete);
                    }
                }
            }
        }
    }
}

impl Forward for Upstream {
    fn forward(
        &self,
        request: Admitted,
    ) -> Pin<Box<dyn Future<Output = Response<GatewayBody>> + Send + '_>> {
        Box::pin(async move {
            let id = uuid::Uuid::new_v4().to_string();
            self.respond(request, &id, |tap_request| (self.taps)(tap_request))
                .await
        })
    }
}

impl TappedForward for Upstream {
    fn forward_tapped(
        &self,
        admitted: Admitted,
        request_id: String,
        make_tap: MakeTap,
    ) -> Pin<Box<dyn Future<Output = Response<GatewayBody>> + Send + '_>> {
        Box::pin(async move { self.respond(admitted, &request_id, make_tap).await })
    }
}

/// The request to the provider: its base path and the allowed suffix and
/// query, the rewritten headers, and the (possibly `_auto`-rewritten) body.
fn upstream_request(
    admitted: &mut Admitted,
    secret: Option<&crate::secrets::SecretValue>,
) -> Result<Request<Full<Bytes>>, Refusal> {
    let provider = &admitted.provider;
    let headers = request_headers(
        &admitted.headers,
        provider,
        secret.map(crate::secrets::SecretValue::expose),
    )
    .map_err(|message| unavailable("bad_header", message))?;
    let mut path = format!("{}{}", provider.base_url.path, admitted.target.suffix);
    if let Some(query) = &admitted.target.query {
        path.push('?');
        path.push_str(query);
    }
    let uri: Uri = path
        .parse()
        .map_err(|_| unavailable("bad_uri", "the upstream path is not a URI"))?;
    // Moved, not copied: one copy of the body is all the quota counts.
    let body = std::mem::take(&mut admitted.prepared.body);
    let mut request = Request::new(Full::new(Bytes::from(body)));
    *request.method_mut() = match admitted.target.method {
        Method::Get => HttpMethod::GET,
        Method::Post => HttpMethod::POST,
    };
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;
    Ok(request)
}

fn unavailable(reason: &'static str, message: impl Into<String>) -> Refusal {
    Refusal::new(502, "upstream_unavailable", message).with_reason(reason)
}

fn connect_refusal(error: &ConnectError, provider: &str) -> Refusal {
    match error {
        ConnectError::NoRoots => unavailable(
            "no_ca_roots",
            "no trusted CA certificates are installed; see `andromeda doctor`",
        ),
        ConnectError::NoAddress(NoAddress::Unresolved(why)) => {
            unavailable("dns", format!("{provider}'s host did not resolve: {why}"))
        }
        ConnectError::NoAddress(NoAddress::Refused(_)) => unavailable(
            "address_not_allowed",
            format!("{provider}'s host resolves only to addresses its network class may not reach"),
        ),
        ConnectError::Unreachable(why) => {
            unavailable("connect_failed", format!("cannot reach {provider}: {why}"))
        }
        ConnectError::Broken(why) => unavailable(
            "upstream_reset",
            format!("{provider} closed the connection before answering: {why}"),
        ),
    }
}

/// Whether a scheme needs TLS (for `doctor`).
#[must_use]
pub fn needs_tls(scheme: Scheme) -> bool {
    scheme == Scheme::Https
}

/// `future`, unless the stop comes first (`None`).
async fn unless_stopped<F: Future>(future: F, stop: Option<StopFuture>) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|context| {
        if stop.as_ref().is_some_and(|stop| stop.poll_stopped(context)) {
            return std::task::Poll::Ready(None);
        }
        future.as_mut().poll(context).map(Some)
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use andromeda_core::{Principal, SecretName};

    use super::*;
    use crate::secrets::{FileBackend, SecretSource, SecretValue};

    const KEY: &str = "sk-ant-ANDROMEDA-CANARY-0123456789";

    fn store() -> (tempfile::TempDir, SecretStore) {
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let (backend, _) = FileBackend::open(&temp.path().join("secrets")).unwrap();
        let store = SecretStore::open(Box::new(backend)).unwrap();
        store
            .put(
                SecretName::new("anthropic_api_key").unwrap(),
                SecretValue::new(KEY.as_bytes().to_vec()).unwrap(),
                Principal::Operator,
                SecretSource::Stdin,
                chrono::Utc::now(),
            )
            .unwrap();
        (temp, store)
    }

    /// Adversarial (#192 re-review): a key that straddles the 64 KiB cut is
    /// found, so not even its first bytes are passed on; a long body without
    /// one is cut, not emptied.
    #[test]
    fn a_key_across_the_cut_is_never_passed_on() {
        let (_temp, store) = store();
        assert_eq!(store.longest_value(), KEY.len());
        for before in [ERROR_BODY_BYTES - KEY.len() + 1, ERROR_BODY_BYTES - 1, 0] {
            let mut body = vec![b' '; before];
            body.extend_from_slice(KEY.as_bytes());
            // As much as `read_error_body` keeps.
            body.truncate(ERROR_BODY_BYTES + KEY.len() - 1);
            assert_eq!(
                scanned_and_cut(&Bytes::from(body), &store),
                None,
                "{before}"
            );
        }
        let long = Bytes::from(vec![b'x'; ERROR_BODY_BYTES + 100]);
        assert_eq!(
            scanned_and_cut(&long, &store).map(|kept| kept.len()),
            Some(ERROR_BODY_BYTES)
        );
    }
}
