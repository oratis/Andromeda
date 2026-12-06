//! G14 and G15 (T05 §4.6.3): the upstream request and the response on its
//! way back. `andromedad` plugs this into the listener as its
//! [`Forward`](crate::proxy::Forward); attribution, admission and budgets
//! (G10–G13) wrap it in T05-10.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{self, HeaderValue};
use http::{Method as HttpMethod, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use tokio::time::Instant;

use super::body::{NoTap, Streamed, Tap};
use super::client::{Client, ConnectError};
use super::headers::{request_headers, response_headers};
use super::resolve::NoAddress;
use crate::config::GatewayConfig;
use crate::proxy::refusal::Refusal;
use crate::proxy::route::Method;
use crate::proxy::{Admitted, Forward, GatewayBody, refusal_response};
use crate::registry::url::Scheme;
use crate::secrets::SecretStore;

/// How much of an error body is kept (and scanned for keys).
const ERROR_BODY_BYTES: usize = 64 * 1024;

/// Makes the tap of a response (T05-9 supplies the usage extractor).
pub type TapFactory = dyn Fn(&Admitted) -> Box<dyn Tap> + Send + Sync;

/// The upstream side of the gateway.
pub struct Upstream {
    client: Client,
    secrets: Arc<SecretStore>,
    config: GatewayConfig,
    taps: Arc<TapFactory>,
}

impl Upstream {
    #[must_use]
    pub fn new(client: Client, secrets: Arc<SecretStore>, config: GatewayConfig) -> Self {
        Self {
            client,
            secrets,
            config,
            taps: Arc::new(|_: &Admitted| Box::new(NoTap) as Box<dyn Tap>),
        }
    }

    #[must_use]
    pub fn with_taps(mut self, taps: Arc<TapFactory>) -> Self {
        self.taps = taps;
        self
    }

    async fn exchange(&self, admitted: Admitted) -> Result<Response<GatewayBody>, Refusal> {
        let tap = (self.taps)(&admitted);
        let provider = &admitted.provider;
        let secret = match &provider.secret {
            Some(name) => Some(self.secrets.value(name).ok_or_else(|| {
                // Deleted between G9 and here.
                Refusal::new(
                    422,
                    "secret_missing",
                    format!("no API key for {}", provider.id),
                )
            })?),
            None => None,
        };
        let request = upstream_request(&admitted, secret.as_deref())?;
        drop(secret);
        let total = Duration::from_secs(
            provider
                .limits
                .total_timeout_seconds
                .map_or(self.config.total_timeout_seconds, |own| {
                    own.min(self.config.total_timeout_seconds)
                }),
        );
        let deadline = Instant::now() + total;
        let first_byte = Duration::from_secs(self.config.first_byte_timeout_seconds);
        let sent = tokio::time::timeout_at(
            deadline.min(Instant::now() + first_byte),
            self.client.send(provider, request),
        )
        .await;
        let response = match sent {
            Err(_) => {
                return Err(Refusal::new(
                    504,
                    "upstream_timeout",
                    format!("{} did not answer in time", provider.id),
                ));
            }
            Ok(Err(error)) => return Err(connect_refusal(&error, provider.id.as_str())),
            Ok(Ok(response)) => response,
        };
        // The request body has been written: its memory share goes back.
        drop(admitted.quota);

        let status = response.status();
        if status.is_redirection() {
            // Never followed, never passed on: the client would carry its
            // token to wherever `location` points (T05 §4.6.5).
            return Err(unavailable(
                "upstream_redirect",
                format!("{} answered with a redirect", provider.id),
            ));
        }
        let (parts, body) = response.into_parts();
        let mut headers = response_headers(&parts.headers);
        if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
            // The provider's text may echo part of the key (T05 §4.9).
            let refusal = Refusal::new(
                status.as_u16(),
                "upstream_auth_failed",
                format!(
                    "{} refused the stored API key; check it with `andromeda keys test {}`",
                    provider.id, provider.id
                ),
            );
            return Err(refusal);
        }
        if !status.is_success() {
            let bytes = Limited::new(body, ERROR_BODY_BYTES)
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .unwrap_or_default();
            if self.secrets.appears_in(&bytes) {
                return Err(Refusal::new(
                    status.as_u16(),
                    "upstream_error",
                    format!("{} answered HTTP {}", provider.id, status.as_u16()),
                ));
            }
            headers.remove(header::CONTENT_LENGTH);
            let mut reply = Response::new(Full::new(bytes).map_err(|never| match never {}).boxed());
            *reply.status_mut() = status;
            *reply.headers_mut() = headers;
            return Ok(reply);
        }
        let idle = Duration::from_secs(self.config.idle_timeout_seconds);
        let mut reply = Response::new(Streamed::new(body, tap, idle, deadline).boxed());
        *reply.status_mut() = status;
        *reply.headers_mut() = headers;
        Ok(reply)
    }
}

impl Forward for Upstream {
    fn forward(
        &self,
        request: Admitted,
    ) -> Pin<Box<dyn Future<Output = Response<GatewayBody>> + Send + '_>> {
        Box::pin(async move {
            let id = uuid::Uuid::new_v4().to_string();
            let mut response = match self.exchange(request).await {
                Ok(response) => response,
                Err(refusal) => refusal_response(&refusal),
            };
            if let Ok(value) = HeaderValue::from_str(&id) {
                response
                    .headers_mut()
                    .insert("x-andromeda-request-id", value);
            }
            response
        })
    }
}

/// The request to the provider: its base path and the allowed suffix and
/// query, the rewritten headers, and the (possibly `_auto`-rewritten) body.
fn upstream_request(
    admitted: &Admitted,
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
    let mut request = Request::new(Full::new(Bytes::from(admitted.prepared.body.clone())));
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
    }
}

/// Whether a scheme needs TLS (for `doctor`).
#[must_use]
pub fn needs_tls(scheme: Scheme) -> bool {
    scheme == Scheme::Https
}
