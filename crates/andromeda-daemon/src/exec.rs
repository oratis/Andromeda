//! `POST /v2/exec` and `POST /v2/exec/{id}/signal` (T06 §4.12) over
//! Track B's `ExecService`.
//!
//! The service runs over boot step 7's helper link ([`crate::executor`]):
//! `Booted.exec` is set once it opens after step 7, and runs answer 503
//! `sandbox_unavailable` while no helper is connected; it is `None` only
//! when the service could not open, with the same answer. The endpoint
//! table has already decided who may call (`HARNESS_OPERATOR`) and
//! refuses both during an emergency stop.
//!
//! - **Who runs what** (T06 §4.12.1): the harness names the `session` and
//!   `call` its command was authorized in, and the service checks the call
//!   through `SessionCalls`; an operator names neither. Anything else is
//!   400 `bad_request` before the service is asked.
//! - **The stream** is T06 §4.12.6's NDJSON, one `ExecEvent` per line as
//!   the service produces it, with `X-Andromeda-Exec-Id`. A client that goes
//!   away drops the receiver, and the service ends the execution as
//!   `client_disconnected`.
//! - **Refusals** keep the service's status, code, message and details
//!   (`ExecError::status`, `ExecError::body`), through the 00 §4.4 envelope.
//! - **Signals** (T06 §4.12.9): `{"signal", "target"?}`; an id that is not
//!   an execution id is 404 like an unknown one, and the service keeps the
//!   harness to its own executions.
//!
//! The handlers reach the service through [`ExecPort`], which
//! `ExecService` implements, so the routes are tested with a scripted port.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use andromeda_core::Principal;
use andromeda_executor::api::{ExecEvent, ExecId, ExecRequest, SignalResponse};
use andromeda_executor::proto::{Signal, SignalTarget};
use andromeda_executor::{ExecError, ExecOrigin, ExecService, ExecStream};
use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use http_body::Frame;
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::endpoints::error;
use crate::listen::Caller;

type BoxFut<'a, T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// What the routes need of the executor service.
pub trait ExecPort: Send + Sync {
    /// `ExecService::start`.
    fn start(
        &self,
        origin: ExecOrigin,
        request: ExecRequest,
    ) -> BoxFut<'_, Result<ExecStream, ExecError>>;
    /// `ExecService::signal`.
    fn signal(
        &self,
        id: ExecId,
        by: Principal,
        signal: Signal,
        target: SignalTarget,
    ) -> BoxFut<'_, Result<SignalResponse, ExecError>>;
}

impl ExecPort for ExecService {
    fn start(
        &self,
        origin: ExecOrigin,
        request: ExecRequest,
    ) -> BoxFut<'_, Result<ExecStream, ExecError>> {
        Box::pin(Self::start(self, origin, request))
    }

    fn signal(
        &self,
        id: ExecId,
        by: Principal,
        signal: Signal,
        target: SignalTarget,
    ) -> BoxFut<'_, Result<SignalResponse, ExecError>> {
        Box::pin(Self::signal(self, id, by, signal, target))
    }
}

/// What the exec endpoints share.
#[derive(Clone)]
pub struct ExecState {
    /// `None` until boot step 7 connects the helper.
    pub exec: Option<Arc<dyn ExecPort>>,
}

impl std::fmt::Debug for ExecState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecState")
            .field("exec", &self.exec.is_some())
            .finish()
    }
}

fn unavailable() -> Response {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "sandbox_unavailable",
        "the executor is not running",
        None,
    )
}

fn bad(message: impl Into<String>) -> Response {
    error(StatusCode::BAD_REQUEST, "bad_request", message, None)
}

/// A refusal of the service, as it says it.
fn refused(e: &ExecError) -> Response {
    let body = e.body();
    let details =
        (!body.details.is_empty()).then(|| Value::Object(body.details.into_iter().collect()));
    error(
        StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        &body.error,
        body.message,
        details,
    )
}

/// `POST /v2/exec`.
pub async fn exec(
    State(s): State<ExecState>,
    Extension(caller): Extension<Caller>,
    body: Bytes,
) -> Response {
    let request: ExecRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(e) => return bad(format!("the request does not parse: {e}")),
    };
    let origin = match caller.principal {
        Principal::Harness => match (request.session, request.call) {
            (Some(session), Some(call)) => ExecOrigin::Authorized { session, call },
            _ => return bad("the harness names the session and call it was authorized in"),
        },
        Principal::Operator => {
            if request.session.is_some() || request.call.is_some() {
                return bad("an operator's command names no session or call");
            }
            ExecOrigin::Operator
        }
        _ => {
            return error(
                StatusCode::FORBIDDEN,
                "forbidden",
                "only the harness and operators run commands",
                None,
            );
        }
    };
    let Some(port) = s.exec else {
        return unavailable();
    };
    match port.start(origin, request).await {
        Ok(stream) => ndjson(stream),
        Err(e) => refused(&e),
    }
}

/// The 200 answer: T06 §4.12.6's lines as the service sends them.
fn ndjson(stream: ExecStream) -> Response {
    let mut response = Response::new(Body::new(Events(stream.events)));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/x-ndjson"),
    );
    if let Ok(id) = header::HeaderValue::from_str(&stream.id.to_string()) {
        headers.insert("x-andromeda-exec-id", id);
    }
    response
}

/// The response body: one line per event, until the service closes the
/// channel. Dropping it (the client went away) drops the receiver.
struct Events(mpsc::Receiver<ExecEvent>);

impl http_body::Body for Events {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match self.0.poll_recv(cx) {
            Poll::Ready(Some(event)) => Poll::Ready(Some(
                event
                    .to_line()
                    .map(|line| Frame::data(Bytes::from(line)))
                    .map_err(std::io::Error::other),
            )),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// `{"signal", "target"?}` (T06 §4.12.9).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignalBody {
    signal: Signal,
    #[serde(default)]
    target: SignalTarget,
}

/// `POST /v2/exec/{id}/signal`.
pub async fn signal(
    State(s): State<ExecState>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let request: SignalBody = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(e) => return bad(format!("the request does not parse: {e}")),
    };
    // Not an execution id: as unknown as any other (no existence leak).
    let Ok(id) = id.parse::<ExecId>() else {
        return error(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such execution",
            None,
        );
    };
    let Some(port) = s.exec else {
        return unavailable();
    };
    match port
        .signal(id, caller.principal, request.signal, request.target)
        .await
    {
        Ok(answer) => Json(answer).into_response(),
        Err(e) => refused(&e),
    }
}
