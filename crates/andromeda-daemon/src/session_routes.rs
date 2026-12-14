//! The session endpoints of T03 §4.8 (release item 42): `POST
//! /v2/sessions`, `GET /v2/sessions/{id}`, `POST
//! /v2/sessions/{id}/{authorize,outcomes,taint,close}` (PR A); and `POST
//! /v2/sessions/claim` and the list, `GET /v2/sessions` (PR B).
//!
//! The endpoint table has already decided who may call (principals, body
//! limits, the emergency stop) before a handler runs. A handler parses with
//! `andromeda_runtime::sessions::wire` (strict, 400 `bad_request` for a
//! body that does not parse), calls T03's `SessionService` with the
//! caller's principal (it scopes the harness to its own sessions), and
//! answers in the wire's shapes, its errors mapped as T03 §4.7.3 says. The
//! goldens of those shapes are the runtime's
//! (`tests/golden/session_endpoints.ndjson`); `tests/session_routes.rs`
//! drives these handlers through the booted router.

use andromeda_core::{CallRequest, SessionId};
use andromeda_runtime::sessions::wire::{
    self, ClaimBody, CloseBody, CloseResponse, CreateBody, OutcomeBody, SessionList,
    SessionListEntry, SessionQuery, SessionResponse, TaintBody, WireError,
};
use andromeda_runtime::sessions::{ClaimRequest, OutcomeReport, SessionError, SessionService};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Serialize;

use crate::endpoints::error;
use crate::listen::Caller;

/// What the session endpoints share: the session service, `None` in a
/// kernel built without one (each endpoint is then 503).
#[derive(Clone)]
pub struct SessionsState {
    pub sessions: Option<SessionService>,
}

impl std::fmt::Debug for SessionsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionsState")
            .field("sessions", &self.sessions.is_some())
            .finish()
    }
}

fn wire_error(e: &WireError) -> Response {
    error(
        StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        e.code,
        e.message.clone(),
        e.details.clone(),
    )
}

fn failed(e: &SessionError) -> Response {
    wire_error(&WireError::from(e))
}

fn bad_request(message: String) -> Response {
    failed(&SessionError::BadRequest(message))
}

/// The service, or the 503 of a kernel without one.
fn service(s: &SessionsState) -> Result<&SessionService, Response> {
    s.sessions.as_ref().ok_or_else(|| {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "storage_unavailable",
            "the session service is not running",
            None,
        )
    })
}

/// A path's session ID; one that is not an ID is 400.
fn session_id(text: &str) -> Result<SessionId, Response> {
    text.parse()
        .map_err(|_| bad_request(format!("{text:?} is not a session id")))
}

/// A request body; an empty one is `{}` where the body may be omitted.
fn body<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Response> {
    wire::parse(bytes).map_err(|e| wire_error(&e))
}

fn ok<T: Serialize>(status: StatusCode, value: &T) -> Response {
    (status, Json(value)).into_response()
}

/// `POST /v2/sessions`: 201 with a new session, 200 with the open one that
/// already has the `client_ref` (T03 §4.8).
pub async fn create(
    State(s): State<SessionsState>,
    Extension(caller): Extension<Caller>,
    bytes: Bytes,
) -> Response {
    let run = async {
        let svc = service(&s)?;
        let b: CreateBody = body(&bytes)?;
        let created = svc
            .create(caller.principal, b.into(), Utc::now())
            .await
            .map_err(|e| failed(&e))?;
        let status = if created.new {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };
        Ok::<_, Response>(ok(status, &SessionResponse::from(&created.view)))
    };
    run.await.unwrap_or_else(|r| r)
}

/// `GET /v2/sessions`: the open sessions (T03 §10 item 4), no query.
pub async fn list(
    State(s): State<SessionsState>,
    Extension(caller): Extension<Caller>,
    RawQuery(query): RawQuery,
) -> Response {
    let run = async {
        let svc = service(&s)?;
        if let Some(q) = query.filter(|q| !q.is_empty()) {
            return Err(bad_request(format!("unknown query {q:?}")));
        }
        let open = svc.list(caller.principal).await.map_err(|e| failed(&e))?;
        let list = SessionList {
            sessions: open.iter().map(SessionListEntry::from).collect(),
        };
        Ok::<_, Response>(ok(StatusCode::OK, &list))
    };
    run.await.unwrap_or_else(|r| r)
}

/// `POST /v2/sessions/claim`: `{session, call, client_ref, action}`; 404
/// when nothing matches (T03 §4.8).
pub async fn claim(
    State(s): State<SessionsState>,
    Extension(caller): Extension<Caller>,
    bytes: Bytes,
) -> Response {
    let run = async {
        let svc = service(&s)?;
        let b: ClaimBody = body(&bytes)?;
        let request = ClaimRequest::try_from(b).map_err(|e| wire_error(&e))?;
        let claimed = svc
            .claim(caller.principal, request, Utc::now())
            .await
            .map_err(|e| failed(&e))?;
        Ok::<_, Response>(ok(StatusCode::OK, &claimed))
    };
    run.await.unwrap_or_else(|r| r)
}

/// `GET /v2/sessions/{id}?calls=<n>`.
pub async fn get(
    State(s): State<SessionsState>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let run = async {
        let svc = service(&s)?;
        let id = session_id(&id)?;
        let query = session_query(query.as_deref().unwrap_or_default())?;
        let view = svc
            .get(caller.principal, id, query.calls())
            .await
            .map_err(|e| failed(&e))?;
        Ok::<_, Response>(ok(StatusCode::OK, &SessionResponse::from(&view)))
    };
    run.await.unwrap_or_else(|r| r)
}

/// The query of `GET /v2/sessions/{id}`: only `calls`, a non-negative
/// integer (clamped to 200 by [`SessionQuery::calls`]); anything else is
/// 400, as an unknown field of a body is.
fn session_query(raw: &str) -> Result<SessionQuery, Response> {
    let mut query = SessionQuery::default();
    for pair in raw.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key != "calls" || query.calls.is_some() {
            return Err(bad_request(format!(
                "unknown or repeated query parameter {key:?}"
            )));
        }
        query.calls = Some(
            value
                .parse()
                .map_err(|_| bad_request(format!("calls={value:?} is not an integer")))?,
        );
    }
    Ok(query)
}

/// `POST /v2/sessions/{id}/authorize`: the T01 `Decision` (a deny is 200
/// too, 00 §4.4).
pub async fn authorize(
    State(s): State<SessionsState>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
    bytes: Bytes,
) -> Response {
    let run = async {
        let svc = service(&s)?;
        let id = session_id(&id)?;
        let request: CallRequest = body(&bytes)?;
        let decision = svc
            .authorize(caller.principal, id, request, Utc::now())
            .await
            .map_err(|e| failed(&e))?;
        Ok::<_, Response>(ok(StatusCode::OK, &decision))
    };
    run.await.unwrap_or_else(|r| r)
}

/// `POST /v2/sessions/{id}/outcomes`: for the call named, or the one
/// `match` finds (404 when none does).
pub async fn outcomes(
    State(s): State<SessionsState>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
    bytes: Bytes,
) -> Response {
    let run = async {
        let svc = service(&s)?;
        let id = session_id(&id)?;
        let b: OutcomeBody = body(&bytes)?;
        let report = OutcomeReport::try_from(b).map_err(|e| wire_error(&e))?;
        let ack = svc
            .record_outcome(caller.principal, id, report, Utc::now())
            .await
            .map_err(|e| failed(&e))?;
        Ok::<_, Response>(ok(StatusCode::OK, &ack))
    };
    run.await.unwrap_or_else(|r| r)
}

/// `POST /v2/sessions/{id}/taint`.
pub async fn taint(
    State(s): State<SessionsState>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
    bytes: Bytes,
) -> Response {
    let run = async {
        let svc = service(&s)?;
        let id = session_id(&id)?;
        let b: TaintBody = body(&bytes)?;
        let ack = svc
            .taint(caller.principal, id, b.into(), Utc::now())
            .await
            .map_err(|e| failed(&e))?;
        Ok::<_, Response>(ok(StatusCode::OK, &ack))
    };
    run.await.unwrap_or_else(|r| r)
}

/// `POST /v2/sessions/{id}/close`: idempotent; an empty body is `{}`.
pub async fn close(
    State(s): State<SessionsState>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
    bytes: Bytes,
) -> Response {
    let run = async {
        let svc = service(&s)?;
        let id = session_id(&id)?;
        let b: CloseBody = if bytes.iter().all(u8::is_ascii_whitespace) {
            CloseBody::default()
        } else {
            body(&bytes)?
        };
        let ack = svc
            .close(caller.principal, id, b.message, Utc::now())
            .await
            .map_err(|e| failed(&e))?;
        Ok::<_, Response>(ok(StatusCode::OK, &CloseResponse::from(ack)))
    };
    run.await.unwrap_or_else(|r| r)
}
