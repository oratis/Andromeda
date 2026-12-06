//! `GET /v2/audit` and `POST /v2/audit/export` (T03 §4.8, F06 §3.4,
//! §3.6): the routes. Track A's `andromeda_runtime::audit_wire::query`
//! and `audit_export::export` do the rest: the query string and body, the
//! principal's scope (the harness only its own sessions, the viewer
//! redacted; export for operator and host only), pages, `tail_seq`, the
//! long poll, the `audit.exported` record and the export format.
//!
//! - The query's harness scope needs the session service, which `Booted`
//!   does not hold yet: until boot sets `Booted.session_service`,
//!   `GET /v2/audit` answers 503 `sandbox_unavailable` (T04 §4.12 row 1).
//! - The export is streamed as the runtime produces it; a chunk that
//!   failed ends the body there, and the missing end line tells the client
//!   the export is incomplete.

use std::pin::Pin;
use std::task::{Context, Poll};

use andromeda_runtime::sessions::SessionService;
use andromeda_runtime::{AuditLog, audit_export, audit_wire};
use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, State};
use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use http_body::Frame;
use tokio::sync::mpsc;

use crate::endpoints::error;
use crate::listen::Caller;

/// What the audit endpoints share.
#[derive(Clone)]
pub struct AuditState {
    pub audit: AuditLog,
    /// `None` until boot holds the session service.
    pub sessions: Option<SessionService>,
}

impl std::fmt::Debug for AuditState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditState")
            .field("sessions", &self.sessions.is_some())
            .finish_non_exhaustive()
    }
}

fn wire_error(e: andromeda_runtime::sessions::wire::WireError) -> Response {
    error(
        StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        e.code,
        e.message,
        e.details,
    )
}

/// `GET /v2/audit`.
pub async fn query(
    State(s): State<AuditState>,
    Extension(caller): Extension<Caller>,
    uri: Uri,
) -> Response {
    let Some(sessions) = s.sessions else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "sandbox_unavailable",
            "the session service is not running",
            None,
        );
    };
    match audit_wire::query(
        caller.principal,
        uri.query().unwrap_or_default(),
        &s.audit,
        &sessions,
    )
    .await
    {
        Ok(body) => Json(body).into_response(),
        Err(e) => wire_error(e),
    }
}

/// `POST /v2/audit/export`.
pub async fn export(
    State(s): State<AuditState>,
    Extension(caller): Extension<Caller>,
    body: Bytes,
) -> Response {
    match audit_export::export(caller.principal, &body, &s.audit, Utc::now()).await {
        Ok(export) => {
            let mut response = Response::new(Body::new(Chunks(export.chunks)));
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static(export.content_type),
            );
            response
        }
        Err(e) => wire_error(e),
    }
}

/// The export body: the runtime's chunks until it closes the channel or a
/// chunk failed.
struct Chunks(mpsc::Receiver<Result<Vec<u8>, String>>);

impl http_body::Body for Chunks {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match self.0.poll_recv(cx) {
            Poll::Ready(Some(Ok(bytes))) => Poll::Ready(Some(Ok(Frame::data(Bytes::from(bytes))))),
            // The end line is missing: the client knows the export is cut.
            Poll::Ready(Some(Err(_)) | None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}
