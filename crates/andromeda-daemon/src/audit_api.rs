//! `GET /v2/audit` and `POST /v2/audit/export` (T03 §4.8, F06 §3.4,
//! §3.6): the routes. Track A's `andromeda_runtime::audit_wire::query`
//! and `audit_export::export` do the rest: the query string and body, the
//! principal's scope (the harness only its own sessions, the viewer
//! redacted; export for operator and host only), pages, `tail_seq`, the
//! long poll, the `audit.exported` record and the export format.
//!
//! - The query's harness scope needs the session service, which boot
//!   builds at the end of step 10 (`Booted.session_service`): the harness
//!   reads only sessions it created. Without it (a kernel built without
//!   one) `audit_wire::query` refuses only the harness (503
//!   `storage_unavailable`); operator, host and viewer are answered.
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
    match audit_wire::query(
        caller.principal,
        uri.query().unwrap_or_default(),
        &s.audit,
        s.sessions.as_ref(),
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

/// The export body: the runtime's chunks until it closes the channel. A
/// chunk that failed ends the body with an error, so hyper drops the
/// connection without the final chunk and every client sees the export
/// cut short, never a complete 200 (#268 review).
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
            Poll::Ready(Some(Err(message))) => {
                Poll::Ready(Some(Err(std::io::Error::other(message))))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt as _;

    use super::*;

    /// #268 review: a chunk that failed is an error of the body, not its
    /// end: the client must not get a complete 200.
    #[tokio::test]
    async fn a_failed_chunk_is_an_error_not_the_end() {
        let (sender, receiver) = mpsc::channel(4);
        sender.send(Ok(b"{\"seq\":1}\n".to_vec())).await.unwrap();
        sender
            .send(Err("the segment could not be read".to_owned()))
            .await
            .unwrap();
        drop(sender);
        let error = Chunks(receiver).collect().await.unwrap_err();
        assert_eq!(error.to_string(), "the segment could not be read");

        let (sender, receiver) = mpsc::channel(4);
        sender.send(Ok(b"done\n".to_vec())).await.unwrap();
        drop(sender);
        let whole = Chunks(receiver).collect().await.unwrap().to_bytes();
        assert_eq!(&whole[..], b"done\n");
    }
}
