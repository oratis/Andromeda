//! `GET /v2/models/providers`, `GET /v2/models/routes` and `POST
//! /v2/models/probe` (T05 §4.11.1–§4.11.3, T05-12 and T05-13) over the
//! model gateway step 10 built ([`crate::gateway::GatewayPorts`]).
//!
//! The endpoint table has already decided who may call: the two reads
//! admit the harness, operator, host and viewer, the probe the harness,
//! operator and host, and refuses it during an emergency stop (00 §4.3).
//! Neither read has a viewer redactor (`endpoints::VIEWER_REDACTORS`), so
//! the access layer answers the viewer 403 before it gets here (00 §4.3's
//! viewer exception). Nothing here repeats those checks.
//!
//! - The reads are T05's `views::providers` and `views::routes` on the
//!   models step 10 or the last `reload.gateway` installed, with their
//!   compilation's findings, under the generation in force as the kernel
//!   context names it (set by every settled activation, so it moves with
//!   a change that leaves the models alone). Neither carries a key or a
//!   token.
//! - The probe is T05's `Prober::handle` on the registry new requests take:
//!   a probe's result is data (200, `ok: false` when it failed); 400 for a
//!   body that is not `{"provider", "model"?}`, 422 `provider_unknown`.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::response::{IntoResponse, Response};
use chrono::Utc;

use crate::gateway::GatewayPorts;
use crate::listen::Caller;

/// What the handlers share: the model gateway's ports.
#[derive(Clone)]
pub struct ModelsState {
    pub ports: Arc<GatewayPorts>,
}

/// `GET /v2/models/providers`.
pub async fn providers(State(s): State<ModelsState>) -> Response {
    Json(s.ports.providers_view()).into_response()
}

/// `GET /v2/models/routes`.
pub async fn routes(State(s): State<ModelsState>) -> Response {
    Json(s.ports.routes_view()).into_response()
}

/// `POST /v2/models/probe`.
pub async fn probe(
    State(s): State<ModelsState>,
    Extension(caller): Extension<Caller>,
    body: Bytes,
) -> Response {
    match s.ports.probe(&body, caller.principal, Utc::now()).await {
        // A result that does not serialize is the kernel's fault: 500 with
        // the standard body, never a 200 with nothing in it (#453 review).
        Ok(reply) => match serde_json::to_value(reply.body) {
            Ok(body) => crate::secrets::reply(reply.status, body),
            Err(_) => crate::secrets::api_error(&crate::secrets::internal()),
        },
        Err(error) => crate::secrets::api_error(&error),
    }
}
