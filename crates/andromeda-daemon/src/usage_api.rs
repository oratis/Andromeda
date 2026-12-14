//! `GET /v2/usage` (T05 §4.11.4, T05-13; F05 §3.7's `andromeda usage`;
//! release item 41) over the model gateway's metering.
//!
//! The endpoint table admits the harness, operator, host and viewer; the
//! row has no viewer redactor, so the access layer answers `viewer` 403
//! (00 §4.3's viewer exception) before it gets here. The body is T05's
//! `views::usage` as it makes it (its golden, `view_usage.json`): the rows
//! from T03's hourly ledger (`KernelLedger`), the budgets from `Metering`,
//! the window and the query's checks (400 for a parameter it does not
//! take, 403 for a session question by anyone but the operator and the
//! host, 503 when the ledger cannot be read).
//!
//! v0.2.0 records no per-session usage history, so the operator's and the
//! host's question by session (`by=session`, `session=`) is 400
//! `bad_request` with `details.reason: "per_session_usage_not_recorded"`:
//! the ledger's own refusal ([`crate::gateway::PER_SESSION_NOT_RECORDED`]),
//! told apart from a ledger that cannot be read (503). The harness keeps
//! its 403 (T05 §4.11.4), which comes first.

use std::sync::Arc;

use andromeda_gateway::meter::Metering;
use andromeda_gateway::proxy::Gateway;
use andromeda_gateway::secrets::api::ApiError;
use axum::Json;
use axum::extract::{Extension, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::Utc;

use crate::listen::Caller;

/// What the handler reads: the gateway's metering (rows and budgets) and
/// its registry (the providers the rows name).
#[derive(Clone)]
pub struct UsageState {
    pub metering: Arc<Metering>,
    pub gateway: Arc<Gateway>,
}

impl std::fmt::Debug for UsageState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UsageState").finish_non_exhaustive()
    }
}

fn api_error(error: &ApiError) -> Response {
    let status = StatusCode::from_u16(error.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(error.body())).into_response()
}

/// `GET /v2/usage`, on a blocking thread (the ledger is read from disk).
pub async fn get(
    State(s): State<UsageState>,
    Extension(caller): Extension<Caller>,
    RawQuery(raw): RawQuery,
) -> Response {
    let models = s.gateway.models();
    let made = tokio::task::spawn_blocking(move || {
        andromeda_gateway::views::usage(
            &s.metering,
            &models,
            raw.as_deref(),
            caller.principal,
            Utc::now(),
        )
    })
    .await;
    match made {
        Ok(Ok(body)) => Json(body).into_response(),
        Ok(Err(error))
            if error.status == 503
                && error
                    .message
                    .contains(crate::gateway::PER_SESSION_NOT_RECORDED) =>
        {
            api_error(&ApiError {
                status: 400,
                code: "bad_request",
                message: crate::gateway::PER_SESSION_NOT_RECORDED.to_owned(),
                details: Some(serde_json::json!({"reason": "per_session_usage_not_recorded"})),
            })
        }
        Ok(Err(error)) => api_error(&error),
        Err(e) => api_error(&ApiError {
            status: 500,
            code: "internal_error",
            message: format!("the usage was not read: {e}"),
            details: None,
        }),
    }
}
