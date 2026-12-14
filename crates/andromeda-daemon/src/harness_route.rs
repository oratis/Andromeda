//! `GET /v2/harness` (T08 §4.11, 00 §4.3): the capabilities in effect for
//! the current generation, grouped by harness component, as
//! [`andromeda_harness::view::harness_view`] gives them. The route only
//! serializes the view; what it lists is T08's.

use andromeda_harness::store::GenerationStore;
use andromeda_harness::view::{Layout, harness_view};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::endpoints::error;

/// What the route reads: the generation store and the view's layout (the
/// same ones `/v2/changes` uses).
#[derive(Clone)]
pub struct HarnessState {
    pub store: GenerationStore,
    pub layout: Layout,
}

impl std::fmt::Debug for HarnessState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HarnessState").finish_non_exhaustive()
    }
}

/// `GET /v2/harness`. The store and the tree are read on a blocking
/// thread. A view that cannot be read (the store or the tree behind the
/// `harness` link, or no current generation) answers 503
/// `storage_unavailable` with `details.reason` `harness_view`: the state
/// volume, as far as the caller is concerned. The error itself is logged,
/// not sent (its paths are the kernel's).
pub async fn get(State(s): State<HarnessState>) -> Response {
    let made = tokio::task::spawn_blocking(move || harness_view(&s.store, &s.layout)).await;
    match made {
        Ok(Ok(view)) => Json(view).into_response(),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "the harness view could not be read");
            error(
                StatusCode::SERVICE_UNAVAILABLE,
                "storage_unavailable",
                "the harness view cannot be read now",
                Some(json!({"reason": "harness_view"})),
            )
        }
        Err(e) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            e.to_string(),
            None,
        ),
    }
}
