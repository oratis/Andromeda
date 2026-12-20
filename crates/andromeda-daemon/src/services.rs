//! `GET /v2/services` and `POST /v2/services/{name}/restart` (F06 §3.3,
//! T04 §4.6) over the supervisor (T04-6).
//!
//! The supervisor starts at boot step 13 (T04-6 part 2), so `Booted`
//! holds it as an `Option`: until then both endpoints answer 503
//! `sandbox_unavailable` (T04 §4.12 row 1). The endpoint table has already
//! decided who may call (`HUMAN_VIEWER` reads, `HUMAN` restarts) and
//! refuses a restart during an emergency stop; nothing here repeats that.
//!
//! - The list is F06 §3.3's shape with what the supervisor knows. The
//!   CPU and memory fields, `components`, `groups`, `limits` and
//!   `latency` come with the cgroup reader and the other components'
//!   status, and are `null` or empty until then.
//! - A restart is a person's act: the request is written to the audit log
//!   (synced, `service.restart_requested{service}` under the caller's
//!   principal, 00 §7) before the supervisor is asked; the restart itself
//!   is the supervisor's one `service.restarted{reason:"operator"}`. An
//!   unknown name is 404 and writes nothing; a supervisor that no longer
//!   takes commands (it is stopping) is 503 after the request was recorded.

use std::sync::Arc;

use andromeda_runtime::{AuditEvent, AuditLog, Durability};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::endpoints::error;
use crate::listen::Caller;
use crate::supervisor::{ServiceState, ServiceStatus, Supervisor};

/// What the service endpoints share.
#[derive(Clone)]
pub struct ServicesState {
    /// `None` until boot step 13 starts the supervisor.
    pub supervisor: Option<Arc<Supervisor>>,
    pub audit: AuditLog,
}

impl std::fmt::Debug for ServicesState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServicesState")
            .field("supervisor", &self.supervisor.is_some())
            .finish_non_exhaustive()
    }
}

fn unavailable() -> Response {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "sandbox_unavailable",
        "the service supervisor is not running",
        None,
    )
}

/// `GET /v2/services`. The viewer (`VIEWER_REDACTORS`) sees each
/// service's name, criticality and state only: no pids, exit details,
/// reasons or log paths, which can name files and accounts.
pub async fn list(
    State(s): State<ServicesState>,
    Extension(caller): Extension<Caller>,
) -> Response {
    let Some(supervisor) = s.supervisor else {
        return unavailable();
    };
    let now = Utc::now();
    let viewer = caller.principal == andromeda_core::Principal::Viewer;
    let services: Vec<Value> = supervisor
        .status()
        .iter()
        .map(|status| {
            if viewer {
                json!({"name": status.name, "critical": status.critical, "state": status.state})
            } else {
                service(status, now)
            }
        })
        .collect();
    Json(json!({
        "sampled_at": now.to_rfc3339_opts(SecondsFormat::Secs, true),
        "cpu_interval_ms": null,
        "services": services,
        "components": [],
        "groups": [],
        "limits": null,
        "latency": null,
    }))
    .into_response()
}

/// One service, F06 §3.3: the supervisor's status, its uptime while it
/// runs, and the cgroup figures (not read yet: `null`).
fn service(status: &ServiceStatus, now: DateTime<Utc>) -> Value {
    let mut value = serde_json::to_value(status).unwrap_or_else(|_| json!({}));
    let running = matches!(
        status.state,
        ServiceState::Starting | ServiceState::Ready | ServiceState::Stopping
    );
    value["uptime_seconds"] = status
        .started_at
        .filter(|_| running)
        .and_then(|at| u64::try_from((now - at).num_seconds()).ok())
        .map_or(Value::Null, Value::from);
    for key in ["memory_bytes", "memory_source", "cpu_seconds", "cpu_millis"] {
        value[key] = Value::Null;
    }
    value
}

/// The restart request's body: nothing, or `{}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestartBody {}

/// `POST /v2/services/{name}/restart`.
pub async fn restart(
    State(s): State<ServicesState>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    if !body.is_empty() && serde_json::from_slice::<RestartBody>(&body).is_err() {
        return error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "the body must be empty or {}",
            None,
        );
    }
    let Some(supervisor) = s.supervisor else {
        return unavailable();
    };
    if !supervisor.status().iter().any(|status| status.name == name) {
        return error(
            StatusCode::NOT_FOUND,
            "not_found",
            "no supervised service has this name",
            None,
        );
    }
    let mut event = AuditEvent::new(
        "service.restart_requested",
        caller.principal,
        format!("restart {name} requested"),
    );
    event.data = json!({"service": name});
    if let Err(e) = s.audit.append(event, Durability::Sync, Utc::now()).await {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "storage_unavailable",
            format!("the audit log cannot take the record: {e}"),
            None,
        );
    }
    // The name was checked above, so `None` means the supervisor's task for
    // it has ended: the supervisor is stopping.
    match supervisor.restart(&name).await {
        Some(state) => Json(json!({"service": name, "state": state})).into_response(),
        None => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "sandbox_unavailable",
            "the service supervisor is not taking commands",
            None,
        ),
    }
}
