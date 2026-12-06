//! The secret store at startup step 10 and its three endpoints (T05 §4.3,
//! T04 §4.5): `GET /v2/secrets`, `PUT` and `DELETE /v2/secrets/{name}`.
//!
//! The logic is `andromeda_gateway::secrets::api`; this module routes it.
//! `put` and `delete` write their audit record (synced) under the store's
//! writer lock **before** anything changes; when the audit log cannot take
//! it the answer is 503 and nothing changes (T04 §4.12). No layer logs a
//! body. Zeroing the `PUT` body is best effort: the handler's own copy is
//! zeroed, but the access layer's and hyper's buffers are not; the control
//! that matters is step 1's non-dumpable process without core dumps.

use std::sync::Arc;

use andromeda_core::Paths;
use andromeda_gateway::registry::{CompiledModels, compile_models};
use andromeda_gateway::secrets::api::{self, ApiError, AuditRecord};
use andromeda_gateway::secrets::{FileBackend, SecretStore};
use andromeda_gateway::{BackendKind, SecretsConfig, TokenStore, TokensLoad};
use andromeda_runtime::{AuditEvent, AuditLog, Durability};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::config::DeploymentConfig;
use crate::listen::Caller;
use crate::startup::{StartupFailure, Step};

/// What the secret endpoints share.
#[derive(Clone)]
pub struct SecretsState {
    pub store: Arc<SecretStore>,
    pub models: Arc<CompiledModels>,
    pub audit: AuditLog,
}

impl std::fmt::Debug for SecretsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretsState").finish_non_exhaustive()
    }
}

/// `[secrets]` of the deployment configuration, checked: `--check` and
/// step 10 both use it.
///
/// # Errors
/// `secrets_config_invalid` (78): unknown keys, or a backend this build
/// does not have.
pub fn settings(config: &DeploymentConfig) -> Result<SecretsConfig, StartupFailure> {
    let settings: SecretsConfig = toml::Value::Table(config.secrets.clone())
        .try_into()
        .map_err(|e: toml::de::Error| {
            StartupFailure::new(
                Step::Gateway,
                "secrets_config_invalid",
                format!("[secrets]: {}", e.message().trim()),
                "correct the [secrets] section of the deployment configuration",
            )
        })?;
    if settings.backend != BackendKind::File {
        return Err(StartupFailure::new(
            Step::Gateway,
            "secrets_config_invalid",
            format!(
                "[secrets] backend = \"{}\" is not available in this build",
                settings.backend.as_str()
            ),
            "use backend = \"file\"",
        ));
    }
    Ok(settings)
}

/// Step 10, first part: the `[secrets]` backend (only `file` in this
/// build), the store under `kernel/secrets/` with the gateway tokens'
/// hashes beside it, and the built-in providers registry the endpoints
/// name users from (a generation's overlay and routes come with T08).
///
/// # Errors
/// `secrets_config_invalid` (78), `secrets_unavailable` (65) or
/// `builtin_providers_invalid` (65).
pub fn open(
    paths: &Paths,
    config: &DeploymentConfig,
    now: chrono::DateTime<Utc>,
) -> Result<(SecretStore, CompiledModels, TokenStore), StartupFailure> {
    let settings = settings(config)?;
    if let Some(dir) = &settings.import_dir {
        tracing::warn!(
            dir = %dir.display(),
            "[secrets] import_dir is not imported yet: that comes with the gateway wiring (T05)"
        );
    }
    let root = paths.secrets_dir();
    let unavailable = |e: &dyn std::fmt::Display| {
        StartupFailure::new(
            Step::Gateway,
            "secrets_unavailable",
            format!("cannot open the secret store {}: {e}", root.display()),
            "sudo andromeda rescue fix-perms; for a damaged key, delete values/<name> and meta/<name>.json and enter it again (`andromeda keys add`)",
        )
    };
    let (backend, recovered) = FileBackend::open(&root).map_err(|e| unavailable(&e))?;
    // T05 §4.2.1: what recovery changed is logged (names and paths only).
    if !recovered.is_empty() {
        tracing::warn!(
            removed_temporary = ?recovered.removed_temporary,
            orphan_values = ?recovered.orphan_values,
            orphan_meta = ?recovered.orphan_meta,
            ignored = ?recovered.ignored,
            "the secret store recovered from an interrupted write or found stray files"
        );
    }
    // Before the store takes the backend: the hashes live beside it
    // (`gateway_tokens.json`). A damaged file is dropped and logged; LISA
    // gets a new token at its next start (T05 §4.12).
    let (tokens, load) = TokenStore::open(&backend, now).map_err(|e| unavailable(&e))?;
    if load == TokensLoad::Corrupt {
        tracing::warn!("gateway_tokens.json could not be read: every gateway token is dropped");
    }
    let store = SecretStore::open(Box::new(backend)).map_err(|e| unavailable(&e))?;
    let builtin = paths.builtin_providers();
    let invalid = |message: String| {
        StartupFailure::new(
            Step::Gateway,
            "builtin_providers_invalid",
            message,
            "image defect (T12)",
        )
    };
    let text = std::fs::read_to_string(&builtin)
        .map_err(|e| invalid(format!("cannot read {}: {e}", builtin.display())))?;
    let (models, _findings) = compile_models(&text, None, None, &store.index())
        .map_err(|e| invalid(format!("{} does not compile: {e}", builtin.display())))?;
    Ok((store, models, tokens))
}

fn api_error(error: &ApiError) -> Response {
    let status = StatusCode::from_u16(error.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(error.body())).into_response()
}

fn reply(status: u16, body: Value) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    (status, Json(body)).into_response()
}

/// The audit callback: write the record, synced, from the blocking thread
/// the store runs on. Any failure refuses the change.
fn audit_with(
    audit: &AuditLog,
    caller: andromeda_core::Principal,
    record: &AuditRecord,
) -> Result<(), ApiError> {
    let mut event = AuditEvent::new(record.event, caller, record.event.replace('.', " "));
    event.data = record.details.clone();
    let handle = tokio::runtime::Handle::current();
    handle
        .block_on(audit.append(event, Durability::Sync, Utc::now()))
        .map(|_| ())
        .map_err(|e| ApiError {
            status: 503,
            code: "storage_unavailable",
            message: format!("the audit log cannot take the record: {e}"),
            details: None,
        })
}

/// `GET /v2/secrets`.
pub async fn list(State(s): State<SecretsState>) -> Response {
    let view = api::list(&s.store, s.models.providers());
    Json(view).into_response()
}

/// `PUT /v2/secrets/{name}`.
pub async fn put(
    State(s): State<SecretsState>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    let body = Zeroizing::new(body.to_vec());
    let done = tokio::task::spawn_blocking(move || {
        api::put(
            &s.store,
            s.models.providers(),
            &name,
            &body,
            caller.principal,
            Utc::now(),
            |record| audit_with(&s.audit, caller.principal, record),
        )
        .map(|r| (r.status, serde_json::to_value(r.body).unwrap_or_default()))
    })
    .await;
    match done {
        Ok(Ok((status, body))) => reply(status, body),
        Ok(Err(error)) => api_error(&error),
        Err(_) => api_error(&internal()),
    }
}

/// `DELETE /v2/secrets/{name}`.
pub async fn delete(
    State(s): State<SecretsState>,
    Extension(caller): Extension<Caller>,
    Path(name): Path<String>,
) -> Response {
    let done = tokio::task::spawn_blocking(move || {
        api::delete(
            &s.store,
            s.models.providers(),
            &name,
            caller.principal,
            |record| audit_with(&s.audit, caller.principal, record),
        )
        .map(|r| (r.status, serde_json::to_value(r.body).unwrap_or_default()))
    })
    .await;
    match done {
        Ok(Ok((status, body))) => reply(status, body),
        Ok(Err(error)) => api_error(&error),
        Err(_) => api_error(&internal()),
    }
}

fn internal() -> ApiError {
    ApiError {
        status: 500,
        code: "internal_error",
        message: "the request did not complete".into(),
        details: None,
    }
}
