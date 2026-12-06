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

/// The active generation's model layer (`harness/models/`, T08 §4.2):
/// the providers overlay and the routes, each `None` when absent, and how
/// a layer that does not compile is refused.
pub struct ModelLayer<'a> {
    pub overlay: Option<String>,
    pub routes: Option<String>,
    pub invalid: &'a dyn Fn(String) -> StartupFailure,
}

/// Step 10, first part: the `[secrets]` backend (only `file` in this
/// build), the store under `kernel/secrets/` with the gateway tokens'
/// hashes beside it, and the models: the built-in providers registry with
/// the active generation's overlay and routes (without routes every model
/// request is refused `no_routes`, T05 §4.5).
///
/// # Errors
/// `secrets_config_invalid` (78), `secrets_unavailable` (65),
/// `builtin_providers_invalid` (65) when the built-in registry alone does
/// not compile, else `layer.invalid` when the generation's layer does not.
pub fn open(
    paths: &Paths,
    config: &DeploymentConfig,
    now: chrono::DateTime<Utc>,
    layer: &ModelLayer<'_>,
) -> Result<(SecretStore, CompiledModels, TokenStore), StartupFailure> {
    settings(config)?;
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
    let index = store.index();
    compile_models(&text, None, None, &index)
        .map_err(|e| invalid(format!("{} does not compile: {e}", builtin.display())))?;
    let (models, findings) = compile_models(
        &text,
        layer.overlay.as_deref(),
        layer.routes.as_deref(),
        &index,
    )
    .map_err(|e| (layer.invalid)(format!("models/: {e}")))?;
    for finding in &findings {
        tracing::warn!(?finding, "model routes");
    }
    Ok((store, models, tokens))
}

/// Step 10, after the store opened: `[secrets] import_dir` (T05 §4.2.2,
/// orchestrator-injected keys). Every imported secret gets its
/// `secret.set` record (`source = "import"`, set by the kernel), synced;
/// unusable entries and write failures are logged by name and path only.
///
/// # Errors
/// `secrets_unavailable` (65) when the directory cannot be listed, or an
/// imported secret's record cannot be written: nothing is imported
/// unaudited and left running.
pub async fn import(
    config: &DeploymentConfig,
    store: &Arc<SecretStore>,
    audit: &AuditLog,
    now: chrono::DateTime<Utc>,
) -> Result<(), StartupFailure> {
    let settings = settings(config)?;
    let Some(dir) = settings.import_dir.clone() else {
        return Ok(());
    };
    let failed = |message: String, fix: &str| {
        StartupFailure::new(Step::Gateway, "secrets_unavailable", message, fix)
    };
    let shown = dir.display().to_string();
    let store_for_import = Arc::clone(store);
    let report = tokio::task::spawn_blocking(move || {
        andromeda_gateway::import_dir(&store_for_import, &dir, now)
    })
    .await
    .map_err(|e| failed(format!("cannot import {shown}: {e}"), "start again"))?
    .map_err(|e| {
        failed(
            format!("cannot import [secrets] import_dir {shown}: {e}"),
            "mount the directory, readable by the kernel account, or empty [secrets] import_dir",
        )
    })?;
    for (path, reason) in &report.skipped {
        tracing::warn!(path = %path.display(), %reason, "[secrets] import_dir: entry skipped");
    }
    for (name, error) in &report.failed {
        tracing::error!(name = %name.as_str(), %error, "[secrets] import_dir: not stored");
    }
    for (name, created) in &report.imported {
        let mut event = AuditEvent::new(
            "secret.set",
            andromeda_core::Principal::Kernel,
            "secret set",
        );
        event.data = serde_json::json!({
            "name": name.as_str(),
            "created": created,
            "source": "import",
            "backend": settings.backend.as_str(),
            "set_by": "kernel",
        });
        audit
            .append(event, Durability::Sync, Utc::now())
            .await
            .map_err(|e| {
                failed(
                    format!("cannot audit the import of {}: {e}", name.as_str()),
                    "free space or fix the audit log, then start again",
                )
            })?;
    }
    if !report.imported.is_empty() {
        tracing::info!(
            count = report.imported.len(),
            "[secrets] import_dir imported"
        );
    }
    Ok(())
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
