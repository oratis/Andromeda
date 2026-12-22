//! `GET /v2/generations`, `GET /v2/generations/{n}`,
//! `GET /v2/generations/{a}/diff/{b}`, `POST /v2/generations/rollback` and
//! `POST /v2/generations/{n}/pin|unpin|mark-good` (T08 §4.10–§4.11;
//! release item 41) over the generation store.
//!
//! The endpoint table has already decided who may call (00 §4.3): the
//! reads every principal but `tool` (`viewer` gets 403: no redactor), the
//! rollback operator and host, also during an emergency stop; pin, unpin
//! and mark-good operator and host, refused during one. Nothing here
//! repeats that.
//!
//! - **List** (`?limit=&before=`): `{"current", "good", "pinned",
//!   "generations": [meta…]}`, newest first; each generation is its whole
//!   `meta.json` (T08's list fields and `verify`, which `andromeda gen
//!   list` reads). `limit` 1–[`MAX_LIMIT`] (default [`DEFAULT_LIMIT`]),
//!   `before` a generation number (only older ones); anything else is 400.
//! - **Show**: `{"meta": …, "entries": […]}`, the manifest's entries as
//!   the store keeps them.
//! - **Diff**: T08-12's `generation_diff` as it gives it.
//! - **Rollback** (`{"to": N}`): T08-11's `rollback` through the kernel's
//!   applier ([`crate::changes::Applier::roll_back`]): the new generation,
//!   `generation.activated`, then T04-11's settle (reload, verify,
//!   acknowledge), answered `{"generation", "previous", "to", "verify"}`.
//! - **Pin, unpin, mark-good** (no body, or `{}`): T08-11's `set_pin` and
//!   `mark_good`, answered with the pointers after, `{"current", "good",
//!   "pinned"}`. A generation that does not exist is 404
//!   `generation_unknown` (unpinning one that is still pinned works, so a
//!   pin can always be taken away). Mark-good is a person's review: it
//!   clears the review flag and moves `good` forward only (never back).
//!   It is refused (409 `generation_conflict`) while that generation's
//!   activation is still settling (an activation journal names it as `to`,
//!   or it is current and owes the start's verification, `needs_start_verify`,
//!   whether that verification is running now, which holds no journal, or
//!   did not run, as in safe mode: `details.reason:
//!   "verification_pending"`) and when its verification
//!   failed (`"verification_failed"`): a known-bad `good` would be what
//!   `--last-good` and the start's fallback aim at, and marking the current
//!   generation good turns the crash-loop fallback off (T08 §4.10). One with
//!   no verification result and none owed (generation 1, a drift adoption,
//!   a rollback; or any that is not current) is markable.
//!   Each is recorded before it is made, `generation.marked_good` or
//!   `generation.pinned` (`{generation, pinned}`, 00 §7), written and
//!   synced; a mark the audit log refuses is not made (503
//!   `storage_unavailable`, T04 §4.12).
//!
//! The store is read on a blocking thread. A store that cannot be read is
//! 503 `storage_unavailable` (`details.reason: "generations"`; the error,
//! with the kernel's paths, is logged, not sent); a generation that does
//! not exist is 404.

use andromeda_core::{GenerationId, Principal};
use andromeda_harness::apply::{ApplyError, JOURNAL, Journal, mark_good as mark_reviewed, set_pin};
use andromeda_harness::change::{ChangeError as DiffError, generation_diff};
use andromeda_harness::store::{GenerationStore, StoreError};
use andromeda_harness::view::Layout;
use andromeda_runtime::{AuditEvent, AuditLog, Durability};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::activation_tasks::Activations;
use crate::change_routes::{ApplierSlot, follow_generation};
use crate::changes::{
    APPLY_NOT_WIRED, Applier as _, ApplyFailure, COMPONENTS_NOT_READY, ChangeService,
    START_VERIFICATION_PENDING, VERIFICATION_FAILED, VERIFICATION_UNRECOVERED,
};
use crate::endpoints::error;
use crate::listen::Caller;

/// The list's `limit` when none is given, and the most it takes.
pub const DEFAULT_LIMIT: usize = 50;
pub const MAX_LIMIT: usize = 1000;

/// What the routes read, the applier a rollback goes through, the audit
/// log a mark is recorded in, where activation journals are
/// (`kernel/changes`), the kernel's parts cell (whether the start's
/// verification runs), the activations running (a rollback is one), and
/// the changes a rollback supersedes.
#[derive(Clone)]
pub struct GenerationsState {
    pub store: GenerationStore,
    pub layout: Layout,
    pub applier: ApplierSlot,
    pub audit: AuditLog,
    pub changes: std::path::PathBuf,
    pub parts: crate::applier::PartsCell,
    pub activations: Activations,
    pub service: ChangeService,
}

impl std::fmt::Debug for GenerationsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenerationsState").finish_non_exhaustive()
    }
}

fn bad_request(message: impl Into<String>) -> Response {
    error(StatusCode::BAD_REQUEST, "bad_request", message, None)
}

fn unknown(generation: GenerationId) -> Response {
    error(
        StatusCode::NOT_FOUND,
        "not_found",
        format!("generation {generation} does not exist"),
        None,
    )
}

/// The store could not be read: logged with its paths, answered without.
fn unavailable(e: &dyn std::fmt::Display) -> Response {
    tracing::warn!(error = %e, "the generation store could not be read");
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "storage_unavailable",
        "the generations cannot be read now",
        Some(json!({"reason": "generations"})),
    )
}

fn store_error(e: &StoreError) -> Response {
    match e {
        StoreError::NotFound(generation) => unknown(*generation),
        other => unavailable(other),
    }
}

/// A blocking read that did not finish.
fn internal(e: &dyn std::fmt::Display) -> Response {
    error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
        e.to_string(),
        None,
    )
}

/// A generation number in a path: digits, not zero.
fn generation(text: &str) -> Result<GenerationId, Response> {
    text.parse()
        .map_err(|_| bad_request(format!("{text:?} is not a generation number")))
}

/// The list's query: `limit` and `before`, each at most once.
fn list_query(raw: Option<&str>) -> Result<(usize, Option<GenerationId>), Response> {
    let mut limit = None;
    let mut before = None;
    for pair in raw.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match key {
            "limit" if limit.is_none() => {
                let n: usize = value
                    .parse()
                    .ok()
                    .filter(|n| (1..=MAX_LIMIT).contains(n))
                    .ok_or_else(|| bad_request(format!("limit is 1 to {MAX_LIMIT}")))?;
                limit = Some(n);
            }
            "before" if before.is_none() => before = Some(generation(value)?),
            "limit" | "before" => return Err(bad_request(format!("{key} is given twice"))),
            other => return Err(bad_request(format!("unknown parameter {other:?}"))),
        }
    }
    Ok((limit.unwrap_or(DEFAULT_LIMIT), before))
}

/// The list's body, from the store (blocking).
fn listed(
    store: &GenerationStore,
    limit: usize,
    before: Option<GenerationId>,
) -> Result<Value, StoreError> {
    let pointers = store.pointers()?;
    let mut ids = store.list()?;
    ids.sort_unstable_by(|a, b| b.cmp(a));
    let generations = ids
        .into_iter()
        .filter(|g| before.is_none_or(|before| *g < before))
        .take(limit)
        .map(|g| store.meta(g))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({
        "current": pointers.current,
        "good": pointers.good,
        "pinned": pointers.pinned,
        "generations": generations,
    }))
}

/// `GET /v2/generations`.
pub async fn list(State(s): State<GenerationsState>, RawQuery(raw): RawQuery) -> Response {
    let (limit, before) = match list_query(raw.as_deref()) {
        Ok(q) => q,
        Err(refused) => return refused,
    };
    match tokio::task::spawn_blocking(move || listed(&s.store, limit, before)).await {
        Ok(Ok(body)) => Json(body).into_response(),
        Ok(Err(e)) => unavailable(&e),
        Err(e) => internal(&e),
    }
}

/// `GET /v2/generations/{n}`.
pub async fn show(State(s): State<GenerationsState>, Path(n): Path<String>) -> Response {
    let n = match generation(&n) {
        Ok(n) => n,
        Err(refused) => return refused,
    };
    let read = tokio::task::spawn_blocking(move || {
        let meta = s.store.meta(n)?;
        let manifest = s.store.manifest(n)?;
        Ok::<_, StoreError>(json!({"meta": meta, "entries": manifest.entries}))
    })
    .await;
    match read {
        Ok(Ok(body)) => Json(body).into_response(),
        Ok(Err(e)) => store_error(&e),
        Err(e) => internal(&e),
    }
}

/// `GET /v2/generations/{a}/diff/{b}`.
pub async fn diff(
    State(s): State<GenerationsState>,
    Path((a, b)): Path<(String, String)>,
) -> Response {
    let (a, b) = match (generation(&a), generation(&b)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(refused), _) | (_, Err(refused)) => return refused,
    };
    let made =
        tokio::task::spawn_blocking(move || generation_diff(&s.store, &s.layout, a, b)).await;
    match made {
        Ok(Ok(diff)) => Json(diff).into_response(),
        Ok(Err(DiffError::Store(e))) => store_error(&e),
        Ok(Err(e)) => unavailable(&e),
        Err(e) => internal(&e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RollbackBody {
    to: GenerationId,
}

/// The HTTP answer for a rollback T08-11 refused or settle undid: the
/// apply codes as `/v2/changes/{id}/apply` answers them (00 §4.4), with
/// T08-11's own (`generation_unknown` is the 404 `andromeda rescue`
/// tells from a missing route, T10 §4.8).
fn refused(code: &str, message: String) -> Response {
    let (status, wire) = match code {
        "generation_unknown" => (StatusCode::NOT_FOUND, code),
        "nothing_to_roll_back" | "generation_conflict" | "drift_pending" | "recovery_pending" => {
            (StatusCode::CONFLICT, code)
        }
        // The start's verification is running: a short window, to retry.
        START_VERIFICATION_PENDING => (StatusCode::CONFLICT, "generation_conflict"),
        "package_failed" => (StatusCode::UNPROCESSABLE_ENTITY, code),
        VERIFICATION_FAILED => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_change"),
        APPLY_NOT_WIRED | COMPONENTS_NOT_READY => {
            (StatusCode::SERVICE_UNAVAILABLE, "apply_unavailable")
        }
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    };
    let details = (wire != code).then(|| json!({"reason": code}));
    error(status, wire, message, details)
}

/// `POST /v2/generations/rollback`. The rollback runs to its end in a task
/// of its own, as an apply does ([`Activations`]), whatever becomes of the
/// request; the pending changes on the generation it left are superseded
/// before it answers.
pub async fn rollback(
    State(s): State<GenerationsState>,
    Extension(caller): Extension<Caller>,
    body: Bytes,
) -> Response {
    let to = match serde_json::from_slice::<RollbackBody>(&body) {
        Ok(body) => body.to,
        Err(e) => return bad_request(format!("the body is not {{\"to\": N}}: {e}")),
    };
    let by: Principal = caller.principal;
    let (applier, service, store) = (s.applier.clone(), s.service.clone(), s.store.clone());
    let done = s
        .activations
        .run(async move {
            let done = applier.roll_back(to, by, Utc::now()).await;
            follow_generation(&service, &store).await;
            done
        })
        .await
        .unwrap_or_else(|e| {
            Err(ApplyFailure {
                code: e.code().into(),
                message: e.message().into(),
                activated: None,
            })
        });
    let (activated, unverified) = match done {
        Ok(activated) => (activated, None),
        // Current although not verified: done all the same, and said so,
        // as an applied change is. Only that code; any other failure is
        // refused by its code even if it names a generation.
        Err(ApplyFailure {
            code,
            message,
            activated: Some(activated),
        }) if code == VERIFICATION_UNRECOVERED => (activated, Some((code, message))),
        Err(failure) => return refused(&failure.code, failure.message),
    };
    let generation = activated.generation;
    let meta = tokio::task::spawn_blocking(move || s.store.meta(generation)).await;
    let verify = match meta {
        Ok(Ok(meta)) => json!(meta.verify),
        _ => Value::Null,
    };
    let mut body = json!({
        "generation": activated.generation,
        "previous": activated.previous,
        "to": to,
        "verify": verify,
    });
    if let Some((code, message)) = unverified {
        body["code"] = json!(code);
        body["message"] = json!(message);
    }
    Json(body).into_response()
}

/// The pointers after a pin, an unpin or a mark-good (T08 §4.11).
fn pointers(store: &GenerationStore) -> Result<Value, StoreError> {
    let pointers = store.pointers()?;
    Ok(json!({
        "current": pointers.current,
        "good": pointers.good,
        "pinned": pointers.pinned,
    }))
}

/// T08-11's refusals for a mark, by their codes.
fn mark_error(e: &ApplyError) -> Response {
    match e {
        ApplyError::UnknownGeneration(generation)
        | ApplyError::Store(StoreError::NotFound(generation)) => generation_unknown(*generation),
        other => unavailable(other),
    }
}

fn generation_unknown(generation: GenerationId) -> Response {
    error(
        StatusCode::NOT_FOUND,
        "generation_unknown",
        format!("generation {generation} does not exist"),
        None,
    )
}

/// The marks take no body: none, or `{}`.
fn no_body(body: &[u8]) -> Result<(), Response> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Empty {}
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    serde_json::from_slice::<Empty>(body)
        .map(drop)
        .map_err(|e| bad_request(format!("this endpoint takes no body: {e}")))
}

/// The audit log refused a mark's record: the mark is not made (T04
/// §4.12: no audit, no operation).
fn audit_refused(what: &str, generation: GenerationId, e: &dyn std::fmt::Display) -> Response {
    tracing::warn!(%generation, error = %e, "the {what} could not be recorded: not made");
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "storage_unavailable",
        format!("the audit log cannot record the {what}, so it was not made"),
        None,
    )
}

/// Pin or unpin `n` for `by`, recorded first (`generation.pinned`), then
/// the pointers.
async fn pinned(s: GenerationsState, by: Principal, n: &str, body: &[u8], pin: bool) -> Response {
    let n = match generation(n).and_then(|n| no_body(body).map(|()| n)) {
        Ok(n) => n,
        Err(refused) => return refused,
    };
    let store = s.store.clone();
    let known = tokio::task::spawn_blocking(move || {
        if pin || !store.pointers()?.pinned.contains(&n) {
            // A pin names one that exists; with nothing to take away, one
            // that does not exist is named so.
            store.meta(n)?;
        }
        Ok::<_, StoreError>(())
    })
    .await;
    match known {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return mark_error(&ApplyError::from(e)),
        Err(e) => return internal(&e),
    }
    let (what, verb) = if pin {
        ("pin", "pinned")
    } else {
        ("unpin", "unpinned")
    };
    let mut event = AuditEvent::new("generation.pinned", by, format!("generation {n} {verb}"));
    event.generation = Some(n);
    event.data = json!({"generation": n, "pinned": pin});
    if let Err(e) = s.audit.append(event, Durability::Sync, Utc::now()).await {
        return audit_refused(what, n, &e);
    }
    let done = tokio::task::spawn_blocking(move || {
        set_pin(&s.store, n, pin)?;
        pointers(&s.store).map_err(ApplyError::from)
    })
    .await;
    match done {
        Ok(Ok(body)) => Json(body).into_response(),
        Ok(Err(e)) => mark_error(&e),
        Err(e) => internal(&e),
    }
}

/// `POST /v2/generations/{n}/pin`: never pruned (T08-15).
pub async fn pin(
    State(s): State<GenerationsState>,
    Extension(caller): Extension<Caller>,
    Path(n): Path<String>,
    body: Bytes,
) -> Response {
    pinned(s, caller.principal, &n, &body, true).await
}

/// `POST /v2/generations/{n}/unpin`.
pub async fn unpin(
    State(s): State<GenerationsState>,
    Extension(caller): Extension<Caller>,
    Path(n): Path<String>,
    body: Bytes,
) -> Response {
    pinned(s, caller.principal, &n, &body, false).await
}

/// Whether an activation of `generation` is still settling: a journal
/// under `kernel/changes` names it as `to` (T08 §4.8: the journal stays
/// until the activation is recorded and verified, or recovered at the
/// next start). A journal that cannot be read is an error, never "none".
fn verification_pending(
    changes: &std::path::Path,
    generation: GenerationId,
) -> std::io::Result<bool> {
    use std::io::ErrorKind;
    let entries = match std::fs::read_dir(changes) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        other => other?,
    };
    for entry in entries {
        let path = entry?.path().join(JOURNAL);
        match std::fs::read(&path) {
            Ok(bytes) => {
                let journal: Journal = serde_json::from_slice(&bytes).map_err(|e| {
                    std::io::Error::new(ErrorKind::InvalidData, format!("{}: {e}", path.display()))
                })?;
                if journal.to == generation {
                    return Ok(true);
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

/// A mark-good refused for `reason`: 409 `generation_conflict`.
fn not_markable(reason: &str, message: String) -> Response {
    error(
        StatusCode::CONFLICT,
        "generation_conflict",
        message,
        Some(json!({"reason": reason})),
    )
}

/// `POST /v2/generations/{n}/mark-good`: a person's review (T08 §4.9,
/// §4.10). Refused while its verification is pending or when it failed;
/// recorded first, then made.
pub async fn mark_good(
    State(s): State<GenerationsState>,
    Extension(caller): Extension<Caller>,
    Path(n): Path<String>,
    body: Bytes,
) -> Response {
    let n = match generation(&n).and_then(|n| no_body(&body).map(|()| n)) {
        Ok(n) => n,
        Err(refused) => return refused,
    };
    let (store, changes) = (s.store.clone(), s.changes.clone());
    let read = tokio::task::spawn_blocking(move || {
        let meta = store.meta(n)?;
        let current = store.pointers()?.current == Some(n);
        let pending = verification_pending(&changes, n).map_err(|source| ApplyError::Io {
            path: changes.clone(),
            source,
        })?;
        Ok::<_, ApplyError>((meta, pending, current))
    })
    .await;
    let (meta, pending, current) = match read {
        Ok(Ok(read)) => read,
        Ok(Err(e)) => return mark_error(&e),
        Err(e) => return internal(&e),
    };
    // The current generation owes the start's verification: it runs now
    // (no journal, #467; the kernel's flag) or did not run (safe mode, no
    // parts: the window never opened). Marked good, it would turn the
    // crash-loop fallback off unverified.
    if current && (meta.needs_start_verify() || s.parts.start_verification_pending()) {
        return not_markable(
            "verification_pending",
            format!(
                "generation {n} is current and owes its verification at the start: mark it once \
                 that is recorded"
            ),
        );
    }
    if pending {
        return not_markable(
            "verification_pending",
            format!(
                "generation {n} is still being activated and verified: mark it once that settles"
            ),
        );
    }
    let verified = meta.verify.as_ref().map(|v| v.ok);
    if verified == Some(false) {
        return not_markable(
            "verification_failed",
            format!(
                "generation {n} failed its verification: a generation known to be bad is not marked good"
            ),
        );
    }
    let by = caller.principal;
    let mut event = AuditEvent::new(
        "generation.marked_good",
        by,
        format!("generation {n} marked good"),
    );
    event.generation = Some(n);
    event.data = json!({
        "generation": n,
        "by": by,
        "reviewed": true,
        "was_tainted": meta.tainted,
        "verified": verified,
    });
    if let Err(e) = s.audit.append(event, Durability::Sync, Utc::now()).await {
        return audit_refused("mark", n, &e);
    }
    let store = s.store.clone();
    let done = tokio::task::spawn_blocking(move || {
        mark_reviewed(&store, n, Utc::now())?;
        pointers(&store).map_err(ApplyError::from)
    })
    .await;
    match done {
        Ok(Ok(body)) => Json(body).into_response(),
        Ok(Err(e)) => mark_error(&e),
        Err(e) => internal(&e),
    }
}
