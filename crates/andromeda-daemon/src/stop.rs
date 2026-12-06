//! T04-8: emergency stop and resume (T04 §4.9, F07 §3.9).
//!
//! `POST /v2/stop-all` sets the in-memory flag the endpoint guard, the
//! gateway and the scheduler read, writes `kernel/stopped`, kills every
//! `agent` process through the helper (new spawns blocked), stops `lisa`
//! and the generation services, then writes `stop_all`. The stop acts
//! before it is audited: an audit log that cannot take the record never
//! keeps a stop from taking effect (the caller then gets 503 with the
//! state in `details`). A repeated stop runs the kill and the service stop
//! again (a first attempt may have failed), writes nothing and answers the
//! state as it is.
//!
//! `POST /v2/resume` is audited first: `kernel/stopped` is removed, then
//! `resume` is written, and if that fails the file goes back and the
//! system stays stopped. Then the flag is cleared, the helper's spawn
//! block lifted, and startup steps 13 and 14 run again.
//!
//! The stop lasts across restarts until resumed: startup reads the file.
//! A file that does not parse (written by hand, or by `rescue`) still
//! means stopped, with no time or principal to show.

use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use andromeda_core::Principal;
use andromeda_runtime::{AuditEvent, AuditLog, Durability};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, State as With};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::listen::Caller;

/// A boxed future, for the hooks the stop drives.
pub type HookFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What a stop reaches outside the kernel's own state. `andromedad`
/// wires the helper's `kill_all{block_new: true}` and `unblock` (T06
/// §4.12.8) and the supervisor (T04-6) here; until it does, [`NoHooks`]
/// stands in.
pub trait StopHooks: Send + Sync {
    /// Kill every `agent` process and block new spawns. Returns how many
    /// were killed.
    fn kill_agents(&self) -> HookFuture<'_, Result<u64, String>>;
    /// Stop `lisa` and every generation service (each with its stop
    /// signal, then `KILL` after its grace).
    fn stop_services(&self) -> HookFuture<'_, ()>;
    /// After a resume: lift the spawn block, then startup steps 13 and 14
    /// (the supervised services, the scheduler).
    fn resume(&self) -> HookFuture<'_, Result<(), String>>;
}

/// Nothing to stop yet: no helper connection and no supervisor wired.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoHooks;

impl StopHooks for NoHooks {
    fn kill_agents(&self) -> HookFuture<'_, Result<u64, String>> {
        Box::pin(async { Ok(0) })
    }
    fn stop_services(&self) -> HookFuture<'_, ()> {
        Box::pin(async {})
    }
    fn resume(&self) -> HookFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// `kernel/stopped`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopRecord {
    pub since: DateTime<Utc>,
    pub by: Principal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The answer of `stop-all` and `resume`, and `health.stopped`'s fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StopView {
    pub stopped: bool,
    pub since: Option<DateTime<Utc>>,
    pub by: Option<Principal>,
}

/// The longest stop reason accepted (characters, as sent).
pub const MAX_REASON_CHARS: usize = 256;

/// A stop reason as it is kept and audited: each control character, and
/// each bidirectional text control, escaped (`\n`, `\u{1b}`, `\u{202e}`),
/// so a reason shown in a terminal or a log viewer cannot move the cursor,
/// recolour, or reorder what follows it.
#[must_use]
pub fn escape_reason(reason: &str) -> String {
    fn bidi(c: char) -> bool {
        matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }
    let mut out = String::with_capacity(reason.len());
    for c in reason.chars() {
        if c.is_control() || bidi(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Why a stop or resume did not complete.
#[derive(Debug, thiserror::Error)]
pub enum StopError {
    /// The stop is in effect, but `kernel/stopped` or its audit record
    /// could not be written (a restart may then forget it).
    #[error("the stop is in effect, but {0}")]
    Incomplete(String, StopView),
    /// Not resumed: the flag file or the audit record could not be
    /// written. Still stopped.
    #[error("not resumed: {0}")]
    NotResumed(String, StopView),
    #[error("{0}")]
    BadRequest(String),
}

impl StopError {
    /// Status, code, message and `details` (00 §4.4).
    #[must_use]
    pub fn wire(&self) -> (u16, &'static str, String, Option<serde_json::Value>) {
        match self {
            Self::Incomplete(_, view) | Self::NotResumed(_, view) => (
                503,
                "storage_unavailable",
                self.to_string(),
                serde_json::to_value(view).ok(),
            ),
            Self::BadRequest(m) => (400, "bad_request", m.clone(), None),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Running,
    /// `None` fields: a flag file that does not parse.
    Stopped {
        since: Option<DateTime<Utc>>,
        by: Option<Principal>,
        record: Option<StopRecord>,
    },
}

/// The emergency stop: its state, the flag the rest of the kernel reads,
/// and what it drives.
pub struct EmergencyStop {
    path: PathBuf,
    flag: Arc<AtomicBool>,
    state: RwLock<State>,
    /// One stop or resume at a time.
    serial: tokio::sync::Mutex<()>,
    audit: AuditLog,
    hooks: RwLock<Arc<dyn StopHooks>>,
}

impl std::fmt::Debug for EmergencyStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmergencyStop")
            .field("path", &self.path)
            .field("state", &*self.state())
            .finish_non_exhaustive()
    }
}

impl EmergencyStop {
    /// The stop as `path` (`kernel/stopped`) says at startup; `flag` is
    /// set to match.
    #[must_use]
    pub fn load(path: &Path, flag: Arc<AtomicBool>, audit: AuditLog) -> Self {
        let state = match fs::read(path) {
            Ok(bytes) => match serde_json::from_slice::<StopRecord>(&bytes) {
                Ok(r) => State::Stopped {
                    since: Some(r.since),
                    by: Some(r.by),
                    record: Some(r),
                },
                Err(_) => State::Stopped {
                    since: None,
                    by: None,
                    record: None,
                },
            },
            // Unreadable for another reason: stopped, failing closed.
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => State::Stopped {
                since: None,
                by: None,
                record: None,
            },
            Err(_) => State::Running,
        };
        flag.store(state != State::Running, Ordering::SeqCst);
        Self {
            path: path.to_owned(),
            flag,
            state: RwLock::new(state),
            serial: tokio::sync::Mutex::new(()),
            audit,
            hooks: RwLock::new(Arc::new(NoHooks)),
        }
    }

    /// Wire what the stop drives (the helper and the supervisor).
    pub fn set_hooks(&self, hooks: Arc<dyn StopHooks>) {
        *self.hooks.write().unwrap_or_else(PoisonError::into_inner) = hooks;
    }

    fn hooks(&self) -> Arc<dyn StopHooks> {
        Arc::clone(&self.hooks.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn state(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_state(&self, state: State) {
        self.flag.store(state != State::Running, Ordering::SeqCst);
        *self.state.write().unwrap_or_else(PoisonError::into_inner) = state;
    }

    /// The current state.
    #[must_use]
    pub fn view(&self) -> StopView {
        match &*self.state() {
            State::Running => StopView {
                stopped: false,
                since: None,
                by: None,
            },
            State::Stopped { since, by, .. } => StopView {
                stopped: true,
                since: *since,
                by: *by,
            },
        }
    }

    /// `POST /v2/stop-all` by `by`.
    ///
    /// # Errors
    /// [`StopError::Incomplete`] when the flag file or the audit record
    /// could not be written: the stop is in effect all the same.
    /// [`StopError::BadRequest`] for a reason over [`MAX_REASON_CHARS`]
    /// characters. A reason is kept as [`escape_reason`] leaves it.
    pub async fn stop(
        &self,
        by: Principal,
        reason: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<StopView, StopError> {
        if reason
            .as_ref()
            .is_some_and(|r| r.chars().count() > MAX_REASON_CHARS)
        {
            return Err(StopError::BadRequest(format!(
                "the reason exceeds {MAX_REASON_CHARS} characters"
            )));
        }
        let reason = reason.map(|r| escape_reason(&r));
        let _one = self.serial.lock().await;
        let hooks = self.hooks();
        if *self.state() != State::Running {
            // Again: the processes and services once more, nothing written.
            let _ = hooks.kill_agents().await;
            hooks.stop_services().await;
            return Ok(self.view());
        }
        let record = StopRecord {
            since: now,
            by,
            reason,
        };
        // In effect at once: the guard, the gateway and the scheduler
        // read the flag.
        self.set_state(State::Stopped {
            since: Some(now),
            by: Some(by),
            record: Some(record.clone()),
        });
        let persisted = write_record(&self.path, &record);
        let killed = hooks.kill_agents().await;
        hooks.stop_services().await;
        let mut event = AuditEvent::new("stop_all", by, "emergency stop");
        event.data = json!({
            "since": now,
            "reason": record.reason,
            "agents_killed": killed.as_ref().ok(),
            "kill_error": killed.as_ref().err(),
            "persisted": persisted.is_ok(),
        });
        let audited = self.audit.append(event, Durability::Sync, now).await;
        let view = self.view();
        if let Err(e) = persisted {
            tracing::error!(error = %e, "the emergency stop could not be written to its flag file");
            return Err(StopError::Incomplete(
                format!(
                    "{} could not be written ({e}); a restart ends it",
                    self.path.display()
                ),
                view,
            ));
        }
        if let Err(e) = audited {
            tracing::error!(error = %e, "the emergency stop could not be audited");
            return Err(StopError::Incomplete(
                format!("its audit record could not be written ({e})"),
                view,
            ));
        }
        Ok(view)
    }

    /// `POST /v2/resume` by `by`.
    ///
    /// # Errors
    /// [`StopError::NotResumed`] when the flag file could not be removed
    /// or the audit record written: still stopped.
    pub async fn resume(&self, by: Principal, now: DateTime<Utc>) -> Result<StopView, StopError> {
        let _one = self.serial.lock().await;
        let (since, stopped_by, record) = match &*self.state() {
            State::Running => return Ok(self.view()),
            State::Stopped { since, by, record } => (*since, *by, record.clone()),
        };
        let not_resumed = |why: String| StopError::NotResumed(why, self.view());
        remove_record(&self.path).map_err(|e| {
            not_resumed(format!(
                "{} could not be removed ({e})",
                self.path.display()
            ))
        })?;
        let mut event = AuditEvent::new("resume", by, "emergency stop lifted");
        event.data = json!({"stopped_since": since, "stopped_by": stopped_by});
        if let Err(e) = self.audit.append(event, Durability::Sync, now).await {
            // Put the flag back as it was: no resume without its record.
            let restored = match &record {
                Some(r) => write_record(&self.path, r),
                None => write_bytes(&self.path, b""),
            };
            if let Err(re) = restored {
                tracing::error!(error = %re, "the stop flag could not be put back after a failed resume");
            }
            return Err(not_resumed(format!(
                "its audit record could not be written ({e})"
            )));
        }
        self.set_state(State::Running);
        if let Err(e) = self.hooks().resume().await {
            tracing::error!(error = %e, "startup steps 13 and 14 did not complete after a resume");
        }
        Ok(self.view())
    }
}

fn write_record(path: &Path, record: &StopRecord) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(record).map_err(std::io::Error::other)?;
    write_bytes(path, &bytes)
}

/// Written whole: a temporary file, synced, renamed, the directory synced.
fn write_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(".stopped.tmp");
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options.open(&tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        f.sync_all()
    });
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    fs::rename(&tmp, path)?;
    fs::File::open(dir)?.sync_all()
}

fn remove_record(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::File::open(dir)?.sync_all()
}

/// The body of `stop-all`: empty, or a reason.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StopBody {
    #[serde(default)]
    reason: Option<String>,
}

/// The body of `resume`: empty, or `{}`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResumeBody {}

fn parse<T: Default + serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, Response> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    serde_json::from_slice(body).map_err(|e| {
        crate::endpoints::error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("the request body does not parse: {e}"),
            None,
        )
    })
}

fn answer(result: Result<StopView, StopError>) -> Response {
    match result {
        Ok(view) => Json(view).into_response(),
        Err(e) => {
            let (status, code, message, details) = e.wire();
            crate::endpoints::error(
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                code,
                message,
                details,
            )
        }
    }
}

/// `POST /v2/stop-all` (operator, host).
pub async fn stop_all(
    With(stop): With<Arc<EmergencyStop>>,
    Extension(caller): Extension<Caller>,
    body: Bytes,
) -> Response {
    let body: StopBody = match parse(&body) {
        Ok(b) => b,
        Err(r) => return r,
    };
    answer(stop.stop(caller.principal, body.reason, Utc::now()).await)
}

/// `POST /v2/resume` (operator, host).
pub async fn resume(
    With(stop): With<Arc<EmergencyStop>>,
    Extension(caller): Extension<Caller>,
    body: Bytes,
) -> Response {
    if let Err(r) = parse::<ResumeBody>(&body) {
        return r;
    }
    answer(stop.resume(caller.principal, Utc::now()).await)
}
