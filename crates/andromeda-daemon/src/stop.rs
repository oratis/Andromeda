//! T04-8: emergency stop and resume (T04 §4.9, F07 §3.9).
//!
//! `POST /v2/stop-all` sets the in-memory flag the endpoint guard and the
//! scheduler read, at once and before it waits for anything (a resume
//! running its hooks included). Then it writes `kernel/stopped` and drives
//! the hooks: the gateway is told (streams cut, its tokens revoked), every
//! `agent` process is killed with new spawns blocked, `lisa` and the
//! generation services stop, and the `harness` account's leftovers (LISA's
//! hooks and MCP children) are killed. Last it writes `stop_all`. The stop
//! acts before it is audited: an audit log that cannot take the record
//! never keeps a stop from taking effect. Anything that did not complete
//! is answered with 503 and the state in `details`, never 200: a helper
//! that could not kill (`sandbox_unavailable`), a flag file or record not
//! written (`storage_unavailable`). A repeated stop runs the hooks again
//! and writes what the first one could not: the flag file, the record.
//!
//! `POST /v2/resume` is audited before it takes effect, and no failure can
//! leave a stop forgotten at the next start without a `resume` record:
//! `kernel/stopped` is renamed to `kernel/stopped.resuming` (a rename needs
//! no new blocks on a full disk), `resume` is written, and only then is the
//! renamed file removed. Startup reads either file as stopped. If the
//! record cannot be written, the file is renamed back; if even that fails,
//! the `.resuming` file still keeps the next start stopped. Then the flag
//! is cleared, the gateway told, the helper's spawn block lifted and
//! startup step 13 runs again for what the stop stopped, within
//! [`HOOK_TIMEOUT`] (step 14's scheduler never stops: it skips every run
//! while the flag is set, so it needs nothing from the resume). A stop that
//! came in while the resume held the lock takes the resume's place
//! instead: the flag stays set, no resume hook runs, and the stop runs
//! once it has the lock. Stops wait in line, each with its own place: a
//! resume installs the oldest, and a stop that has the lock leaves only
//! its own place. What a stop does after setting the flag runs on a task
//! of its own, so a caller that goes away (a client that disconnects while
//! a slow resume holds the lock) does not take the stop's file, hooks and
//! record with it.
//!
//! A file that does not parse (written by hand, or by `rescue`) still
//! means stopped, with no time or principal to show.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
/// wires the gateway (T05 §4.9), the helper's `kill_all` and `unblock`
/// (T06 §4.12.8) and the supervisor (T04-6) here (T04-4 part 2); until it
/// does, [`NoHooks`] stands in. A stop calls them in this order:
/// [`gateway`](Self::gateway), [`kill_agents`](Self::kill_agents),
/// [`stop_services`](Self::stop_services),
/// [`kill_harness`](Self::kill_harness).
pub trait StopHooks: Send + Sync {
    /// Push the state to the gateway (T05 §4.9): `true` refuses new model
    /// calls, cuts the streams in flight and revokes every gateway token;
    /// `false` (after a resume) lifts that. A flag it only reads could not
    /// cut a stream already running.
    fn gateway(&self, stopped: bool) -> HookFuture<'_, Result<(), String>>;
    /// Kill every `agent` process and block new spawns
    /// (`kill_all{account: agent, block_new: true}`). Returns how many
    /// were killed.
    fn kill_agents(&self) -> HookFuture<'_, Result<u64, String>>;
    /// Stop `lisa` and every generation service (each with its stop
    /// signal, then `KILL` after its grace).
    fn stop_services(&self) -> HookFuture<'_, Result<(), String>>;
    /// Once `lisa` has stopped: `kill_all{account: harness}`, for LISA's
    /// hooks and MCP children (T06 §4.12.8). Returns how many were killed.
    fn kill_harness(&self) -> HookFuture<'_, Result<u64, String>>;
    /// After a resume: lift the spawn block, then startup step 13 again
    /// for the services the stop stopped (the scheduler kept running,
    /// skipping every run while the flag was set).
    fn resume(&self) -> HookFuture<'_, Result<(), String>>;
    /// Whether these drive anything: a resume before they do leaves its
    /// services to the next.
    fn wired(&self) -> bool {
        true
    }
}

/// Nothing to stop yet: no gateway, helper connection or supervisor
/// wired. Until they are, T04 §8's "no agent process left after a stop,
/// the services back after a resume" (and F07-A16) is not met.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoHooks;

impl StopHooks for NoHooks {
    fn gateway(&self, _stopped: bool) -> HookFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn kill_agents(&self) -> HookFuture<'_, Result<u64, String>> {
        Box::pin(async { Ok(0) })
    }
    fn stop_services(&self) -> HookFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn kill_harness(&self) -> HookFuture<'_, Result<u64, String>> {
        Box::pin(async { Ok(0) })
    }
    fn resume(&self) -> HookFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    fn wired(&self) -> bool {
        false
    }
}

/// How long a resume waits for its hooks (a stop waits for the resume), and
/// a stop for each of its own.
pub const HOOK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// `kernel/stopped` while a resume is being recorded.
#[must_use]
pub fn resuming_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".resuming");
    path.with_file_name(name)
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
/// each character that hides or reorders text
/// ([`andromeda_core::text::is_invisible`]), escaped (`\n`, `\u{1b}`,
/// `\u{202e}`, `\u{200b}`), so a reason shown in a terminal or a log viewer
/// cannot move the cursor, recolour, hide or reorder what follows it.
#[must_use]
pub fn escape_reason(reason: &str) -> String {
    let mut out = String::with_capacity(reason.len());
    for c in reason.chars() {
        if c.is_control() || andromeda_core::text::is_invisible(c) {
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
    /// The stop is in effect, but something it drives failed (`code`
    /// `sandbox_unavailable`: processes may still run), or `kernel/stopped`
    /// or its audit record could not be written (`storage_unavailable`: a
    /// restart may forget it). `failures` names each.
    #[error("the stop is in effect, but {message}")]
    Incomplete {
        code: &'static str,
        message: String,
        view: StopView,
        failures: serde_json::Value,
    },
    /// Not resumed: the flag file could not be set aside or the audit
    /// record written. Still stopped.
    #[error("not resumed: {0}")]
    NotResumed(String, StopView),
    /// Resumed and recorded, but not all of it completed: a hook failed or
    /// timed out (`sandbox_unavailable`), or `kernel/stopped.resuming`
    /// could not be removed, so a restart comes up stopped
    /// (`storage_unavailable`).
    #[error("resumed, but {message}")]
    ResumedIncomplete {
        code: &'static str,
        message: String,
        view: StopView,
    },
    #[error("{0}")]
    BadRequest(String),
}

impl StopError {
    /// Status, code, message and `details` (00 §4.4).
    #[must_use]
    pub fn wire(&self) -> (u16, &'static str, String, Option<serde_json::Value>) {
        match self {
            Self::Incomplete {
                code,
                view,
                failures,
                ..
            } => {
                let mut details = serde_json::to_value(view).unwrap_or_default();
                details["failures"] = failures.clone();
                (503, code, self.to_string(), Some(details))
            }
            Self::NotResumed(_, view) => (
                503,
                "storage_unavailable",
                self.to_string(),
                serde_json::to_value(view).ok(),
            ),
            Self::ResumedIncomplete { code, view, .. } => {
                (503, code, self.to_string(), serde_json::to_value(view).ok())
            }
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
        /// Its `stop_all` record is written (a stop read at startup
        /// counts as audited: its record was written, or is lost).
        audited: bool,
    },
}

/// What a resume that is in effect and recorded has left to do, or may
/// have, after a start: asked again, it does this and nothing else. A new
/// stop starts over.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Unfinished {
    /// The gateway's switch, the helper's block and step 13's services.
    services: bool,
    /// `kernel/stopped.resuming` is still there.
    flag_file: bool,
}

/// The emergency stop: its state, the flag the rest of the kernel reads,
/// and what it drives.
pub struct EmergencyStop {
    path: PathBuf,
    flag: Arc<AtomicBool>,
    state: RwLock<State>,
    /// One stop or resume at a time; a stop sets the flag before it waits.
    /// It holds what the last resume could not finish.
    serial: tokio::sync::Mutex<Unfinished>,
    /// The stops waiting for `serial`, oldest first, each under its own
    /// token: a resume about to lift the stop installs the oldest instead
    /// and removes it, and each stop removes only its own place
    /// ([`Place`]) (#249 re-reviews).
    waiting: std::sync::Mutex<VecDeque<(u64, StopRecord)>>,
    /// The next stop's token.
    tokens: AtomicU64,
    audit: AuditLog,
    hooks: RwLock<Arc<dyn StopHooks>>,
    /// [`HOOK_TIMEOUT`], in milliseconds.
    hook_timeout_ms: AtomicU64,
}

/// A stop's place in [`EmergencyStop::waiting`], left when this is dropped:
/// once the stop has the lock, or if it never gets it (its task dropped at
/// shutdown, or a panic). So no place outlives its stop, and a resume
/// never installs a stop that is not coming.
struct Place {
    stop: Arc<EmergencyStop>,
    token: u64,
}

impl Place {
    /// Join the line with `record`.
    fn take(stop: &Arc<EmergencyStop>, record: &StopRecord) -> Self {
        let token = stop.tokens.fetch_add(1, Ordering::Relaxed);
        stop.line().push_back((token, record.clone()));
        Self {
            stop: Arc::clone(stop),
            token,
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.stop.line().retain(|(token, _)| *token != self.token);
    }
}

impl std::fmt::Debug for EmergencyStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmergencyStop")
            .field("path", &self.path)
            .field("state", &self.snapshot())
            .finish_non_exhaustive()
    }
}

/// What `path` says, if anything: the record, or `None` for a file that
/// does not parse. `Err` for a file that is not there.
fn read_flag(path: &Path) -> Result<Option<StopRecord>, ()> {
    match fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice::<StopRecord>(&bytes).ok()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(()),
        // Unreadable for another reason: stopped, failing closed.
        Err(_) => Ok(None),
    }
}

/// Run blocking file work off the async threads.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)))
}

impl EmergencyStop {
    /// The stop as `path` (`kernel/stopped`) and `kernel/stopped.resuming`
    /// say at startup: either one means stopped. `flag` is set to match.
    #[must_use]
    pub fn load(path: &Path, flag: Arc<AtomicBool>, audit: AuditLog) -> Self {
        let found = read_flag(path).or_else(|()| read_flag(&resuming_path(path)));
        let state = match found {
            Ok(record) => State::Stopped {
                since: record.as_ref().map(|r| r.since),
                by: record.as_ref().map(|r| r.by),
                record,
                audited: true,
            },
            Err(()) => State::Running,
        };
        flag.store(state != State::Running, Ordering::SeqCst);
        // An andromedad that ended with a resume half done left no trace of
        // it but the helper's block, which outlives it: the first resume
        // sees to the services though nothing is stopped.
        let unfinished = Unfinished {
            services: state == State::Running,
            flag_file: false,
        };
        Self {
            path: path.to_owned(),
            flag,
            state: RwLock::new(state),
            serial: tokio::sync::Mutex::new(unfinished),
            waiting: std::sync::Mutex::new(VecDeque::new()),
            tokens: AtomicU64::new(0),
            audit,
            hooks: RwLock::new(Arc::new(NoHooks)),
            hook_timeout_ms: AtomicU64::new(
                u64::try_from(HOOK_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
            ),
        }
    }

    /// Wire what the stop drives (the gateway, the helper, the supervisor).
    pub fn set_hooks(&self, hooks: Arc<dyn StopHooks>) {
        *self.hooks.write().unwrap_or_else(PoisonError::into_inner) = hooks;
    }

    /// How long a resume waits for its hooks, and a stop for each of its
    /// own (tests shorten it).
    pub fn set_hook_timeout(&self, timeout: std::time::Duration) {
        self.hook_timeout_ms.store(
            u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }

    fn hook_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.hook_timeout_ms.load(Ordering::SeqCst))
    }

    fn hooks(&self) -> Arc<dyn StopHooks> {
        Arc::clone(&self.hooks.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// The stops waiting for the lock.
    fn line(&self) -> std::sync::MutexGuard<'_, VecDeque<(u64, StopRecord)>> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A copy of the state (no lock held afterwards).
    fn snapshot(&self) -> State {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Running → stopped by `record`, in one step under the state lock;
    /// `false` when already stopped.
    fn mark(&self, record: &StopRecord) -> bool {
        let mut s = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if *s != State::Running {
            return false;
        }
        self.flag.store(true, Ordering::SeqCst);
        *s = State::Stopped {
            since: Some(record.since),
            by: Some(record.by),
            record: Some(record.clone()),
            audited: false,
        };
        true
    }

    /// The current state.
    #[must_use]
    pub fn view(&self) -> StopView {
        match self.snapshot() {
            State::Running => StopView {
                stopped: false,
                since: None,
                by: None,
            },
            State::Stopped { since, by, .. } => StopView {
                stopped: true,
                since,
                by,
            },
        }
    }

    /// `POST /v2/stop-all` by `by`. Everything after the flag runs on a
    /// task of its own and completes even if the caller goes away.
    ///
    /// # Errors
    /// [`StopError::Incomplete`] when a hook failed or the flag file or
    /// the audit record could not be written, or the task did not finish:
    /// the stop is in effect all the same. [`StopError::BadRequest`] for a
    /// reason over [`MAX_REASON_CHARS`] characters. A reason is kept as
    /// [`escape_reason`] leaves it.
    pub async fn stop(
        self: &Arc<Self>,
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
        let record = StopRecord {
            since: now,
            by,
            reason: reason.map(|r| escape_reason(&r)),
        };
        // In effect before waiting: a resume may hold the lock while its
        // hooks run (it then leaves this stop in place). `mark` does nothing
        // while stopped, so a resume that has not lifted the stop yet finds
        // this one in line and installs it instead (#249 re-review).
        let place = Place::take(self, &record);
        self.mark(&record);
        // The rest on a task of its own: a caller that goes away while it
        // waits (a client that disconnects during a slow resume) leaves
        // neither a stop that never writes its file, drives its hooks or
        // records `stop_all`, nor a place a later resume would install
        // (#249 re-review minor 2).
        let this = Arc::clone(self);
        let task = tokio::spawn(async move { this.stop_in_turn(place, record, now).await });
        match task.await {
            Ok(done) => done,
            Err(e) => {
                let mut failures = serde_json::Map::new();
                failures.insert(
                    "stop".into(),
                    json!(format!("the stop did not finish ({e})")),
                );
                Err(self.incomplete(failures))
            }
        }
    }

    /// A stop once the flag is set: wait for the lock, then the file, the
    /// hooks and `stop_all`.
    async fn stop_in_turn(
        &self,
        place: Place,
        record: StopRecord,
        now: DateTime<Utc>,
    ) -> Result<StopView, StopError> {
        let mut unfinished = self.serial.lock().await;
        // Whatever a resume left undone, the next one does for this stop.
        *unfinished = Unfinished::default();
        // Only this stop's place: a resume may have installed it already,
        // and a stop that came in since keeps its own (#249 re-review
        // minor 1).
        drop(place);
        // A resume that held the lock first may have lifted it again.
        self.mark(&record);
        let (current, audited) = match self.snapshot() {
            State::Stopped {
                record, audited, ..
            } => (record, audited),
            // Not reached: marked under the lock, which every resume holds.
            State::Running => (Some(record.clone()), false),
        };
        let mut failures = serde_json::Map::new();
        let persisted = self
            .persist(current.clone().unwrap_or_else(|| record.clone()))
            .await;
        if let Err(e) = &persisted {
            failures.insert(
                "persisted".into(),
                json!(format!(
                    "{} could not be written ({e}); a restart ends the stop",
                    self.path.display()
                )),
            );
        }
        let (killed, harness) = drive(&*self.hooks(), self.hook_timeout(), &mut failures).await;
        if !audited {
            let stop = current.unwrap_or(record);
            let mut event = AuditEvent::new("stop_all", stop.by, "emergency stop");
            event.data = json!({
                "since": stop.since,
                "reason": stop.reason,
                "agents_killed": killed,
                "harness_killed": harness,
                "failures": failures,
                "persisted": persisted.is_ok(),
            });
            match self.audit.append(event, Durability::Sync, now).await {
                Ok(_) => {
                    let mut s = self.state.write().unwrap_or_else(PoisonError::into_inner);
                    if let State::Stopped { audited, .. } = &mut *s {
                        *audited = true;
                    }
                }
                Err(e) => {
                    tracing::error!(error = %e, "the emergency stop could not be audited");
                    failures.insert(
                        "audit".into(),
                        json!(format!("its audit record could not be written ({e})")),
                    );
                }
            }
        }
        if failures.is_empty() {
            Ok(self.view())
        } else {
            Err(self.incomplete(failures))
        }
    }

    /// `kernel/stopped`, unless it (or the set-aside file of a resume that
    /// did not finish) is already there.
    async fn persist(&self, record: StopRecord) -> std::io::Result<()> {
        let (path, resuming) = (self.path.clone(), resuming_path(&self.path));
        blocking(move || {
            if path.exists() || resuming.exists() {
                return Ok(());
            }
            write_record(&path, &record)
        })
        .await
    }

    /// 503 with every failure: `sandbox_unavailable` when processes may
    /// still run, else `storage_unavailable`.
    fn incomplete(&self, failures: serde_json::Map<String, serde_json::Value>) -> StopError {
        tracing::error!(?failures, "the emergency stop did not complete");
        let processes = [
            "gateway",
            "kill_agents",
            "stop_services",
            "kill_harness",
            "stop",
        ]
        .iter()
        .any(|k| failures.contains_key(*k));
        StopError::Incomplete {
            code: if processes {
                "sandbox_unavailable"
            } else {
                "storage_unavailable"
            },
            message: failures
                .values()
                .filter_map(serde_json::Value::as_str)
                .collect::<Vec<_>>()
                .join("; "),
            view: self.view(),
            failures: serde_json::Value::Object(failures),
        }
    }

    /// `POST /v2/resume` by `by`, on a task of its own like a stop: once
    /// the stop is lifted, a caller that goes away does not leave the
    /// services down. Asked again after [`StopError::ResumedIncomplete`],
    /// it does what was left, without a second `resume` record.
    ///
    /// # Errors
    /// [`StopError::NotResumed`] when the flag file could not be set aside
    /// or the audit record written: still stopped.
    /// [`StopError::ResumedIncomplete`] when it is resumed and recorded
    /// but a hook failed, or the set-aside file could not be removed.
    pub async fn resume(
        self: &Arc<Self>,
        by: Principal,
        now: DateTime<Utc>,
    ) -> Result<StopView, StopError> {
        self.resume_as(Some((by, now))).await
    }

    /// `POST /v2/resume` with `unfinished_only`: what an earlier resume
    /// left, and nothing else. A stop in effect stays, also one that came
    /// just before: whoever asks this confirmed nothing.
    ///
    /// # Errors
    /// [`StopError::ResumedIncomplete`], as for [`resume`](Self::resume).
    pub async fn finish_resume(self: &Arc<Self>) -> Result<StopView, StopError> {
        self.resume_as(None).await
    }

    /// A resume, on a task of its own: `lift` says who ends the stop and
    /// when, `None` that nobody does.
    async fn resume_as(
        self: &Arc<Self>,
        lift: Option<(Principal, DateTime<Utc>)>,
    ) -> Result<StopView, StopError> {
        let this = Arc::clone(self);
        let task = tokio::spawn(async move { this.resume_in_turn(lift).await });
        match task.await {
            Ok(done) => done,
            Err(e) => {
                let (why, view) = (format!("the resume did not finish ({e})"), self.view());
                Err(if view.stopped {
                    StopError::NotResumed(why, view)
                } else {
                    StopError::ResumedIncomplete {
                        code: "sandbox_unavailable",
                        message: why,
                        view,
                    }
                })
            }
        }
    }

    /// A resume once it has the lock: the stop lifted, then the rest.
    async fn resume_in_turn(
        &self,
        lift: Option<(Principal, DateTime<Utc>)>,
    ) -> Result<StopView, StopError> {
        let mut unfinished = self.serial.lock().await;
        if let Some((by, now)) = lift {
            self.lift(by, now, &mut unfinished).await?;
        }
        if self.snapshot() != State::Running {
            return Ok(self.view());
        }
        self.finish(&mut unfinished).await
    }

    /// Ends the stop in effect, if there is one: recorded, then the flag,
    /// with the rest of the resume left in `unfinished`. A stop that came
    /// in meanwhile takes its place.
    async fn lift(
        &self,
        by: Principal,
        now: DateTime<Utc>,
        unfinished: &mut Unfinished,
    ) -> Result<(), StopError> {
        let before = self.snapshot();
        let State::Stopped {
            since,
            by: stopped_by,
            ..
        } = before.clone()
        else {
            return Ok(());
        };
        let not_resumed = |why: String| StopError::NotResumed(why, self.view());
        // Set aside, not removed: until `resume` is recorded, a restart
        // still finds the stop.
        let (path, resuming) = (self.path.clone(), resuming_path(&self.path));
        blocking(move || set_aside(&path, &resuming))
            .await
            .map_err(|e| {
                not_resumed(format!(
                    "{} could not be set aside ({e})",
                    self.path.display()
                ))
            })?;
        let mut event = AuditEvent::new("resume", by, "emergency stop lifted");
        event.data = json!({"stopped_since": since, "stopped_by": stopped_by});
        if let Err(e) = self.audit.append(event, Durability::Sync, now).await {
            let (path, resuming) = (self.path.clone(), resuming_path(&self.path));
            if let Err(re) = blocking(move || put_back(&resuming, &path)).await {
                // `kernel/stopped.resuming` still means stopped at start.
                tracing::error!(error = %re, "the stop flag could not be put back after a failed resume");
            }
            return Err(not_resumed(format!(
                "its audit record could not be written ({e})"
            )));
        }
        // Before the flag: a crash in between comes up running.
        let flag_file = self.remove_set_aside().await.is_err();
        // Only the stop this resume read: one that came in meanwhile stays,
        // and the oldest still waiting for the lock takes its place (and
        // leaves the line), so nothing runs between them; it persists,
        // drives and audits itself once it has the lock (#249 re-reviews).
        {
            let mut s = self.state.write().unwrap_or_else(PoisonError::into_inner);
            let waiting = self.line().pop_front().map(|(_, stop)| stop);
            if let Some(stop) = waiting {
                *s = State::Stopped {
                    since: Some(stop.since),
                    by: Some(stop.by),
                    record: Some(stop),
                    audited: false,
                };
            } else if *s == before {
                self.flag.store(false, Ordering::SeqCst);
                *s = State::Running;
                *unfinished = Unfinished {
                    services: true,
                    flag_file,
                };
            }
        }
        Ok(())
    }

    /// What `unfinished` says is left of a resume; what is done leaves it.
    async fn finish(&self, unfinished: &mut Unfinished) -> Result<StopView, StopError> {
        if unfinished.services {
            let hooks = self.hooks();
            let limit = self.hook_timeout();
            let lifted = within(limit, async {
                hooks.gateway(false).await?;
                hooks.resume().await
            })
            .await;
            if let Err(e) = lifted {
                tracing::error!(error = %e, "startup step 13 did not complete after a resume");
                return Err(StopError::ResumedIncomplete {
                    code: "sandbox_unavailable",
                    message: format!("the services did not come back ({e}); resume again to retry"),
                    view: self.view(),
                });
            }
            unfinished.services = !hooks.wired();
        }
        if unfinished.flag_file {
            if let Err(e) = self.remove_set_aside().await {
                return Err(StopError::ResumedIncomplete {
                    code: "storage_unavailable",
                    message: format!(
                        "{} could not be removed ({e}); a restart comes up stopped; resume again \
                         to retry",
                        resuming_path(&self.path).display()
                    ),
                    view: self.view(),
                });
            }
            unfinished.flag_file = false;
        }
        Ok(self.view())
    }

    /// `kernel/stopped.resuming`, removed.
    async fn remove_set_aside(&self) -> std::io::Result<()> {
        let resuming = resuming_path(&self.path);
        blocking(move || remove_flag(&resuming)).await
    }
}

/// A stop's hooks in order: the gateway, the agents, the services, then
/// LISA's leftovers, each within `limit` so a hung helper cannot hold the
/// lock for every later stop and resume. Each failure goes into `failures`
/// under its name; returns how many agent and harness processes were
/// killed.
async fn drive(
    hooks: &dyn StopHooks,
    limit: std::time::Duration,
    failures: &mut serde_json::Map<String, serde_json::Value>,
) -> (serde_json::Value, serde_json::Value) {
    let (mut killed, mut harness) = (json!(null), json!(null));
    if let Err(e) = within(limit, hooks.gateway(true)).await {
        failures.insert("gateway".into(), json!(e));
    }
    match within(limit, hooks.kill_agents()).await {
        Ok(n) => killed = json!(n),
        Err(e) => {
            failures.insert("kill_agents".into(), json!(e));
        }
    }
    if let Err(e) = within(limit, hooks.stop_services()).await {
        failures.insert("stop_services".into(), json!(e));
    }
    match within(limit, hooks.kill_harness()).await {
        Ok(n) => harness = json!(n),
        Err(e) => {
            failures.insert("kill_harness".into(), json!(e));
        }
    }
    (killed, harness)
}

/// `hook`, or a failure once `limit` has passed.
async fn within<T>(
    limit: std::time::Duration,
    hook: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::time::timeout(limit, hook)
        .await
        .unwrap_or_else(|_| Err(format!("timed out after {limit:?}")))
}

/// `kernel/stopped` → `kernel/stopped.resuming` (nothing to set aside when
/// the stop was never written), the directory synced.
fn set_aside(path: &Path, resuming: &Path) -> std::io::Result<()> {
    match fs::rename(path, resuming) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    sync_parent(path)
}

/// Back again, after a resume that could not be recorded.
fn put_back(resuming: &Path, path: &Path) -> std::io::Result<()> {
    match fs::rename(resuming, path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    }
    sync_parent(path)
}

fn sync_parent(path: &Path) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::File::open(dir)?.sync_all()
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

fn remove_flag(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    sync_parent(path)
}

/// The body of `stop-all`: empty, or a reason.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StopBody {
    #[serde(default)]
    reason: Option<String>,
}

/// The body of `resume`: empty, or `{"unfinished_only": …}`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResumeBody {
    /// [`EmergencyStop::finish_resume`]: lift no stop.
    #[serde(default)]
    unfinished_only: bool,
}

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
    match parse::<ResumeBody>(&body) {
        Err(r) => r,
        Ok(ResumeBody {
            unfinished_only: true,
        }) => answer(stop.finish_resume().await),
        Ok(_) => answer(stop.resume(caller.principal, Utc::now()).await),
    }
}

#[cfg(test)]
mod tests {
    use super::escape_reason;

    /// A bidi override, a zero-width space and a tag character are escaped
    /// with the controls; quotes, backslashes and ordinary text are kept.
    #[test]
    fn a_reason_hides_and_reorders_nothing() {
        assert_eq!(
            escape_reason("run\u{202e}gpj.exe a\u{200b}b\u{e0041} \"q\\\u{1b}[2J 停"),
            "run\\u{202e}gpj.exe a\\u{200b}b\\u{e0041} \"q\\\\u{1b}[2J 停"
        );
    }
}
