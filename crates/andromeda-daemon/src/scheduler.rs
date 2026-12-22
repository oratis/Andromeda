//! The scheduler (T04 §4.7; T04-9).
//!
//! Part 1: loading the current generation's `harness/schedules/*.toml`.
//! A manifest is refused when it is loaded, once, never skipped at each
//! trigger (#297 review): what [`ScheduleManifest::parse`] refuses (unknown
//! keys such as `origin`, the interval and jitter limits, a cron that never
//! runs, a name that is not the file's), and what T11-12's
//! `schedule::validate` refuses (the task name, the prompt). Each refusal
//! is logged with its file and kept for the status the scheduler reports.
//!
//! Part 2: running them (startup step 14, [`Scheduler`]). Each enabled
//! schedule waits for its next time (cron or `every`, UTC) plus its
//! jitter, then [`Runner::run_once`]:
//! - skipped at shutdown, during an emergency stop, while safe mode is
//!   active (the scheduler is paused, F07 §4.3 step 3), while LISA is not
//!   born (`schedule::born`), when LISA fails T11 §4.2.4's preflight P1 (as
//!   step 13 checks before each start of `lisa`), or while its previous
//!   run still runs and `skip_if_running` is set; a run due while the
//!   scheduler could not wake (the machine slept, the clock jumped) is
//!   missed, never made up;
//! - a `Heartbeat` session created for the harness, tainted
//!   `unknown: taint-untracked:<surface>` (T11 §4.3, §4.10);
//! - a `heartbeat` gateway token bound to it, with the manifest's
//!   `[budget]`, expiring a little after the run's wall time
//!   ([`RunEnvSource::for_run`]);
//! - LISA's command line spawned through the helper as `harness`
//!   (`kind = exec`, so the helper's own backstop applies too), its output
//!   to `logs/schedule-<name>.log`, killed (process group) at the wall
//!   time: the smaller of the session's and the manifest's `wall_seconds`.
//!   The stop flag and the shutdown are looked at again just before the
//!   spawn (nothing is spawned) and just after it (the run is killed): a
//!   stop's `kill_harness` cannot miss a run spawned around it (#325
//!   review). A run a stop ends is recorded `stopped`;
//! - then, whatever happened, the token revoked and the session closed.
//!   What a run holds is also noted in [`Scheduler`], so a run the
//!   shutdown abandons after its limit is given back all the same. Its
//!   session is noted in `state.json` too, from when the run takes it to
//!   the write that records how it ended, and stays noted while it could
//!   not be closed: a run never outlives `andromedad`, so a session still
//!   noted at a start (a shutdown whose limit ran out while it gave the run
//!   back, a crash, a close that failed) is closed then; its token went with
//!   step 10's revocation. Known window: a crash between the session's
//!   creation and its note's write leaves it open, unnoted, until its
//!   envelope expires.
//!
//! The last run of each schedule is kept in `kernel/scheduler/state.json`
//! (written off the runtime's threads; one a start cannot read is moved
//! aside for a person, not replaced). Only the latest due time is kept:
//! that one never runs again, but a clock set back by more than an
//! interval can run an earlier one again: a schedule waits for its next
//! time on the clock as it is now, not as it was. Schedules are read at
//! the start, and again after a generation is activated
//! ([`Scheduler::reload`], T04-11).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use andromeda_core::{Budget, NetworkNeed, Paths, Principal, SessionId, TaintKind};
use andromeda_executor::proto::{Signal, SpawnId, SpawnKind, SpawnRequest};
use andromeda_harness::{ScheduleAction, ScheduleManifest};
use andromeda_lisa::schedule::{self, Action};
use andromeda_runtime::sessions::{
    CreateSession, SessionError, SessionService, SessionView, TaintInput,
};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::sync::watch;
use uuid::Uuid;

use crate::gateway::{RunEnv, RunEnvSource};
use crate::safe_mode::SafeMode;
use crate::start::LisaPreflight;
use crate::supervisor::{BasicRequests, BoxFut, Launch, LogFile, ServiceEvent};

/// What ended a wait for a schedule's next time.
enum Woke {
    Due,
    /// The clock is earlier than it was at the last look.
    ClockSetBack,
    Shutdown,
}

/// The current generation's schedules, and the files refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Loaded {
    pub schedules: Vec<ScheduleManifest>,
    /// `(harness/schedules/<file>, why)`; `harness/schedules` itself when
    /// the directory, or one of its entries, cannot be read.
    pub refused: Vec<(String, String)>,
}

impl Loaded {
    fn refuse(&mut self, file: String, why: String) {
        tracing::error!(schedule = %file, error = %why, "schedule refused");
        self.refused.push((file, why));
    }
}

/// T11-12's view of a manifest's action.
#[must_use]
pub fn action(m: &ScheduleManifest) -> Action<'_> {
    match &m.action {
        ScheduleAction::Heartbeat { task } => Action::Heartbeat {
            task: task.as_deref(),
        },
        ScheduleAction::Prompt { prompt } => Action::Prompt {
            schedule: m.name.as_str(),
            prompt,
        },
    }
}

/// Load `harness/schedules/*.toml` from the current generation's view, by
/// file name. A directory that does not exist means no schedules; one
/// that cannot be read, an entry that cannot be read, or a `.toml` whose
/// name is not UTF-8 is a refusal like any other (ADR 0007: a missing
/// observation is said, never taken for none).
#[must_use]
pub fn load(paths: &Paths) -> Loaded {
    const DIR: &str = "harness/schedules";
    let dir = paths.harness_view().join("schedules");
    let mut out = Loaded::default();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return out,
        Err(e) => {
            out.refuse(DIR.into(), format!("{DIR}: cannot read the directory: {e}"));
            return out;
        }
    };
    let mut files = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => files.push(entry.path()),
            Err(e) => out.refuse(DIR.into(), format!("{DIR}: cannot read an entry: {e}")),
        }
    }
    files.retain(|p| p.extension().is_some_and(|x| x == "toml"));
    files.sort();
    for path in files {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            let shown = format!(
                "{DIR}/{}",
                path.file_name().unwrap_or_default().to_string_lossy()
            );
            let why = format!("{shown}: the file name is not UTF-8");
            out.refuse(shown, why);
            continue;
        };
        let shown = format!("{DIR}/{name}");
        let checked = std::fs::read_to_string(&path)
            .map_err(|e| format!("{shown}: {e}"))
            .and_then(|text| ScheduleManifest::parse(&shown, &text).map_err(|e| e.to_string()))
            .and_then(|m| {
                schedule::validate(&action(&m))
                    .map(|()| m)
                    .map_err(|e| format!("{shown}: {e}"))
            });
        match checked {
            Ok(m) => out.schedules.push(m),
            Err(why) => out.refuse(shown, why),
        }
    }
    out
}

/// A run that starts this much after its time is missed: never made up
/// (T04 §4.7).
pub const MISSED_AFTER: TimeDelta = TimeDelta::seconds(60);
/// A run's token outlives its wall time by this much, so the kill, not
/// the token, ends a run that overruns.
pub const TOKEN_GRACE: Duration = Duration::from_secs(60);
/// How long a killed run may take to report its exit.
pub const KILL_WAIT: Duration = Duration::from_secs(10);
/// The most of [`Scheduler::stop`]'s limit kept for giving back what the
/// runs it abandons hold (at most half the limit).
pub const ABANDON_WAIT: Duration = Duration::from_secs(1);
/// The wall time when neither the session nor the manifest limits it: the
/// heartbeat template's (T02 table A).
pub const DEFAULT_WALL_SECONDS: u64 = 1800;
/// The longest the scheduler sleeps before it looks at the wall clock
/// again (a suspend or a clock change is noticed within this).
pub const CLOCK_STEP: TimeDelta = TimeDelta::seconds(60);

/// The scheduler's clock: the wall clock in production, one the test
/// moves in tests.
pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> DateTime<Utc>;
    /// Resolves once `at` has come (at once if it has).
    fn sleep_until(&self, at: DateTime<Utc>) -> BoxFut<'_, ()>;
}

/// The wall clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }

    fn sleep_until(&self, at: DateTime<Utc>) -> BoxFut<'_, ()> {
        let wait = (at - Utc::now()).to_std().unwrap_or(Duration::ZERO);
        Box::pin(tokio::time::sleep(wait))
    }
}

/// The jitter of `name`'s run due at `due`: 0 to `max` seconds, a hash of
/// both, so schedules due together spread out and a restart does not
/// move a run.
#[must_use]
pub fn jitter(name: &str, due: DateTime<Utc>, max: u64) -> u64 {
    if max == 0 {
        return 0;
    }
    let digest = Sha256::digest(format!("{name}\n{}", due.timestamp()).as_bytes());
    let mut first = [0_u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(first) % max.saturating_add(1)
}

/// The wall time of one run: the smaller of the session's budget and the
/// manifest's `[budget]`, [`DEFAULT_WALL_SECONDS`] when neither sets one,
/// and never more than the helper's limit for one process
/// ([`andromeda_harness::manifest::schedule::MAX_RUN_WALL_SECONDS`]; the manifest's is checked
/// at load, a session's budget may be larger).
/// A limit of 0 is not one here: in the session's budget it means the
/// session may not execute (T02 table A, a personal posture), which says
/// nothing of how long LISA's own process may run.
#[must_use]
pub fn wall_seconds(session: &Budget, manifest: Option<&Budget>) -> u64 {
    [session.wall_seconds, manifest.and_then(|b| b.wall_seconds)]
        .into_iter()
        .flatten()
        .filter(|w| *w > 0)
        .min()
        .unwrap_or(DEFAULT_WALL_SECONDS)
        .min(andromeda_harness::manifest::schedule::MAX_RUN_WALL_SECONDS)
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// LISA ran and exited (`exit_code`).
    Ran,
    /// Killed at its wall time, or at shutdown (or abandoned then).
    Killed,
    /// Ended by an emergency stop: killed by the stop's `kill_harness`, or
    /// by the run itself when the stop came as it was spawned.
    Stopped,
    /// Not started, for the reason in `detail`.
    Skipped,
    /// Could not be run, for the reason in `detail`.
    Failed,
    /// Its time passed while the scheduler could not wake.
    Missed,
    /// How it ended never reached `state.json`: its session was found
    /// closed (or gone) at a later start, or could not be closed then
    /// (`detail` says which, with the session's own close message).
    Unknown,
}

/// A schedule's last run, as `kernel/scheduler/state.json` keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastRun {
    /// The time it was due (before the jitter).
    pub due: DateTime<Utc>,
    /// When it started, or was skipped.
    pub at: DateTime<Utc>,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionId>,
}

impl LastRun {
    fn new(due: DateTime<Utc>, at: DateTime<Utc>, outcome: Outcome) -> Self {
        Self {
            due,
            at,
            outcome,
            exit_code: None,
            detail: None,
            session: None,
        }
    }

    fn because(mut self, outcome: Outcome, detail: impl Into<String>) -> Self {
        self.outcome = outcome;
        self.detail = Some(detail.into());
        self
    }
}

/// `kernel/scheduler/state.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub v: u32,
    pub schedules: BTreeMap<String, LastRun>,
    /// The sessions runs hold now: each from when its run takes it to the
    /// write that records how the run ended. One still here at a start was
    /// not given back, and is then ([`Scheduler::start`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub held: BTreeMap<SessionId, HeldSession>,
}

/// A session a run holds, as `state.json` notes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldSession {
    pub schedule: String,
    pub due: DateTime<Utc>,
    pub at: DateTime<Utc>,
}

/// Where the state is kept.
#[must_use]
pub fn state_path(paths: &Paths) -> PathBuf {
    paths.kernel_dir().join("scheduler").join("state.json")
}

/// The state as kept, or why it cannot be read; none is an empty one.
fn read_state(path: &Path) -> Result<State, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| e.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
        Err(e) => Err(e.to_string()),
    }
}

/// The state as kept; none is an empty one, and so is one that cannot be
/// read (logged). Read only: [`Scheduler::start`] moves an unreadable one
/// aside first, so the runs and sessions it notes are kept for a person.
#[must_use]
pub fn load_state(path: &Path) -> State {
    read_state(path).unwrap_or_else(|error| {
        tracing::warn!(%error, path = %path.display(), "the scheduler's state cannot be read");
        State::default()
    })
}

/// The state for a start: as [`load_state`], but one that cannot be read
/// is moved aside (`state.json.unreadable-<time>-<id>`) before anything
/// replaces it, so what it notes (the last runs, the sessions runs held)
/// is kept for a person (#438 review). The sessions it notes are not
/// closed at this start.
fn take_state(path: &Path) -> State {
    let error = match read_state(path) {
        Ok(state) => return state,
        Err(error) => error,
    };
    let aside = path.with_file_name(format!(
        "state.json.unreadable-{}-{}",
        Utc::now().format("%Y%m%dT%H%M%SZ"),
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    match std::fs::rename(path, &aside) {
        Ok(()) => tracing::error!(
            %error, aside = %aside.display(),
            "the scheduler's state cannot be read: moved aside for a person; the sessions it notes \
             are not closed at this start, and the scheduler starts afresh"
        ),
        Err(moved) => tracing::error!(
            %error, %moved, path = %path.display(),
            "the scheduler's state cannot be read nor moved aside: the scheduler starts afresh, \
             and its next write replaces it"
        ),
    }
    State::default()
}

/// Write the state: a 0600 file, replaced whole, in a 0700 directory.
///
/// # Errors
/// I/O.
pub fn save_state(path: &Path, state: &State) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let tmp = dir.join(".state.json.tmp");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    let body = serde_json::to_vec_pretty(&State {
        v: 1,
        ..state.clone()
    })
    .map_err(std::io::Error::other)?;
    file.write_all(&body)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    std::fs::File::open(dir)?.sync_all()
}

/// What one run needs from the kernel.
pub struct Runner {
    pub paths: Paths,
    pub sessions: SessionService,
    /// Steps 10–11's run tokens.
    pub runs: Arc<dyn RunEnvSource>,
    /// Step 7's helper link in production.
    pub launch: Arc<dyn Launch>,
    /// The emergency stop's flag.
    pub stopped: Arc<AtomicBool>,
    /// Safe mode (T04-12): while it is active the scheduler is paused
    /// (F07 §4.3 step 3).
    pub safe_mode: SafeMode,
    /// T11 §4.2.4's preflight, the one step 13 runs before each start of
    /// `lisa` (P1, `start::InstalledLisa`).
    pub preflight: Arc<dyn LisaPreflight>,
    /// The request each run starts from: `lisa`'s (T06 §4.3.4).
    pub basic: BasicRequests,
    pub logs_dir: PathBuf,
    pub log_max_bytes: u64,
    pub log_keep: usize,
    pub clock: Arc<dyn Clock>,
}

/// Why a run is not started: an emergency stop.
const STOP_IN_FORCE: &str = "an emergency stop is in force";
/// Why a run is not started: the shutdown.
const SHUTTING_DOWN: &str = "andromedad is shutting down";

/// How a run that is to be killed ends: by when the helper must report the
/// exit, the outcome and why.
type Kill = (tokio::time::Instant, Outcome, &'static str);

/// What runs in progress hold: each one's session and, once issued, its
/// token, until the run gives them back itself. The shutdown gives back
/// what the runs it abandons still hold (#325 review). With a journal
/// (the scheduler's), each session is noted in `state.json` as well.
#[derive(Debug, Default)]
struct Held {
    runs: Mutex<BTreeMap<SessionId, HeldRun>>,
    journal: Option<Arc<Journal>>,
}

/// `state.json` as the scheduler has it, and its writes: one at a time,
/// off the runtime's threads; each writes the state as it is when its turn
/// comes, so a later write never carries less than an earlier one. The
/// turn goes with the write ([`write_alone`]).
#[derive(Debug)]
struct Journal {
    path: PathBuf,
    state: Mutex<State>,
    writes: Arc<tokio::sync::Mutex<()>>,
}

impl Journal {
    /// `change` the state, then write it (synced, on a blocking thread,
    /// never under the std lock: #325 review NOTE). In memory, then on
    /// disk: `status()` can show a change a moment before `state.json` has
    /// it. The order loses nothing the file would keep: the file is read
    /// only at a start, and a crash before the write loses the change from
    /// memory too, in either order. Memory first is what lets each write
    /// carry every change made before its turn.
    async fn update(&self, change: impl FnOnce(&mut State)) -> Result<(), String> {
        change(&mut lock(&self.state));
        let turn = Arc::clone(&self.writes).lock_owned().await;
        let state = lock(&self.state).clone();
        let path = self.path.clone();
        match write_alone(turn, move || save_state(&path, &state)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(format!(
                "the scheduler's state could not be written: {error}"
            )),
            Err(error) => Err(format!("the scheduler's state was not written: {error}")),
        }
    }
}

#[derive(Debug, Clone)]
struct HeldRun {
    schedule: String,
    due: DateTime<Utc>,
    at: DateTime<Utc>,
    token: Option<Uuid>,
}

impl Held {
    /// Note `session`, and with a journal write it into `state.json`
    /// before the run goes on.
    ///
    /// # Errors
    /// The journal could not be written.
    async fn session(
        &self,
        schedule: &str,
        last: &LastRun,
        session: SessionId,
    ) -> Result<(), String> {
        let run = HeldRun {
            schedule: schedule.to_owned(),
            due: last.due,
            at: last.at,
            token: None,
        };
        lock(&self.runs).insert(session, run);
        let Some(journal) = &self.journal else {
            return Ok(());
        };
        let noted = HeldSession {
            schedule: schedule.to_owned(),
            due: last.due,
            at: last.at,
        };
        journal
            .update(|state| {
                state.held.insert(session, noted);
            })
            .await
    }

    fn token(&self, session: SessionId, token: Option<Uuid>) {
        if let Some(run) = lock(&self.runs).get_mut(&session) {
            run.token = token;
        }
    }

    /// The run gave `session` back itself. `state.json` forgets it with the
    /// write that records the run (`Scheduler::record`).
    fn release(&self, session: SessionId) {
        lock(&self.runs).remove(&session);
    }

    fn take(&self) -> BTreeMap<SessionId, HeldRun> {
        std::mem::take(&mut *lock(&self.runs))
    }
}

/// What closing a run's session found (#438 review).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Closed {
    /// This close closed it.
    Now,
    /// It was closed already (`CloseAck` without an audit record), with
    /// its close message.
    Already(Option<String>),
    /// It is not there (`NotFound`): nothing is left to close.
    Gone,
    /// The close failed: it may still be open, so its note stays.
    Failed(String),
}

impl Closed {
    /// Its note in `state.json` may go: nothing is left open.
    fn given_back(&self) -> bool {
        !matches!(self, Self::Failed(_))
    }
}

impl Runner {
    /// One run of `m`, due at `due` (T11 §4.3). Never fails: what went
    /// wrong is the outcome. A session it created is closed and a token it
    /// got is revoked on every path; `cancel` turning true (shutdown)
    /// kills a run in progress.
    pub async fn run_once(
        &self,
        m: &ScheduleManifest,
        due: DateTime<Utc>,
        cancel: watch::Receiver<bool>,
    ) -> LastRun {
        self.run_held(m, due, cancel, &Held::default()).await.0
    }

    /// Close a run's `session` as the kernel, saying `message`.
    async fn close_run(&self, session: SessionId, message: String) -> Closed {
        let closed = self
            .sessions
            .close(Principal::Kernel, session, Some(message), self.clock.now())
            .await;
        match closed {
            Ok(ack) if ack.audit_seq.is_some() => Closed::Now,
            Ok(_) => {
                let message = match self.sessions.get(Principal::Kernel, session, 0).await {
                    Ok(SessionView::Full(view)) => view.closed.and_then(|c| c.message),
                    _ => None,
                };
                Closed::Already(message)
            }
            Err(SessionError::NotFound(_)) => Closed::Gone,
            Err(error) => {
                tracing::warn!(%error, %session, "a scheduled run's session could not be closed: its note stays");
                Closed::Failed(error.to_string())
            }
        }
    }

    /// Why a run due now must not start, if it must not: the shutdown, an
    /// emergency stop, safe mode, LISA unborn, then T11 §4.2.4's P1. Before
    /// anything is created.
    async fn not_now(&self, cancel: &watch::Receiver<bool>) -> Option<String> {
        if *cancel.borrow() {
            return Some(SHUTTING_DOWN.into());
        }
        if self.stopped.load(Ordering::SeqCst) {
            return Some(STOP_IN_FORCE.into());
        }
        // F07 §4.3 step 3: a crash-looping `lisa` stays stopped; the
        // scheduler must not keep running the same LISA (#325 review).
        if self.safe_mode.health().active {
            return Some("safe mode is active: the scheduler is paused (F07 §4.3)".into());
        }
        match schedule::born(&self.paths) {
            Ok(true) => {}
            Ok(false) => return Some("LISA has not been born yet".into()),
            Err(e) => return Some(format!("cannot tell whether LISA has been born: {e}")),
        }
        // As step 13 does before each start of `lisa`: a package that is
        // not the locked LISA, or the wrong Node, never runs.
        if let Err(e) = self.preflight.check(&self.paths).await {
            return Some(format!("LISA failed its preflight (T11 §4.2.4): {e}"));
        }
        None
    }

    /// [`Runner::run_once`], noting what the run holds in `held` until it
    /// gives it back; with whether its session was given back (closed, or
    /// already gone), so its note may go.
    async fn run_held(
        &self,
        m: &ScheduleManifest,
        due: DateTime<Utc>,
        cancel: watch::Receiver<bool>,
        held: &Held,
    ) -> (LastRun, bool) {
        let last = LastRun::new(due, self.clock.now(), Outcome::Skipped);
        if let Some(why) = self.not_now(&cancel).await {
            return (last.because(Outcome::Skipped, why), true);
        }
        let act = action(m);
        let created = self
            .sessions
            .create(
                Principal::Harness,
                CreateSession {
                    origin: act.origin(),
                    requested_mode: None,
                    client_ref: None,
                },
                self.clock.now(),
            )
            .await;
        let view = match created.map(|c| c.view) {
            Ok(SessionView::Full(view)) => view,
            Ok(SessionView::Corrupt { .. }) => {
                return (
                    last.because(Outcome::Failed, "the new session is corrupt"),
                    true,
                );
            }
            Err(e) => {
                let why = format!("the session could not be created: {e}");
                return (last.because(Outcome::Failed, why), true);
            }
        };
        let session = view.id;
        // A session `state.json` could not note would stay open after a
        // crash until its envelope expires: the run does not go on.
        let mut last = match held.session(m.name.as_str(), &last, session).await {
            Ok(()) => {
                self.in_session(m, &act, (session, held), &view.budget, last, cancel)
                    .await
            }
            Err(e) => last.because(
                Outcome::Failed,
                format!("the run's session could not be noted: {e}"),
            ),
        };
        last.session = Some(session);
        let message = format!("scheduled run of {}: {:?}", m.name, last.outcome);
        let closed = self.close_run(session, message).await;
        if let Closed::Failed(error) = &closed {
            let detail = last
                .detail
                .take()
                .map_or_else(String::new, |d| format!("{d}; "));
            last.detail = Some(format!(
                "{detail}its session could not be closed ({error}): the next start closes it"
            ));
        }
        held.release(session);
        (last, closed.given_back())
    }

    async fn in_session(
        &self,
        m: &ScheduleManifest,
        act: &Action<'_>,
        (session, held): (SessionId, &Held),
        budget: &Budget,
        last: LastRun,
        cancel: watch::Receiver<bool>,
    ) -> LastRun {
        let taint = TaintInput {
            kind: TaintKind::Unknown,
            reference: act.taint_reference(),
            call: None,
        };
        if let Err(e) = self
            .sessions
            .taint(Principal::Harness, session, vec![taint], self.clock.now())
            .await
        {
            return last.because(
                Outcome::Failed,
                format!("the session could not be tainted: {e}"),
            );
        }
        let wall = wall_seconds(budget, m.budget.as_ref());
        let ttl = Duration::from_secs(wall).saturating_add(TOKEN_GRACE);
        let env = match self.runs.for_run(session, m.budget.clone(), ttl).await {
            Ok(env) => env,
            Err(e) => return last.because(Outcome::Skipped, format!("no gateway token: {e}")),
        };
        held.token(session, Some(env.token));
        let last = self
            .spawn_and_wait(m, act, session, &env, wall, last, cancel)
            .await;
        if let Err(error) = self.runs.end_run(env.token).await {
            tracing::warn!(%error, token = %env.token, "a scheduled run's token could not be revoked");
        }
        held.token(session, None);
        last
    }

    /// An emergency stop or the shutdown that came since the run began:
    /// how a run to be killed now ends.
    fn halted(&self, cancel: &watch::Receiver<bool>) -> Option<(Outcome, &'static str)> {
        if self.stopped.load(Ordering::SeqCst) {
            Some((Outcome::Stopped, STOP_IN_FORCE))
        } else if *cancel.borrow() {
            Some((Outcome::Killed, SHUTTING_DOWN))
        } else {
            None
        }
    }

    /// The run's spawn request: LISA's command line for `act` as
    /// `harness`, `kind = exec`, the gateway only, the wall time its limit.
    fn request(
        &self,
        m: &ScheduleManifest,
        act: &Action<'_>,
        session: SessionId,
        env: &RunEnv,
        wall: u64,
    ) -> Result<SpawnRequest, String> {
        let argv = schedule::argv(&self.paths, act).map_err(|e| e.to_string())?;
        let unset: Vec<&str> = env.unset.iter().map(String::as_str).collect();
        let vars = schedule::environment(&self.paths, &env.set, &unset, &session, act)
            .map_err(|e| e.to_string())?;
        let lisa = crate::start::lisa_manifest(&self.paths)?;
        let mut request = self.basic.plain(&lisa, SpawnId::new());
        request.kind = SpawnKind::Exec;
        request.program.clone_from(&argv[0]);
        request.args = argv[1..].to_vec();
        request.env = vars;
        request.cwd = schedule::cwd(&self.paths);
        request.network = NetworkNeed::GatewayOnly;
        request.limits.wall_seconds = u32::try_from(wall).unwrap_or(u32::MAX);
        request.label = format!("schedule:{}", m.name);
        Ok(request)
    }

    #[allow(clippy::too_many_arguments)] // one run's facts, in order
    async fn spawn_and_wait(
        &self,
        m: &ScheduleManifest,
        act: &Action<'_>,
        session: SessionId,
        env: &RunEnv,
        wall: u64,
        mut last: LastRun,
        mut cancel: watch::Receiver<bool>,
    ) -> LastRun {
        let request = match self.request(m, act, session, env, wall) {
            Ok(request) => request,
            Err(e) => return last.because(Outcome::Failed, e),
        };
        // A stop or the shutdown that came while the session and the token
        // were made: nothing is spawned (#325 review minors 1, 2).
        if let Some((_, why)) = self.halted(&cancel) {
            return last.because(Outcome::Skipped, why);
        }
        let mut process = match self.launch.spawn(request).await {
            Ok(process) => process,
            Err(e) => {
                return last.because(
                    Outcome::Skipped,
                    format!("the privileged helper is unavailable: {e}"),
                );
            }
        };
        let mut log = LogFile::with_limits(
            self.logs_dir.join(format!("schedule-{}.log", m.name)),
            self.log_max_bytes,
            self.log_keep,
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(wall);
        let mut killed: Option<Kill> = None;
        // ...or while the spawn was on its way: the stop's `kill_harness`
        // may have come before this process existed, so it is killed here.
        if let Some((outcome, _)) = self.halted(&cancel) {
            let _ = process.signals.send(Signal::Kill).await;
            let why = if outcome == Outcome::Stopped {
                "killed: an emergency stop came as it was spawned"
            } else {
                "killed at shutdown"
            };
            killed = Some((tokio::time::Instant::now() + KILL_WAIT, outcome, why));
        }
        loop {
            let kill_by = killed.map_or(deadline, |(by, _, _)| by);
            tokio::select! {
                event = process.events.recv() => match event {
                    Some(ServiceEvent::Started { .. }) => {}
                    Some(ServiceEvent::Output { bytes, .. }) => log.write(&bytes),
                    Some(ServiceEvent::Exited(exit)) => {
                        last.exit_code = exit.code;
                        if let Some((_, outcome, why)) = killed {
                            return last.because(outcome, why);
                        }
                        // Killed while a stop is in force: the stop's
                        // `kill_harness`, not a run that ran.
                        if exit.code.is_none() && self.stopped.load(Ordering::SeqCst) {
                            return last.because(Outcome::Stopped, "ended by an emergency stop");
                        }
                        last.outcome = Outcome::Ran;
                        return last;
                    }
                    Some(ServiceEvent::Refused { code, message }) if code == "blocked" => {
                        return last.because(Outcome::Skipped, format!("blocked by an emergency stop: {message}"));
                    }
                    Some(ServiceEvent::Refused { code, message }) => {
                        return last.because(Outcome::Failed, format!("refused ({code}): {message}"));
                    }
                    Some(ServiceEvent::Failed(e)) if is_e2big(&e) => {
                        // T11 §4.3: the helper's stack limit, not the run.
                        return last.because(Outcome::Skipped, format!("the command line is too long here: {e}"));
                    }
                    Some(ServiceEvent::Failed(e)) => return last.because(Outcome::Failed, e),
                    None => {
                        return match killed {
                            Some((_, outcome, why)) => last.because(outcome, why),
                            None => last.because(Outcome::Failed, "the helper connection closed before the exit"),
                        };
                    }
                },
                () = tokio::time::sleep_until(kill_by), if killed.is_none() => {
                    let _ = process.signals.send(Signal::Kill).await;
                    killed = Some((tokio::time::Instant::now() + KILL_WAIT, Outcome::Killed, "killed at its wall time"));
                }
                Ok(()) = cancel.changed(), if killed.is_none() => {
                    if *cancel.borrow() {
                        let _ = process.signals.send(Signal::Kill).await;
                        killed = Some((tokio::time::Instant::now() + KILL_WAIT, Outcome::Killed, "killed at shutdown"));
                    }
                }
                () = tokio::time::sleep_until(kill_by), if killed.is_some() => {
                    let (outcome, why) = killed.map_or((Outcome::Killed, ""), |(_, o, why)| (o, why));
                    return last.because(outcome, format!("{why}; the helper reported no exit"));
                }
            }
        }
    }
}

/// The helper's stack limit made `execve` fail (E2BIG).
fn is_e2big(error: &str) -> bool {
    error.contains("E2BIG")
        || error
            .to_ascii_lowercase()
            .contains("argument list too long")
}

/// `write` on a blocking thread, holding `turn` until it is done. The turn
/// goes with the write, not with the future awaiting it: a task aborted
/// while its record is being written (a reload's waiting tasks, T04-11;
/// the runs a shutdown abandons) leaves the write to finish alone, and
/// the next waits for it, so two never write `.state.json.tmp` at once.
///
/// # Errors
/// The blocking task panicked.
pub async fn write_alone<T: Send + 'static>(
    turn: tokio::sync::OwnedMutexGuard<()>,
    write: impl FnOnce() -> T + Send + 'static,
) -> Result<T, tokio::task::JoinError> {
    tokio::task::spawn_blocking(move || {
        let _turn = turn;
        write()
    })
    .await
}

/// What `GET` of a schedule would show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScheduleStatus {
    pub name: String,
    pub enabled: bool,
    /// When it runs next (jitter included); `None` when disabled.
    pub next: Option<DateTime<Utc>>,
    pub running: usize,
    pub last: Option<LastRun>,
}

/// Startup step 14: one waiting task per enabled schedule, each run in
/// its own task.
pub struct Scheduler {
    runner: Runner,
    loaded: Mutex<Loaded>,
    /// `state.json`, shared with `held`.
    journal: Arc<Journal>,
    next: Mutex<BTreeMap<String, DateTime<Utc>>>,
    running: Mutex<BTreeMap<String, usize>>,
    shutdown: watch::Sender<bool>,
    loops: Mutex<tokio::task::JoinSet<()>>,
    runs: Mutex<tokio::task::JoinSet<()>>,
    /// What the runs in progress hold, for the shutdown.
    held: Held,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Scheduler {
    /// Start the enabled schedules of `loaded`. Sessions `state.json`
    /// still notes as held were not given back (a run never outlives
    /// `andromedad`): they are closed first, as a task of their own
    /// ([`Scheduler::reclaim`]).
    #[must_use]
    pub fn start(runner: Runner, loaded: Loaded) -> Arc<Self> {
        let path = state_path(&runner.paths);
        let state = take_state(&path);
        let abandoned: Vec<(SessionId, HeldSession)> = state.held.clone().into_iter().collect();
        let journal = Arc::new(Journal {
            path,
            state: Mutex::new(state),
            writes: Arc::new(tokio::sync::Mutex::new(())),
        });
        let scheduler = Arc::new(Self {
            runner,
            loaded: Mutex::new(Loaded::default()),
            journal: Arc::clone(&journal),
            next: Mutex::new(BTreeMap::new()),
            running: Mutex::new(BTreeMap::new()),
            shutdown: watch::channel(false).0,
            loops: Mutex::new(tokio::task::JoinSet::new()),
            runs: Mutex::new(tokio::task::JoinSet::new()),
            held: Held {
                runs: Mutex::new(BTreeMap::new()),
                journal: Some(journal),
            },
        });
        if !abandoned.is_empty() {
            let me = Arc::clone(&scheduler);
            lock(&scheduler.runs).spawn(async move { me.reclaim(abandoned).await });
        }
        scheduler.install(loaded);
        scheduler
    }

    /// The runs the last `andromedad` left noted as holding a session: a
    /// shutdown whose limit ran out while it gave them back, a crash, or a
    /// close that failed. None can still run (its process went with the
    /// helper's connection, its token with step 10's revocation), so each
    /// session is closed now rather than left open until its envelope
    /// expires, and the run recorded as what is known (#438 review): one
    /// this start closed was abandoned (`killed`); one found closed or gone
    /// had ended before, its record lost (`unknown`, with the session's own
    /// close message); one that still cannot be closed stays noted for the
    /// next start (`unknown`).
    async fn reclaim(&self, abandoned: Vec<(SessionId, HeldSession)>) {
        tracing::warn!(
            runs = abandoned.len(),
            "scheduled runs the last andromedad did not give back: closing their sessions"
        );
        for (session, run) in abandoned {
            let message = format!(
                "scheduled run of {}: abandoned when andromedad last stopped",
                run.schedule
            );
            let closed = self.runner.close_run(session, message).await;
            let (outcome, detail) = match &closed {
                Closed::Now => (
                    Outcome::Killed,
                    "abandoned when andromedad last stopped: its session was closed at this start"
                        .to_owned(),
                ),
                Closed::Already(said) => (
                    Outcome::Unknown,
                    format!(
                        "its session was closed before andromedad last stopped, but how the run \
                         ended never reached state.json: recorded at this start{}",
                        said.as_ref()
                            .map_or_else(String::new, |m| format!(" (the session says: {m})"))
                    ),
                ),
                Closed::Gone => (
                    Outcome::Unknown,
                    "its session is gone, and how the run ended never reached state.json: \
                     recorded at this start"
                        .to_owned(),
                ),
                Closed::Failed(error) => (
                    Outcome::Unknown,
                    format!(
                        "its session could not be closed at this start ({error}): it stays noted, \
                         and the next start tries again"
                    ),
                ),
            };
            let mut last = LastRun::new(run.due, run.at, outcome).because(outcome, detail);
            last.session = Some(session);
            self.record_with(&run.schedule, last, closed.given_back())
                .await;
        }
    }

    /// The waiting tasks of `loaded`'s enabled schedules, which is what
    /// the scheduler runs from now on.
    fn install(self: &Arc<Self>, loaded: Loaded) {
        let mut loops = lock(&self.loops);
        for m in loaded.schedules.iter().filter(|m| m.enabled) {
            let me = Arc::clone(self);
            let m = m.clone();
            loops.spawn(async move { me.wait_and_run(m).await });
        }
        let names: Vec<String> = loaded
            .schedules
            .iter()
            .map(|m| m.name.to_string())
            .collect();
        lock(&self.next).retain(|name, _| names.contains(name));
        *lock(&self.loaded) = loaded;
    }

    /// After a generation is activated (T04-11, T08 §4.8 step 8): run
    /// `loaded`, the new generation's schedules, from now on. Each waits
    /// from now for its next time, as at a start: nothing is made up, and
    /// a due time already run (`state.json`) does not run again. Runs in
    /// progress finish on the manifest they started with; while one runs,
    /// `skip_if_running` holds for its name in the new set too.
    ///
    /// # Errors
    /// The scheduler has stopped, or a manifest of `loaded` is refused:
    /// then the schedules in force stay (the change is not verified, and
    /// rolled back).
    pub async fn reload(self: &Arc<Self>, loaded: Loaded) -> Result<(), String> {
        if *self.shutdown.borrow() {
            return Err("the scheduler has stopped".into());
        }
        if !loaded.refused.is_empty() {
            let refused: Vec<String> = loaded.refused.iter().map(|(_, why)| why.clone()).collect();
            return Err(format!("refused: {}", refused.join("; ")));
        }
        // The waiting tasks only wait (a run is a task of its own), so
        // they are aborted where they wait.
        let mut old = std::mem::take(&mut *lock(&self.loops));
        old.shutdown().await;
        self.install(loaded);
        Ok(())
    }

    /// The manifests refused at load, with why.
    #[must_use]
    pub fn refused(&self) -> Vec<(String, String)> {
        lock(&self.loaded).refused.clone()
    }

    /// Every schedule loaded, by name.
    #[must_use]
    pub fn status(&self) -> Vec<ScheduleStatus> {
        let loaded = lock(&self.loaded);
        let state = lock(&self.journal.state);
        let next = lock(&self.next);
        let running = lock(&self.running);
        loaded
            .schedules
            .iter()
            .map(|m| {
                let name = m.name.to_string();
                ScheduleStatus {
                    enabled: m.enabled,
                    next: next.get(&name).copied().filter(|_| m.enabled),
                    running: running.get(&name).copied().unwrap_or(0),
                    last: state.schedules.get(&name).cloned(),
                    name,
                }
            })
            .collect()
    }

    /// Shutdown (T04 §4.3), within `limit`: no new run; runs in progress
    /// are killed, their tokens revoked and sessions closed. Runs that have
    /// not ended when only [`ABANDON_WAIT`] (at most half of `limit`) is
    /// left are abandoned: what they hold is given back here (tokens
    /// revoked, sessions closed, recorded `killed`) in the time left, and
    /// the helper kills what they spawned when `andromedad` disconnects.
    pub async fn stop(&self, limit: Duration) {
        let deadline = tokio::time::Instant::now() + limit;
        let reserve = ABANDON_WAIT.min(limit / 2);
        self.shutdown.send_replace(true);
        // The loops first, so every run one of them started is in `runs`.
        let mut loops = std::mem::take(&mut *lock(&self.loops));
        let looped = async { while loops.join_next().await.is_some() {} };
        if tokio::time::timeout_at(deadline - reserve, looped)
            .await
            .is_err()
        {
            loops.abort_all();
            while loops.join_next().await.is_some() {}
        }
        let mut runs = std::mem::take(&mut *lock(&self.runs));
        let all = async { while runs.join_next().await.is_some() {} };
        if tokio::time::timeout_at(deadline - reserve, all)
            .await
            .is_ok()
        {
            return;
        }
        runs.abort_all();
        let aborted = async { while runs.join_next().await.is_some() {} };
        let given_back = async {
            aborted.await;
            self.give_back().await;
        };
        if tokio::time::timeout_at(deadline, given_back).await.is_err() {
            tracing::error!(
                "abandoned scheduled runs could not all be given back in time: the next start \
                 closes the sessions state.json still notes, and step 10 revokes their tokens"
            );
        }
    }

    /// What the runs abandoned at shutdown hold: every token revoked first,
    /// then each session closed and the run recorded.
    async fn give_back(&self) {
        let left = self.held.take();
        if left.is_empty() {
            return;
        }
        tracing::warn!(
            runs = left.len(),
            "scheduled runs did not end in time; revoking their tokens and closing their sessions"
        );
        for token in left.values().filter_map(|run| run.token) {
            if let Err(error) = self.runner.runs.end_run(token).await {
                tracing::warn!(%error, %token, "an abandoned run's token could not be revoked");
            }
        }
        for (session, run) in left {
            let message = format!("scheduled run of {}: abandoned at shutdown", run.schedule);
            let closed = self.runner.close_run(session, message).await;
            let detail = match &closed {
                Closed::Failed(error) => format!(
                    "abandoned at shutdown: it had not ended in time; its session could not be \
                     closed ({error}): the next start closes it"
                ),
                _ => "abandoned at shutdown: it had not ended in time".to_owned(),
            };
            let mut last =
                LastRun::new(run.due, run.at, Outcome::Killed).because(Outcome::Killed, detail);
            last.session = Some(session);
            self.record_with(&run.schedule, last, closed.given_back())
                .await;
        }
    }

    /// Record a run that holds no session now.
    async fn record(&self, name: &str, last: LastRun) {
        self.record_with(name, last, true).await;
    }

    /// Record a run; its session's note goes with the same write when it
    /// was `given_back`, and stays (for the next start) when it was not.
    async fn record_with(&self, name: &str, last: LastRun, given_back: bool) {
        match last.outcome {
            Outcome::Ran => {
                tracing::info!(schedule = name, code = ?last.exit_code, "scheduled run ended");
            }
            _ => {
                tracing::warn!(schedule = name, outcome = ?last.outcome, detail = ?last.detail, "scheduled run");
            }
        }
        let written = self
            .journal
            .update(|state| {
                if let Some(session) = last.session.filter(|_| given_back) {
                    state.held.remove(&session);
                }
                state.schedules.insert(name.to_owned(), last);
            })
            .await;
        if let Err(error) = written {
            tracing::warn!(%error, "a scheduled run's record");
        }
    }

    /// Waits for `at` on the clock, looking again at least every
    /// [`CLOCK_STEP`]. `seen` is what the last look found: one that finds
    /// the clock earlier than that ends the wait, for the caller to work
    /// out again what comes next.
    async fn wait_until(
        &self,
        at: DateTime<Utc>,
        seen: &mut DateTime<Utc>,
        shutdown: &mut watch::Receiver<bool>,
    ) -> Woke {
        loop {
            if *shutdown.borrow() {
                return Woke::Shutdown;
            }
            let now = self.runner.clock.now();
            let before = std::mem::replace(seen, now);
            if now >= at {
                return Woke::Due;
            }
            if now < before {
                return Woke::ClockSetBack;
            }
            let step = (at - now).min(CLOCK_STEP);
            tokio::select! {
                () = self.runner.clock.sleep_until(now + step) => {}
                _ = shutdown.changed() => {}
            }
        }
    }

    async fn wait_and_run(self: Arc<Self>, m: ScheduleManifest) {
        let name = m.name.to_string();
        let mut shutdown = self.shutdown.subscribe();
        // Never a time already past: a start makes nothing up.
        let mut after = self.runner.clock.now();
        let mut seen = after;
        // The last due time run from here. Its record is written once the
        // run has ended, which is too late for a clock set back meanwhile.
        let mut started = None;
        loop {
            let Some(due) = m.next_after(after) else {
                tracing::warn!(schedule = %name, "the schedule never runs again");
                lock(&self.next).remove(&name);
                return;
            };
            let delay = i64::try_from(jitter(&name, due, m.jitter_seconds)).unwrap_or(0);
            let at = due + TimeDelta::seconds(delay);
            lock(&self.next).insert(name.clone(), at);
            match self.wait_until(at, &mut seen, &mut shutdown).await {
                Woke::Due => {}
                Woke::Shutdown => return,
                Woke::ClockSetBack => {
                    // A clock that was ahead (by years, on a board without
                    // a battery) and was then corrected: `due` would be as
                    // far away. Only an earlier time replaces it, so a small
                    // step back does not drop one waiting out its jitter.
                    if m.next_after(seen).is_some_and(|earlier| earlier < due) {
                        tracing::warn!(schedule = %name, clock = %seen, instead_of = %due, "the clock was set back: the next run is worked out again");
                        after = seen;
                    }
                    continue;
                }
            }
            after = due;
            let now = self.runner.clock.now();
            if now - at > MISSED_AFTER {
                self.record(
                    &name,
                    LastRun::new(due, now, Outcome::Missed).because(
                        Outcome::Missed,
                        "the scheduler could not wake in time; not made up",
                    ),
                )
                .await;
                after = now;
                continue;
            }
            // Only the latest due time is kept: this one has run (a clock
            // that went back, or a restart, within one interval).
            let ran = started == Some(due)
                || lock(&self.journal.state)
                    .schedules
                    .get(&name)
                    .is_some_and(|last| last.due == due);
            if ran {
                continue;
            }
            let busy = lock(&self.running).get(&name).copied().unwrap_or(0) > 0;
            if busy && m.skip_if_running {
                self.record(
                    &name,
                    LastRun::new(due, now, Outcome::Skipped)
                        .because(Outcome::Skipped, "its previous run is still running"),
                )
                .await;
                continue;
            }
            started = Some(due);
            *lock(&self.running).entry(name.clone()).or_default() += 1;
            let me = Arc::clone(&self);
            let manifest = m.clone();
            // The run checks this before it spawns, so a shutdown that came
            // before this subscription is not missed.
            let cancel = self.shutdown.subscribe();
            let key = name.clone();
            let mut runs = lock(&self.runs);
            // Finished runs are reaped here, not kept until shutdown.
            while let Some(done) = runs.try_join_next() {
                if let Err(error) = done
                    && error.is_panic()
                {
                    tracing::error!(%error, "a scheduled run panicked");
                }
            }
            runs.spawn(async move {
                let (last, given_back) = me.runner.run_held(&manifest, due, cancel, &me.held).await;
                // Ended, token revoked and session closed (or noted for the
                // next start): no longer running, before the state file is
                // written.
                if let Some(n) = lock(&me.running).get_mut(&key) {
                    *n = n.saturating_sub(1);
                }
                me.record_with(&key, last, given_back).await;
            });
        }
    }
}
