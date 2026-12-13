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
//! - skipped during an emergency stop, while LISA is not born
//!   (`schedule::born`), or while its previous run still runs and
//!   `skip_if_running` is set; a run due while the scheduler could not
//!   wake (the machine slept, the clock jumped) is missed, never made up;
//! - a `Heartbeat` session created for the harness, tainted
//!   `unknown: taint-untracked:<surface>` (T11 §4.3, §4.10);
//! - a `heartbeat` gateway token bound to it, with the manifest's
//!   `[budget]`, expiring a little after the run's wall time
//!   ([`RunEnvSource::for_run`]);
//! - LISA's command line spawned through the helper as `harness`
//!   (`kind = exec`, so the helper's own backstop applies too), its output
//!   to `logs/schedule-<name>.log`, killed (process group) at the wall
//!   time: the smaller of the session's and the manifest's `wall_seconds`;
//! - then, whatever happened, the token revoked and the session closed.
//!
//! The last run of each schedule is kept in `kernel/scheduler/state.json`,
//! so a restart does not run one due time twice. Schedules are read at
//! the start, and again after a generation is activated
//! ([`Scheduler::reload`], T04-11).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use andromeda_core::{Budget, NetworkNeed, Paths, Principal, SessionId, TaintKind};
use andromeda_executor::proto::{Signal, SpawnId, SpawnKind};
use andromeda_harness::{ScheduleAction, ScheduleManifest};
use andromeda_lisa::schedule::{self, Action};
use andromeda_runtime::sessions::{CreateSession, SessionService, SessionView, TaintInput};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::sync::watch;

use crate::gateway::{RunEnv, RunEnvSource};
use crate::supervisor::{BasicRequests, BoxFut, Launch, LogFile, ServiceEvent};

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
    /// Killed at its wall time, or at shutdown.
    Killed,
    /// Not started, for the reason in `detail`.
    Skipped,
    /// Could not be run, for the reason in `detail`.
    Failed,
    /// Its time passed while the scheduler could not wake.
    Missed,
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
}

/// Where the state is kept.
#[must_use]
pub fn state_path(paths: &Paths) -> PathBuf {
    paths.kernel_dir().join("scheduler").join("state.json")
}

/// The state as kept; none, or one that cannot be read, is an empty one
/// (logged): it only says what ran last.
#[must_use]
pub fn load_state(path: &Path) -> State {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            tracing::warn!(%error, path = %path.display(), "the scheduler's state is unreadable; starting afresh");
            State::default()
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::default(),
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "the scheduler's state cannot be read; starting afresh");
            State::default()
        }
    }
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
    /// The request each run starts from: `lisa`'s (T06 §4.3.4).
    pub basic: BasicRequests,
    pub logs_dir: PathBuf,
    pub log_max_bytes: u64,
    pub log_keep: usize,
    pub clock: Arc<dyn Clock>,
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
        let last = LastRun::new(due, self.clock.now(), Outcome::Skipped);
        if self.stopped.load(Ordering::SeqCst) {
            return last.because(Outcome::Skipped, "an emergency stop is in force");
        }
        match schedule::born(&self.paths) {
            Ok(true) => {}
            Ok(false) => return last.because(Outcome::Skipped, "LISA has not been born yet"),
            Err(e) => {
                return last.because(
                    Outcome::Skipped,
                    format!("cannot tell whether LISA has been born: {e}"),
                );
            }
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
                return last.because(Outcome::Failed, "the new session is corrupt");
            }
            Err(e) => {
                return last.because(
                    Outcome::Failed,
                    format!("the session could not be created: {e}"),
                );
            }
        };
        let session = view.id;
        let mut last = self
            .in_session(m, &act, session, &view.budget, last, cancel)
            .await;
        last.session = Some(session);
        let message = format!("scheduled run of {}: {:?}", m.name, last.outcome);
        if let Err(error) = self
            .sessions
            .close(Principal::Kernel, session, Some(message), self.clock.now())
            .await
        {
            tracing::warn!(%error, %session, "a scheduled run's session could not be closed");
        }
        last
    }

    async fn in_session(
        &self,
        m: &ScheduleManifest,
        act: &Action<'_>,
        session: SessionId,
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
        let last = self
            .spawn_and_wait(m, act, session, &env, wall, last, cancel)
            .await;
        if let Err(error) = self.runs.end_run(env.token).await {
            tracing::warn!(%error, token = %env.token, "a scheduled run's token could not be revoked");
        }
        last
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
        let request = (|| {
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
            Ok::<_, String>(request)
        })();
        let request = match request {
            Ok(request) => request,
            Err(e) => return last.because(Outcome::Failed, e),
        };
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
        let mut killed: Option<(tokio::time::Instant, &'static str)> = None;
        loop {
            let kill_by = killed.map_or(deadline, |(by, _)| by);
            tokio::select! {
                event = process.events.recv() => match event {
                    Some(ServiceEvent::Started { .. }) => {}
                    Some(ServiceEvent::Output { bytes, .. }) => log.write(&bytes),
                    Some(ServiceEvent::Exited(exit)) => {
                        last.exit_code = exit.code;
                        if let Some((_, why)) = killed {
                            return last.because(Outcome::Killed, why);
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
                        let why = killed.map_or("the helper connection closed before the exit", |(_, why)| why);
                        let outcome = if killed.is_some() { Outcome::Killed } else { Outcome::Failed };
                        return last.because(outcome, why);
                    }
                },
                () = tokio::time::sleep_until(kill_by), if killed.is_none() => {
                    let _ = process.signals.send(Signal::Kill).await;
                    killed = Some((tokio::time::Instant::now() + KILL_WAIT, "killed at its wall time"));
                }
                Ok(()) = cancel.changed(), if killed.is_none() => {
                    if *cancel.borrow() {
                        let _ = process.signals.send(Signal::Kill).await;
                        killed = Some((tokio::time::Instant::now() + KILL_WAIT, "killed at shutdown"));
                    }
                }
                () = tokio::time::sleep_until(kill_by), if killed.is_some() => {
                    let why = killed.map_or("", |(_, why)| why);
                    return last.because(Outcome::Killed, format!("{why}; the helper reported no exit"));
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
    state_path: PathBuf,
    state: Mutex<State>,
    next: Mutex<BTreeMap<String, DateTime<Utc>>>,
    running: Mutex<BTreeMap<String, usize>>,
    shutdown: watch::Sender<bool>,
    loops: Mutex<tokio::task::JoinSet<()>>,
    runs: Mutex<tokio::task::JoinSet<()>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Scheduler {
    /// Start the enabled schedules of `loaded`.
    #[must_use]
    pub fn start(runner: Runner, loaded: Loaded) -> Arc<Self> {
        let state_path = state_path(&runner.paths);
        let state = load_state(&state_path);
        let scheduler = Arc::new(Self {
            runner,
            loaded: Mutex::new(Loaded::default()),
            state_path,
            state: Mutex::new(state),
            next: Mutex::new(BTreeMap::new()),
            running: Mutex::new(BTreeMap::new()),
            shutdown: watch::channel(false).0,
            loops: Mutex::new(tokio::task::JoinSet::new()),
            runs: Mutex::new(tokio::task::JoinSet::new()),
        });
        scheduler.install(loaded);
        scheduler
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
        let state = lock(&self.state);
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

    /// Shutdown (T04 §4.3): no new run; runs in progress are killed, their
    /// tokens revoked and sessions closed, within [`KILL_WAIT`] and a
    /// little more.
    pub async fn stop(&self) {
        self.shutdown.send_replace(true);
        let mut loops = std::mem::take(&mut *lock(&self.loops));
        while loops.join_next().await.is_some() {}
        let mut runs = std::mem::take(&mut *lock(&self.runs));
        let all = async { while runs.join_next().await.is_some() {} };
        if tokio::time::timeout(KILL_WAIT + Duration::from_secs(5), all)
            .await
            .is_err()
        {
            tracing::warn!("scheduled runs did not end in time; abandoning them");
        }
    }

    fn record(&self, name: &str, last: LastRun) {
        match last.outcome {
            Outcome::Ran => {
                tracing::info!(schedule = name, code = ?last.exit_code, "scheduled run ended");
            }
            _ => {
                tracing::warn!(schedule = name, outcome = ?last.outcome, detail = ?last.detail, "scheduled run");
            }
        }
        let mut state = lock(&self.state);
        state.schedules.insert(name.to_owned(), last);
        if let Err(error) = save_state(&self.state_path, &state) {
            tracing::warn!(%error, "the scheduler's state could not be written");
        }
    }

    /// Waits for `at` on the clock, looking again at least every
    /// [`CLOCK_STEP`]; `false` at shutdown.
    async fn wait_until(&self, at: DateTime<Utc>, shutdown: &mut watch::Receiver<bool>) -> bool {
        loop {
            if *shutdown.borrow() {
                return false;
            }
            let now = self.runner.clock.now();
            if now >= at {
                return true;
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
        loop {
            let Some(due) = m.next_after(after) else {
                tracing::warn!(schedule = %name, "the schedule never runs again");
                lock(&self.next).remove(&name);
                return;
            };
            let delay = i64::try_from(jitter(&name, due, m.jitter_seconds)).unwrap_or(0);
            let at = due + TimeDelta::seconds(delay);
            lock(&self.next).insert(name.clone(), at);
            if !self.wait_until(at, &mut shutdown).await {
                return;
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
                );
                after = now;
                continue;
            }
            let ran = lock(&self.state)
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
                );
                continue;
            }
            *lock(&self.running).entry(name.clone()).or_default() += 1;
            let me = Arc::clone(&self);
            let manifest = m.clone();
            let cancel = self.shutdown.subscribe();
            let key = name.clone();
            lock(&self.runs).spawn(async move {
                let last = me.runner.run_once(&manifest, due, cancel).await;
                me.record(&key, last);
                if let Some(n) = lock(&me.running).get_mut(&key) {
                    *n = n.saturating_sub(1);
                }
            });
        }
    }
}
