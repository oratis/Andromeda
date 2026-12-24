//! The process supervisor (T04 §4.6, T04-6).
//!
//! `andromedad` never forks a service: it asks the privileged helper for
//! a spawn (T06) and keeps only the state machine. One task per service
//! runs it:
//!
//! ```text
//! Stopped ──start──► Starting ──ready──► Ready
//!                      │  ▲                │
//!                  timeout/exit           exit
//!                      ▼  │                ▼
//!                    Backoff ◄────────── Exited
//!                      │
//!          restart limit reached in the window
//!                      ▼
//!                    Failed ──operator restart──► Starting
//!
//! any state ──stop──► Stopping ──► Stopped
//! ```
//!
//! The helper, the request each spawn sends and the audit log are traits,
//! so the machine is tested without a helper, and the boot sequence (T04-4
//! step 13) supplies the posture-aware request builder.

use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::Duration;

use andromeda_core::{NetworkNeed, Paths, Principal};
use andromeda_executor::proto::{
    Account, OnDisconnect, ProfileName, Requirements, Signal, SignalTarget, SpawnId, SpawnKind,
    SpawnLimits, SpawnRequest, StdioMode, StdioPlan,
};
use andromeda_executor::spawner::{ProcessControl, ProcessEvent, SpawnerClient};
use andromeda_harness::{
    ManifestError, ReadyKind, ReadySpec, RestartPolicy, ServiceAccount, ServiceManifest,
    ServiceSource, StopSignal, start_order,
};
use andromeda_runtime::{AuditEvent, AuditLog, Durability};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::config;

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Ready this long, the backoff starts again from its first step.
pub const READY_RESET: Duration = Duration::from_secs(60);

/// How long to wait for the exit after `KILL`.
pub const KILL_WAIT: Duration = Duration::from_secs(5);

/// Service logs rotate at this size, keeping this many old files (T04 §4.6).
pub const LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;
pub const LOG_KEEP: usize = 5;

/// `[supervisor]` of the deployment configuration, as durations.
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    pub backoff: Vec<Duration>,
    pub crash_window: Duration,
    pub crash_max: u32,
    pub ready_reset: Duration,
    /// `stop_grace_seconds`: what a built-in service (`lisa`) has between
    /// its stop signal and `KILL`. A generation's service has its own
    /// manifest's `[stop] grace_seconds`.
    pub stop_grace: Duration,
    pub kill_wait: Duration,
    pub log_max_bytes: u64,
    pub log_keep: usize,
    /// A file probe must lie under one of these roots (default `/run` and
    /// `/tmp`), and is resolved from `/` without following any symbolic
    /// link (T04 §4.6).
    pub probe_roots: Vec<PathBuf>,
    /// ... and under none of these: the probe runs as the kernel account,
    /// and its result (in the status a viewer reads) would tell whether a
    /// path there exists. The default covers `/proc`, `/sys`, `/dev`, the
    /// state volume, the deployment configuration, the workspace and the
    /// runtime directory ([`default_probe_forbidden`]).
    pub probe_forbidden: Vec<PathBuf>,
}

/// The roots file probes may use by default.
#[must_use]
pub fn default_probe_roots() -> Vec<PathBuf> {
    vec![PathBuf::from("/run"), PathBuf::from("/tmp")]
}

/// The roots file probes may never look into, for this installation.
#[must_use]
pub fn default_probe_forbidden(paths: &Paths) -> Vec<PathBuf> {
    vec![
        PathBuf::from("/proc"),
        PathBuf::from("/sys"),
        PathBuf::from("/dev"),
        paths.home().to_owned(),
        paths.config_dir().to_owned(),
        paths.workspace(),
        paths.runtime_dir().to_owned(),
    ]
    .into_iter()
    // Under `/run` too, and only the helper or the desktop's (re-review NOTE).
    .chain(paths.spawner_private_dir().map(Path::to_owned))
    .chain(paths.desktop_runtime_dir())
    .collect()
}

impl SupervisorConfig {
    #[must_use]
    pub fn from_config(c: &config::Supervisor, paths: &Paths) -> Self {
        Self {
            backoff: c
                .restart_backoff_ms
                .iter()
                .map(|ms| Duration::from_millis(*ms))
                .collect(),
            crash_window: Duration::from_secs(c.crash_loop_window_seconds),
            crash_max: c.crash_loop_max_restarts,
            ready_reset: READY_RESET,
            stop_grace: Duration::from_secs(c.stop_grace_seconds),
            kill_wait: KILL_WAIT,
            log_max_bytes: LOG_MAX_BYTES,
            log_keep: LOG_KEEP,
            probe_roots: default_probe_roots(),
            probe_forbidden: default_probe_forbidden(paths),
        }
    }

    fn backoff(&self, step: usize) -> Duration {
        self.backoff
            .get(step)
            .or_else(|| self.backoff.last())
            .copied()
            .unwrap_or(Duration::from_secs(1))
    }
}

/// How a service's process ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExitInfo {
    pub code: Option<i32>,
    /// Without the `SIG` prefix.
    pub signal: Option<String>,
    pub oom_kill: bool,
}

/// What the supervisor sees of one spawned process.
#[derive(Debug, Clone)]
pub enum ServiceEvent {
    /// `execve` succeeded.
    Started {
        pid: Option<u32>,
    },
    Output {
        stderr: bool,
        bytes: Vec<u8>,
    },
    Exited(ExitInfo),
    /// The helper refused the spawn, with its error code (`blocked` after
    /// an emergency stop, `too_many_spawns`, `profile_unknown`, …).
    Refused {
        code: String,
        message: String,
    },
    /// A launcher step failed, or the process connection broke.
    Failed(String),
}

/// A spawned process: its events, and the signals to send it.
pub struct ServiceProcess {
    pub events: mpsc::Receiver<ServiceEvent>,
    pub signals: mpsc::Sender<Signal>,
}

/// Spawns service processes (the privileged helper in production). An
/// `Err` means the helper could not be reached at all.
pub trait Launch: Send + Sync + 'static {
    fn spawn(&self, request: SpawnRequest) -> BoxFut<'_, Result<ServiceProcess, String>>;
}

/// What one helper event means for a service.
#[derive(Debug)]
enum Step {
    /// Nothing to report (the PID, the apt channel's events).
    Skip,
    Emit(ServiceEvent),
    /// An event a service connection never carries: the service is
    /// stopped and fails.
    ProtocolError(String),
}

/// The helper's event as the supervisor sees it. Every variant is named:
/// a new one fails to compile here until it has a meaning.
fn translate(event: Option<ProcessEvent>, pid: &mut Option<u32>) -> Step {
    Step::Emit(match event {
        Some(ProcessEvent::Spawned(s)) => {
            *pid = Some(s.pid);
            return Step::Skip;
        }
        Some(ProcessEvent::Started(_)) => ServiceEvent::Started { pid: *pid },
        Some(ProcessEvent::Stdout(bytes)) => ServiceEvent::Output {
            stderr: false,
            bytes,
        },
        Some(ProcessEvent::Stderr(bytes)) => ServiceEvent::Output {
            stderr: true,
            bytes,
        },
        Some(ProcessEvent::Exit(e)) => ServiceEvent::Exited(ExitInfo {
            code: e.exit_code,
            signal: e.signal,
            oom_kill: e.oom_kill,
        }),
        Some(ProcessEvent::SpawnFailed(f)) => {
            ServiceEvent::Failed(format!("{}: {}", f.step, f.message))
        }
        Some(ProcessEvent::Rejected(m)) => ServiceEvent::Refused {
            code: m.code.as_str().to_owned(),
            message: m.message,
        },
        Some(ProcessEvent::Lost(m)) => ServiceEvent::Failed(format!("lost: {m}")),
        // Not for a service: only the apt channel (T06 §4.4.3) sends these.
        Some(ProcessEvent::Attached(_) | ProcessEvent::AptPhase(_) | ProcessEvent::AptDone(_)) => {
            return Step::Skip;
        }
        // A service never asks for a terminal (T06-18): a terminal event on
        // its connection is a protocol error.
        Some(ProcessEvent::Pty(_) | ProcessEvent::PtyWritten(_)) => {
            return Step::ProtocolError(
                "protocol error: the helper sent a terminal event for a service, which never asks for one"
                    .into(),
            );
        }
        None => ServiceEvent::Failed("the helper connection closed".into()),
    })
}

impl Launch for SpawnerClient {
    fn spawn(&self, request: SpawnRequest) -> BoxFut<'_, Result<ServiceProcess, String>> {
        Box::pin(async move {
            let conn = SpawnerClient::spawn(self, request)
                .await
                .map_err(|e| e.to_string())?;
            let (tx, rx) = mpsc::channel(64);
            let (signals, mut signal_rx) = mpsc::channel::<Signal>(4);
            let mut events = conn.events;
            let control = conn.control;
            tokio::spawn(async move {
                let mut pid = None;
                let mut signals_open = true;
                loop {
                    tokio::select! {
                        event = events.recv() => {
                            let out = match translate(event, &mut pid) {
                                Step::Skip => continue,
                                Step::Emit(out) => out,
                                Step::ProtocolError(why) => {
                                    // Still running: it goes before the service fails,
                                    // so a restart never meets the old process.
                                    let _ = control
                                        .send(ProcessControl::Signal(Signal::Kill, SignalTarget::Group))
                                        .await;
                                    ServiceEvent::Failed(why)
                                }
                            };
                            let terminal = matches!(
                                out,
                                ServiceEvent::Exited(_) | ServiceEvent::Failed(_) | ServiceEvent::Refused { .. }
                            );
                            if tx.send(out).await.is_err() || terminal {
                                break;
                            }
                        }
                        signal = signal_rx.recv(), if signals_open => match signal {
                            Some(s) => {
                                let _ = control.send(ProcessControl::Signal(s, SignalTarget::Group)).await;
                            }
                            None => signals_open = false,
                        }
                    }
                }
            });
            Ok(ServiceProcess {
                events: rx,
                signals,
            })
        })
    }
}

/// Where `service.*` audit records go (the T03 audit log in production).
/// A record that cannot be written stops the service: rather unavailable
/// than unaudited (T04 §4.12).
pub trait ServiceAudit: Send + Sync + 'static {
    fn record(
        &self,
        kind: &'static str,
        service: &str,
        data: Value,
    ) -> BoxFut<'_, Result<(), String>>;
}

impl ServiceAudit for AuditLog {
    fn record(
        &self,
        kind: &'static str,
        service: &str,
        data: Value,
    ) -> BoxFut<'_, Result<(), String>> {
        let summary = format!("{kind} {service}");
        Box::pin(async move {
            let mut event = AuditEvent::new(kind, Principal::Kernel, summary);
            event.data = data;
            self.append(event, Durability::Batched, Utc::now())
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }
}

/// Why a spawn request could not be built for one attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestError {
    /// Something the request needs is not there yet (the model gateway for
    /// LISA's environment): retried at the longest backoff, not counted as
    /// a crash, like an unreachable helper.
    Unavailable(String),
    /// The request would be wrong (an environment T11 refuses): a failed
    /// attempt, counted toward the crash loop.
    Refused(String),
    /// It cannot succeed as things are installed (T11 §4.2.4 P1: not the
    /// locked LISA or Node): `failed` at once with the reason, no retries,
    /// until an operator restarts it. Not a crash loop, so not safe mode.
    Fatal(String),
}

/// Builds the spawn request for each start of a service (the boot sequence
/// supplies one that knows the posture and LISA's environment, T11, which
/// is new for every start).
pub trait ServiceRequests: Send + Sync + 'static {
    /// # Errors
    /// The request cannot be built for this attempt.
    fn request(
        &self,
        service: &ServiceManifest,
        spawn_id: SpawnId,
    ) -> BoxFut<'_, Result<SpawnRequest, RequestError>>;

    /// An attempt of `service` ended, however (exited, stopped, failed, or
    /// never spawned after its request was built): what the request issued
    /// for it can go (T11 §4.2.2: LISA's gateway token is revoked when LISA
    /// stops). Best effort, and called when nothing was issued too.
    fn ended(&self, _service: &ServiceManifest) -> BoxFut<'_, ()> {
        Box::pin(async {})
    }

    /// Whether an emergency stop is in force now (T04 §4.9): an attempt
    /// that ends meanwhile is the stop's doing, not a crash. Its
    /// `kill_all{tool}` comes before the services are stopped, and it
    /// reaches the generation's tool services too (#320 re-review).
    fn stopping(&self) -> bool {
        false
    }
}

/// Why step 13 registers a service without starting it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parked {
    /// Safe mode holds it (F07 §3.3): listed `failed`, started only by an
    /// operator's restart.
    Held,
    /// An emergency stop is in force (T04 §4.9): listed `stopped`, started
    /// by the resume.
    Stopped,
}

/// [`ServiceStatus::detail`] of a service safe mode holds.
pub const HELD_DETAIL: &str = "held by safe mode: an operator's restart starts it";
/// How [`ServiceStatus::detail`] begins while a service waits for one it
/// comes `after` (its state is `stopped` meanwhile).
pub const WAITING_PREFIX: &str = "waiting for ";
/// [`ServiceStatus::detail`] of a service parked by an emergency stop, or
/// one whose attempt ended while a stop was in force.
pub const STOPPED_DETAIL: &str = "an emergency stop is in force";
/// How [`ServiceStatus::detail`] begins for a service the helper would not
/// spawn because a `kill_all` blocked its account.
pub const BLOCKED_PREFIX: &str = "blocked by an emergency stop: ";

/// Whether a service is parked by an emergency stop: with
/// [`STOPPED_DETAIL`], or because the helper refused its start while the
/// stop's block was on ([`BLOCKED_PREFIX`]).
#[must_use]
pub fn parked_by_stop(state: ServiceState, detail: Option<&str>) -> bool {
    state == ServiceState::Stopped
        && detail.is_some_and(|d| d == STOPPED_DETAIL || d.starts_with(BLOCKED_PREFIX))
}

/// Whether an emergency stop's resume starts `status`'s service again: it
/// runs or would run. Not when it failed; when stopped, only if it waits
/// for a service it comes after (#314 re-review), or an emergency stop
/// ended or blocked it (#320 re-review).
#[must_use]
pub fn resumable(status: &ServiceStatus) -> bool {
    match status.state {
        ServiceState::Failed => false,
        ServiceState::Stopped => {
            let detail = status.detail.as_deref();
            parked_by_stop(status.state, detail)
                || detail.is_some_and(|d| d.starts_with(WAITING_PREFIX))
        }
        _ => true,
    }
}

/// The plain request of T06 §4.3.4 for a service: `kind = service`,
/// `label = service:<name>`, the manifest's program, arguments, directory
/// and variables plus `PATH`, both output streams piped to its log.
///
/// `on_disconnect` is `kill` until the supervisor re-attaches to services
/// after a restart of `andromedad` (T04-6 part 2); with `detach` and no
/// re-attach, every restart would leave a second copy running.
#[derive(Debug, Clone)]
pub struct BasicRequests {
    pub path: String,
    pub network: NetworkNeed,
    pub require: Requirements,
}

/// The helper's ceiling on `wall_seconds`; a service is not timed out.
const SERVICE_WALL_SECONDS: u32 = 14_400;

impl ServiceRequests for BasicRequests {
    fn request(
        &self,
        service: &ServiceManifest,
        spawn_id: SpawnId,
    ) -> BoxFut<'_, Result<SpawnRequest, RequestError>> {
        let request = self.plain(service, spawn_id);
        Box::pin(async move { Ok(request) })
    }
}

impl BasicRequests {
    /// The request T06 §4.3.4 describes for `service`.
    #[must_use]
    pub fn plain(&self, service: &ServiceManifest, spawn_id: SpawnId) -> SpawnRequest {
        let (account, default_profile) = match service.account {
            ServiceAccount::Harness => (Account::Harness, "service-lisa"),
            ServiceAccount::Tool => (Account::Tool, "desktop"),
        };
        let profile = service.profile.as_deref().unwrap_or(default_profile);
        let mut env = service.env.clone();
        env.insert("PATH".into(), self.path.clone());
        SpawnRequest {
            spawn_id,
            kind: SpawnKind::Service,
            account,
            // Checked when the manifest was parsed.
            profile: ProfileName::new(profile)
                .unwrap_or_else(|_| unreachable!("profile names are checked with the manifest")),
            program: service.argv[0].clone(),
            args: service.argv[1..].to_vec(),
            env,
            cwd: service.cwd.clone(),
            write_roots: vec![],
            hidden_paths: vec![],
            network: self.network,
            limits: SpawnLimits {
                wall_seconds: SERVICE_WALL_SECONDS,
                cpu_seconds: None,
                memory_bytes: None,
                max_processes: None,
            },
            stdio: StdioPlan {
                stdin: StdioMode::Null,
                stdout: StdioMode::Pipe,
                stderr: StdioMode::Pipe,
            },
            on_disconnect: OnDisconnect::Kill,
            require: self.require,
            label: format!("service:{}", service.name),
        }
    }
}

/// A state of T04 §4.6's machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Stopped,
    Starting,
    Ready,
    Exited,
    Backoff,
    Failed,
    Stopping,
}

/// The last exit, for `GET /v2/services` (F06 §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LastExit {
    pub at: DateTime<Utc>,
    pub code: Option<i32>,
    pub signal: Option<String>,
}

/// A critical service that reached `Failed` (F07 §3.3): what safe mode
/// records in its marker (F07 §5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriticalFailure {
    pub service: String,
    /// Restarts counted in the crash window.
    pub restarts: usize,
    pub window_seconds: u64,
    /// The last run's exit code or signal, when it started and the helper
    /// reported its end.
    pub last_exit: Option<(Option<i32>, Option<String>)>,
    /// Why the last attempt failed.
    pub reason: String,
}

/// Safe mode's step 1 (F07 §4.3, T04-12): a critical service that reaches
/// `Failed` runs it in its own task, before its failing `service.exited`
/// (`safe_mode: true`) is audited. So the marker exists before the record
/// that says so, and the failure is never lost to a channel that is full
/// or not yet listened to (#311 review minor 4). `safe_mode::Entry` in
/// production.
pub trait OnCritical: Send + Sync + 'static {
    /// Record `failure`; errors are the implementation's to log.
    fn failed(&self, failure: CriticalFailure) -> BoxFut<'_, ()>;
}

/// One service as `GET /v2/services` shows it (the fields F06 §3.3 has
/// that the supervisor knows; CPU and memory come with the cgroup reader).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceStatus {
    pub name: String,
    pub account: &'static str,
    pub source: &'static str,
    pub critical: bool,
    pub state: ServiceState,
    pub pid: Option<u32>,
    pub started_at: Option<DateTime<Utc>>,
    pub ready_at: Option<DateTime<Utc>>,
    pub restarts_in_window: usize,
    pub window_seconds: u64,
    pub next_restart_in_ms: Option<u64>,
    pub last_exit: Option<LastExit>,
    /// Why a service is stopped or failed, when that is not obvious.
    pub detail: Option<String>,
    pub log: String,
}

/// [`ServiceStatus::detail`] of a service that exited 0 and is not
/// restarted: before it was ready, "this form does not apply here" (T04
/// §4.6).
pub const EXITED_ZERO: &str = "exited 0";

/// The `service.restarted` reason of a restart a reload makes (T04-11).
pub const RELOADED: &str = "generation_activated";

enum Command {
    /// Start it again now; the reason goes in `service.restarted`. `done`,
    /// when given, is told once the run in progress has ended and the next
    /// attempt is under way: from then on the status is the new run's.
    Restart(&'static str, Option<oneshot::Sender<()>>),
    /// Run this manifest from now on (a reload, T04-11): the run in
    /// progress stops as the old manifest says, and the new one starts
    /// with a fresh crash window. `done` as for `Restart`, with `false`
    /// when the service stays parked ([`Installed::Parked`]).
    Replace(Box<ServiceManifest>, oneshot::Sender<bool>),
    Stop(oneshot::Sender<()>),
    /// A parked service safe mode holds now: listed `failed` with
    /// [`HELD_DETAIL`] (the resume, #314 re-review). Nothing for one that
    /// runs.
    Hold,
}

/// One supervised service: how to reach its task, and its state.
struct Member {
    commands: mpsc::Sender<Command>,
    state: watch::Receiver<ServiceState>,
}

/// The services the supervisor knows. A reload (T04-11) changes them
/// while it runs.
struct Members {
    /// Every service of the set, of this deployment's profile or not:
    /// `start_order` is checked over the whole set, and a service that
    /// comes after one of another profile does not wait for it.
    specs: BTreeMap<String, ServiceManifest>,
    /// The supervised ones (this profile's).
    running: BTreeMap<String, Member>,
    /// The supervised ones, in start order.
    order: Vec<String>,
}

impl Members {
    /// `order` again, after a service came or went.
    fn reorder(&mut self) {
        let running: Vec<ServiceManifest> = self
            .running
            .keys()
            .filter_map(|n| self.specs.get(n).cloned())
            .collect();
        self.order = start_order(&services_without_absent_deps(&running)).map_or_else(
            |_| self.running.keys().cloned().collect(),
            |order| order.iter().map(|n| n.as_str().to_owned()).collect(),
        );
    }
}

struct Shared {
    status: StdMutex<BTreeMap<String, ServiceStatus>>,
    /// Each service's counted restarts, so `restarts_in_window` is counted
    /// against the window when read, not only at the next failure.
    windows: StdMutex<BTreeMap<String, Vec<Instant>>>,
    crash_window: Duration,
    members: StdMutex<Members>,
    /// Bumped whenever `members` changes: a service waiting for one it
    /// comes after looks again.
    membership: watch::Sender<u64>,
    critical: broadcast::Sender<CriticalFailure>,
    /// Made before any service task runs, so the first listener misses
    /// nothing (#314 review).
    first_critical: StdMutex<Option<broadcast::Receiver<CriticalFailure>>>,
    on_critical: Option<Arc<dyn OnCritical>>,
}

impl Shared {
    fn status(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, ServiceStatus>> {
        self.status.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn windows(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<Instant>>> {
        self.windows.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn members(&self) -> std::sync::MutexGuard<'_, Members> {
        self.members.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn changed(&self) {
        self.membership.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// The task of a supervised service.
    fn commands(&self, name: &str) -> Option<mpsc::Sender<Command>> {
        self.members().running.get(name).map(|m| m.commands.clone())
    }

    /// The first service of `after` that is not ready yet: its state (to
    /// wait on, already marked seen), or `None` for one the supervisor
    /// does not know (yet): a reload adds it next. One of another profile
    /// is not waited for.
    fn first_pending(
        &self,
        after: &[andromeda_core::ItemName],
    ) -> Option<(String, Option<watch::Receiver<ServiceState>>)> {
        let members = self.members();
        for dep in after {
            let name = dep.as_str();
            match members.running.get(name) {
                Some(m) => {
                    let mut state = m.state.clone();
                    if *state.borrow_and_update() != ServiceState::Ready {
                        return Some((name.to_owned(), Some(state)));
                    }
                }
                None if members.specs.contains_key(name) => {}
                None => return Some((name.to_owned(), None)),
            }
        }
        None
    }
}

/// What the supervisor starts a service with: [`Supervisor::start`]'s
/// collaborators, kept for the services a reload adds (T04-11).
struct Spawner {
    profile: String,
    launch: Arc<dyn Launch>,
    requests: Arc<dyn ServiceRequests>,
    audit: Arc<dyn ServiceAudit>,
    cfg: SupervisorConfig,
    logs_dir: PathBuf,
}

impl Spawner {
    fn runs_here(&self, spec: &ServiceManifest) -> bool {
        spec.profiles.is_empty() || spec.profiles.contains(&self.profile)
    }

    /// The task of `spec` (not yet running) and its member entry.
    fn service(
        &self,
        spec: ServiceManifest,
        shared: &Arc<Shared>,
        parked: Option<Parked>,
    ) -> (Service, Member) {
        let name = spec.name.as_str().to_owned();
        let (commands, receiver) = mpsc::channel(8);
        let (state, watcher) = watch::channel(ServiceState::Stopped);
        let service = Service {
            log: LogFile::new(self.logs_dir.join(format!("{name}.log")), &self.cfg),
            name,
            spec,
            launch: Arc::clone(&self.launch),
            requests: Arc::clone(&self.requests),
            audit: Arc::clone(&self.audit),
            cfg: self.cfg.clone(),
            state,
            commands: receiver,
            membership: shared.membership.subscribe(),
            shared: Arc::clone(shared),
            parked,
            last_wait: None,
            window: VecDeque::new(),
            step: 0,
        };
        let member = Member {
            commands,
            state: watcher,
        };
        (service, member)
    }
}

/// The running supervisor.
pub struct Supervisor {
    shared: Arc<Shared>,
    spawner: Spawner,
}

/// What [`Supervisor::install`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Installed {
    /// A service the supervisor did not run: started.
    Started,
    /// It ran: stopped as its old manifest says, started with the new one.
    Restarted,
    /// This deployment's profile does not run it: known, not started (and
    /// stopped, if it ran).
    NotHere,
    /// Kept parked with the new manifest (#340 follow-up; F07 §3.3, T04
    /// §4.9): safe mode holds it, and an operator's restart starts it; or
    /// an emergency stop parked it, or one is in force, and the resume
    /// starts it.
    Parked,
}

/// Whether the supervisor runs a service ([`Supervisor::membership`]).
#[derive(Debug)]
pub enum Membership {
    /// Supervised: its state.
    Supervised(watch::Receiver<ServiceState>),
    /// Known, but this deployment's profile does not run it.
    OtherProfile,
    /// Not a service the supervisor knows.
    Unknown,
}

/// Everything one service task needs.
struct Service {
    spec: ServiceManifest,
    name: String,
    launch: Arc<dyn Launch>,
    requests: Arc<dyn ServiceRequests>,
    audit: Arc<dyn ServiceAudit>,
    cfg: SupervisorConfig,
    log: LogFile,
    state: watch::Sender<ServiceState>,
    commands: mpsc::Receiver<Command>,
    /// Bumped when services come or go: the services this one comes after
    /// are looked up again.
    membership: watch::Receiver<u64>,
    shared: Arc<Shared>,
    /// Registered but not started until a restart.
    parked: Option<Parked>,
    /// The reason of the uncounted wait in progress: a wait audits
    /// `service.restarted` once per reason, not every backoff (#320 review).
    last_wait: Option<String>,
    /// The restarts counted in the crash window, and the next backoff step.
    window: VecDeque<Instant>,
    step: usize,
}

/// A run in which the program started.
struct Ran {
    exit: Option<ExitInfo>,
    ready_for: Option<Duration>,
}

/// How one attempt ended.
enum End {
    /// The program ran and exited by itself.
    Exited(Ran),
    /// It ran but was not ready in time, and was stopped.
    NotReady(Ran),
    /// A launcher step failed or the connection broke.
    Failed {
        ran: Option<Ran>,
        error: String,
    },
    /// The helper refused the spawn.
    Refused {
        code: String,
        message: String,
    },
    /// The helper could not be reached.
    Unavailable(String),
    Stopped {
        ran: Option<Ran>,
        ack: oneshot::Sender<()>,
    },
    Restart(Option<Ran>, &'static str, Option<oneshot::Sender<()>>),
    /// A new manifest (a reload): the program was stopped as the old one
    /// says.
    Replace(Option<Ran>, Box<ServiceManifest>, oneshot::Sender<bool>),
    /// An audit record could not be written; the program was stopped.
    AuditFailed(Option<Ran>),
    /// The request can never succeed as installed ([`RequestError::Fatal`]).
    Fatal(String),
}

/// What to do after an attempt.
enum Next {
    Start,
    Park,
}

/// The waits of a service before it starts.
enum DepWait {
    Ready,
    Stop(oneshot::Sender<()>),
    /// The supervisor no longer has the service (a reload removed it).
    Gone,
}

impl Supervisor {
    /// Start supervising `services`: those whose `profiles` include the
    /// deployment profile (or name none), each once the services it comes
    /// after are ready. A service that comes after one of another profile
    /// does not wait for it. A service whose file probe lies outside
    /// `cfg.probe_roots` or under one of `cfg.probe_forbidden` is never
    /// started and shows `Failed`. A critical service that reaches
    /// `Failed` runs `on_critical` (safe mode's step 1) before its failing
    /// `service.exited` is audited.
    ///
    /// # Errors
    /// The whole set fails `start_order` (a duplicate, an unknown name in
    /// `after`, a cycle); T08 refuses such a generation before it is active.
    #[allow(clippy::too_many_arguments)] // the supervisor's collaborators, each once
    pub fn start(
        services: Vec<ServiceManifest>,
        deployment_profile: &str,
        launch: &Arc<dyn Launch>,
        requests: &Arc<dyn ServiceRequests>,
        audit: &Arc<dyn ServiceAudit>,
        cfg: &SupervisorConfig,
        logs_dir: &Path,
        on_critical: Option<Arc<dyn OnCritical>>,
    ) -> Result<Self, ManifestError> {
        Self::start_parked(
            services,
            deployment_profile,
            launch,
            requests,
            audit,
            cfg,
            logs_dir,
            &BTreeMap::new(),
            on_critical,
        )
    }

    /// [`Supervisor::start`], with the services in `parked` registered but
    /// not started (step 13: safe mode's held services, everything during
    /// an emergency stop). A restart starts one.
    ///
    /// # Errors
    /// As [`Supervisor::start`].
    #[allow(clippy::too_many_arguments)] // `start`'s, and what is parked
    pub fn start_parked(
        services: Vec<ServiceManifest>,
        deployment_profile: &str,
        launch: &Arc<dyn Launch>,
        requests: &Arc<dyn ServiceRequests>,
        audit: &Arc<dyn ServiceAudit>,
        cfg: &SupervisorConfig,
        logs_dir: &Path,
        parked: &BTreeMap<String, Parked>,
        on_critical: Option<Arc<dyn OnCritical>>,
    ) -> Result<Self, ManifestError> {
        // Validated as a whole, then filtered, so a dependency that only
        // exists under another profile is not an error here.
        start_order(&services)?;
        let spawner = Spawner {
            profile: deployment_profile.to_owned(),
            launch: Arc::clone(launch),
            requests: Arc::clone(requests),
            audit: Arc::clone(audit),
            cfg: cfg.clone(),
            logs_dir: logs_dir.to_owned(),
        };
        let specs: BTreeMap<String, ServiceManifest> = services
            .iter()
            .map(|s| (s.name.as_str().to_owned(), s.clone()))
            .collect();
        let here: Vec<ServiceManifest> = services
            .into_iter()
            .filter(|s| spawner.runs_here(s))
            .collect();
        let order: Vec<String> = start_order(&services_without_absent_deps(&here))?
            .iter()
            .map(|n| n.as_str().to_owned())
            .collect();
        let (critical, first_critical) = broadcast::channel(16);
        let rows = here
            .iter()
            .map(|s| (s.name.as_str().to_owned(), initial_status(s, cfg)))
            .collect();
        let shared = Arc::new(Shared {
            status: StdMutex::new(rows),
            windows: StdMutex::new(BTreeMap::new()),
            crash_window: cfg.crash_window,
            members: StdMutex::new(Members {
                specs,
                running: BTreeMap::new(),
                order,
            }),
            membership: watch::channel(0).0,
            critical,
            first_critical: StdMutex::new(Some(first_critical)),
            on_critical,
        });
        // Every member is in place before any task looks for the services
        // it comes after.
        let mut tasks = Vec::new();
        {
            let mut members = shared.members();
            for spec in here {
                let name = spec.name.as_str().to_owned();
                let (service, member) =
                    spawner.service(spec, &shared, parked.get(name.as_str()).copied());
                members.running.insert(name, member);
                tasks.push(service);
            }
        }
        for service in tasks {
            tokio::spawn(service.run());
        }
        Ok(Self { shared, spawner })
    }

    /// Every supervised service, in start order.
    #[must_use]
    pub fn status(&self) -> Vec<ServiceStatus> {
        let order = self.shared.members().order.clone();
        let mut out: Vec<ServiceStatus> = {
            let status = self.shared.status();
            order
                .iter()
                .filter_map(|n| status.get(n).cloned())
                .collect()
        };
        // The window slides: restarts older than it no longer count.
        let windows = self.shared.windows();
        let now = Instant::now();
        for s in &mut out {
            if let Some(times) = windows.get(&s.name) {
                let span = self.shared.crash_window;
                s.restarts_in_window = times
                    .iter()
                    .filter(|t| now.duration_since(**t) <= span)
                    .count();
            }
        }
        out
    }

    /// `POST /v2/services/{name}/restart`: start it again now (a `Failed`
    /// or blocked service with a fresh crash window). `None` for an unknown
    /// service.
    pub async fn restart(&self, name: &str) -> Option<ServiceState> {
        self.restart_because(name, "operator").await
    }

    /// Start a service again now for `reason` (`service.restarted`'s
    /// `reason`): `"operator"` for the API, `"posture_changed"` when new
    /// personal mounts need new sandboxes (T06 §4.14).
    pub async fn restart_because(&self, name: &str, reason: &'static str) -> Option<ServiceState> {
        let tx = self.shared.commands(name)?;
        tx.send(Command::Restart(reason, None)).await.ok()?;
        Some(ServiceState::Starting)
    }

    /// [`Supervisor::restart_because`], answering once the run in progress
    /// has ended and the next attempt is under way (a reload restarting
    /// `lisa`, T04-11): what [`Supervisor::status`] shows from then on is
    /// the new run's. With [`RELOADED`], a service parked as
    /// [`Supervisor::install`] keeps one parked stays parked, and this
    /// answers at once.
    ///
    /// # Errors
    /// The supervisor does not run `name`, or its task has ended.
    pub async fn restart_and_wait(&self, name: &str, reason: &'static str) -> Result<(), String> {
        let tx = self
            .shared
            .commands(name)
            .ok_or_else(|| format!("{name} is not supervised"))?;
        let (done, restarted) = oneshot::channel();
        tx.send(Command::Restart(reason, Some(done)))
            .await
            .map_err(|_| format!("{name}: its task has ended"))?;
        restarted
            .await
            .map_err(|_| format!("{name}: its task ended before the restart"))
    }

    /// Run `spec` from now on (a reload, T04-11, T04 §4.6): a service the
    /// supervisor does not run starts; one it runs is stopped as its old
    /// manifest says and started with this one, with a fresh crash window;
    /// one this deployment's profile does not run is only known (and
    /// stopped, if it ran). Answers once the new manifest is in place and
    /// its first attempt under way: from then on [`Supervisor::status`]
    /// shows the new run.
    ///
    /// Never started by a reload ([`Installed::Parked`], #340 follow-up):
    /// a service safe mode holds (F07 §3.3), one an emergency stop parked,
    /// and while a stop is in force, any parked service and any new one
    /// (registered parked `stopped`). Each keeps the new manifest for its
    /// next start: an operator's restart, or the resume.
    ///
    /// `set` is the whole set `spec` belongs to (the new generation's
    /// services with `lisa`), and is what is checked (`start_order`: no
    /// duplicate, no unknown name in `after`, no cycle): the others' old
    /// manifests are not, since they are being replaced too (#340 review:
    /// swapping two services' `after` is no cycle). A service `spec`
    /// comes after that the supervisor does not run yet is waited for (a
    /// reload starts new services last). Waiting services look again
    /// whenever services come or go.
    ///
    /// # Errors
    /// A built-in service (`lisa` is not a generation's), `spec` not in
    /// `set`, or a `set` that fails `start_order`.
    pub async fn install(
        &self,
        spec: ServiceManifest,
        set: &[ServiceManifest],
    ) -> Result<Installed, String> {
        enum Plan {
            Replace(mpsc::Sender<Command>),
            Remove,
            Add,
            Known,
        }
        let name = spec.name.as_str().to_owned();
        if spec.source == ServiceSource::Builtin {
            return Err(format!(
                "{name}: a built-in service is not installed by a reload"
            ));
        }
        let here = self.spawner.runs_here(&spec);
        let plan = {
            let mut members = self.shared.members();
            if members
                .specs
                .get(&name)
                .is_some_and(|s| s.source == ServiceSource::Builtin)
            {
                return Err(format!("{name} is a built-in service"));
            }
            if !set.contains(&spec) {
                return Err(format!("{name} is not in the set it is installed with"));
            }
            start_order(set).map_err(|e| e.to_string())?;
            match (members.running.get(&name).map(|m| m.commands.clone()), here) {
                (Some(tx), true) => {
                    members.specs.insert(name.clone(), spec.clone());
                    // Its `after` may have changed: the start order too.
                    members.reorder();
                    Plan::Replace(tx)
                }
                (Some(_), false) => Plan::Remove,
                (None, true) => Plan::Add,
                (None, false) => {
                    members.specs.insert(name.clone(), spec.clone());
                    Plan::Known
                }
            }
        };
        match plan {
            Plan::Replace(tx) => {
                self.shared.changed();
                let (done, replaced) = oneshot::channel();
                tx.send(Command::Replace(Box::new(spec), done))
                    .await
                    .map_err(|_| format!("{name}: its task has ended"))?;
                let under_way = replaced
                    .await
                    .map_err(|_| format!("{name}: its task ended before the restart"))?;
                Ok(if under_way {
                    Installed::Restarted
                } else {
                    Installed::Parked
                })
            }
            Plan::Remove => {
                self.remove(&name).await?;
                self.shared.members().specs.insert(name, spec);
                self.shared.changed();
                Ok(Installed::NotHere)
            }
            Plan::Add => Ok(self.add(spec)),
            Plan::Known => {
                self.shared.changed();
                Ok(Installed::NotHere)
            }
        }
    }

    /// Start supervising `spec`, which runs here and is not supervised.
    /// While an emergency stop is in force it is registered parked
    /// `stopped`, as step 13 registers one, and the resume starts it.
    fn add(&self, spec: ServiceManifest) -> Installed {
        let name = spec.name.as_str().to_owned();
        let parked = self.spawner.requests.stopping().then_some(Parked::Stopped);
        let mut row = initial_status(&spec, &self.spawner.cfg);
        // Listed as parked before this answers, not once its task runs.
        if parked.is_some() {
            row.detail = Some(STOPPED_DETAIL.into());
        }
        self.shared.status().insert(name.clone(), row);
        let service = {
            let mut members = self.shared.members();
            let (service, member) = self.spawner.service(spec.clone(), &self.shared, parked);
            members.specs.insert(name.clone(), spec);
            members.running.insert(name, member);
            members.reorder();
            service
        };
        self.shared.changed();
        tokio::spawn(service.run());
        if parked.is_some() {
            Installed::Parked
        } else {
            Installed::Started
        }
    }

    /// Stop `name` with its stop signal and grace period and forget it (a
    /// reload removed its manifest, T04-11). Nothing else reaches it once
    /// this starts: it is no longer listed, and services that come after it
    /// wait for it as for one not yet known. `false` when it did not run
    /// here (another profile's, or unknown).
    ///
    /// # Errors
    /// A built-in service.
    pub async fn remove(&self, name: &str) -> Result<bool, String> {
        let member = {
            let mut members = self.shared.members();
            if members
                .specs
                .get(name)
                .is_some_and(|s| s.source == ServiceSource::Builtin)
            {
                return Err(format!("{name} is a built-in service"));
            }
            members.specs.remove(name);
            let member = members.running.remove(name);
            members.reorder();
            member
        };
        self.shared.changed();
        let Some(member) = member else {
            return Ok(false);
        };
        let (ack, stopped) = oneshot::channel();
        if member.commands.send(Command::Stop(ack)).await.is_ok() {
            let _ = stopped.await;
        }
        // Its last sender: the task ends once parked.
        drop(member);
        self.shared.status().remove(name);
        self.shared.windows().remove(name);
        Ok(true)
    }

    /// Whether the supervisor runs `name`, and its state if so.
    #[must_use]
    pub fn membership(&self, name: &str) -> Membership {
        let members = self.shared.members();
        match members.running.get(name) {
            Some(m) => Membership::Supervised(m.state.clone()),
            None if members.specs.contains_key(name) => Membership::OtherProfile,
            None => Membership::Unknown,
        }
    }

    /// Stop every service at once, each with its own stop signal and grace
    /// period: the emergency stop's (T04 §4.9). The slowest bounds the
    /// whole, not their sum (#314 re-review: the stop hook has 60 s, and
    /// `lisa`, started first, used to stop last). The daemon's own shutdown
    /// keeps the order ([`Supervisor::shutdown`]).
    pub async fn stop_all(&self) {
        let mut stopping: Vec<oneshot::Receiver<()>> = Vec::new();
        let order = self.shared.members().order.clone();
        for name in order.iter().rev() {
            if let Some(tx) = self.shared.commands(name) {
                let (ack, done) = oneshot::channel();
                if tx.send(Command::Stop(ack)).await.is_ok() {
                    stopping.push(done);
                }
            }
        }
        for done in stopping {
            let _ = done.await;
        }
    }

    /// Stop every service in reverse start order, one after the other, each
    /// with its own stop signal and grace period: the daemon's shutdown
    /// (T04 §4.6). A service that comes `after` another does not lose it
    /// during its own grace (#320 re-review).
    ///
    /// Within `limit` in all, since the sum of the graces can exceed what
    /// init gives the daemon (T12 §4.6: 30 s after TERM, and
    /// `daemon.stopping` comes after this). Past it, the services not yet
    /// stopped are all asked at once and not waited for: when the daemon
    /// exits, the helper kills what is left (their `on_disconnect` is
    /// `kill`). Returns whether every service stopped in time.
    pub async fn shutdown(&self, limit: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + limit;
        let order: Vec<String> = self.shared.members().order.iter().rev().cloned().collect();
        for (i, name) in order.iter().enumerate() {
            let Some(tx) = self.shared.commands(name) else {
                continue;
            };
            let (ack, done) = oneshot::channel();
            if tx.send(Command::Stop(ack)).await.is_err() {
                continue;
            }
            if tokio::time::timeout_at(deadline, done).await.is_err() {
                for rest in &order[i + 1..] {
                    if let Some(tx) = self.shared.commands(rest) {
                        let (ack, _) = oneshot::channel();
                        let _ = tx.try_send(Command::Stop(ack));
                    }
                }
                return false;
            }
        }
        true
    }

    /// A parked service that safe mode holds now: listed `failed` with
    /// [`HELD_DETAIL`]. `None` for an unknown service.
    pub async fn hold(&self, name: &str) -> Option<()> {
        let tx = self.shared.commands(name)?;
        tx.send(Command::Hold).await.ok()
    }

    /// Critical services that reached `Failed` (T04-12), after safe mode's
    /// step 1 (`on_critical`) recorded each.
    #[must_use]
    pub fn critical_failures(&self) -> broadcast::Receiver<CriticalFailure> {
        // The first listener gets the receiver made before any task ran.
        self.shared
            .first_critical
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .unwrap_or_else(|| self.shared.critical.subscribe())
    }
}

/// The services with `after` entries limited to services in the set.
fn services_without_absent_deps(services: &[ServiceManifest]) -> Vec<ServiceManifest> {
    let names: Vec<&str> = services.iter().map(|s| s.name.as_str()).collect();
    services
        .iter()
        .map(|s| {
            let mut s = s.clone();
            s.after.retain(|d| names.contains(&d.as_str()));
            s
        })
        .collect()
}

/// Why a service's file probe may not run: it lies outside the allowed
/// roots, or under a forbidden one, where its result (in the status a
/// viewer reads) would tell whether a path exists.
fn probe_refusal(spec: &ServiceManifest, cfg: &SupervisorConfig) -> Option<String> {
    let target = Path::new(spec.ready.target.as_deref()?);
    if spec.ready.kind != ReadyKind::File {
        return None;
    }
    if !cfg.probe_roots.iter().any(|root| target.starts_with(root)) {
        return Some(format!(
            "refused: the file probe {} lies outside the allowed roots",
            target.display()
        ));
    }
    cfg.probe_forbidden
        .iter()
        .any(|root| target.starts_with(root))
        .then(|| {
            format!(
                "refused: the file probe {} lies under a kernel directory",
                target.display()
            )
        })
}

/// Whether `target` (absolute and normalized, as the manifest check
/// requires) names an entry reached **without following any symbolic
/// link**: every directory is opened from `/` with `O_NOFOLLOW`
/// (`O_PATH` on Linux), and the last entry is looked up without following
/// it and must not be a link itself. So `/proc/self/root/…`, a link into
/// the workspace or any other link on the way reads as absent: the
/// portable equivalent of `openat2` with `RESOLVE_NO_SYMLINKS`.
#[must_use]
pub fn file_present(target: &Path) -> bool {
    use std::path::Component;

    use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, openat, statat};

    let mut parts = target.components();
    if parts.next() != Some(Component::RootDir) {
        return false;
    }
    let Some(names) = parts
        .map(|c| match c {
            Component::Normal(n) => Some(n),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let Some((last, dirs)) = names.split_last() else {
        return false;
    };
    #[cfg(target_os = "linux")]
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(mut dir) = openat(CWD, "/", flags, Mode::empty()) else {
        return false;
    };
    for name in dirs {
        match openat(&dir, *name, flags, Mode::empty()) {
            Ok(next) => dir = next,
            Err(_) => return false,
        }
    }
    statat(&dir, *last, AtFlags::SYMLINK_NOFOLLOW)
        .is_ok_and(|st| FileType::from_raw_mode(st.st_mode) != FileType::Symlink)
}

fn initial_status(spec: &ServiceManifest, cfg: &SupervisorConfig) -> ServiceStatus {
    let name = spec.name.as_str().to_owned();
    ServiceStatus {
        account: match spec.account {
            ServiceAccount::Harness => "harness",
            ServiceAccount::Tool => "tool",
        },
        source: match spec.source {
            andromeda_harness::ServiceSource::Builtin => "builtin",
            andromeda_harness::ServiceSource::Generation => "generation",
        },
        critical: spec.critical,
        state: ServiceState::Stopped,
        pid: None,
        started_at: None,
        ready_at: None,
        restarts_in_window: 0,
        window_seconds: cfg.crash_window.as_secs(),
        next_restart_in_ms: None,
        last_exit: None,
        detail: None,
        log: format!("logs/{name}.log"),
        name,
    }
}

const fn signal_of(s: StopSignal) -> Signal {
    match s {
        StopSignal::Term => Signal::Term,
        StopSignal::Int => Signal::Int,
        StopSignal::Hup => Signal::Hup,
        StopSignal::Quit => Signal::Quit,
        StopSignal::Usr1 => Signal::Usr1,
        StopSignal::Usr2 => Signal::Usr2,
    }
}

/// The audit could not be written: what the status says.
const AUDIT_DOWN: &str = "the audit log is unavailable; not running unaudited";

impl Service {
    fn set(&self, state: ServiceState, f: impl FnOnce(&mut ServiceStatus)) {
        if let Some(s) = self.shared.status().get_mut(&self.name) {
            s.state = state;
            f(s);
        }
        self.state.send_replace(state);
    }

    async fn audit(&self, kind: &'static str, data: Value) -> Result<(), String> {
        let mut data = data;
        data["service"] = json!(self.name);
        self.audit.record(kind, &self.name, data).await
    }

    /// Run `spec` from now on (a reload): the status shows what it
    /// says, and its crash window starts afresh.
    fn adopt(&mut self, spec: ServiceManifest) {
        let row = initial_status(&spec, &self.cfg);
        self.spec = spec;
        self.last_wait = None;
        let current = *self.state.borrow();
        self.set(current, |s| {
            s.account = row.account;
            s.source = row.source;
            s.critical = row.critical;
        });
        self.fresh();
    }

    /// A fresh crash window (an operator's restart, a new manifest).
    fn fresh(&mut self) {
        self.window.clear();
        self.publish();
        self.step = 0;
        // Read first: the borrow must end before `set` writes.
        let current = *self.state.borrow();
        self.set(current, |s| s.restarts_in_window = 0);
    }

    /// Leaving a park for a restart someone waits on: what the status
    /// shows of the run that ended (`failed`, `exited 0`) must not be read
    /// as the new run's.
    fn under_way(&self, done: Option<oneshot::Sender<()>>) {
        if let Some(done) = done {
            self.leaving_park();
            let _ = done.send(());
        }
    }

    /// [`Service::under_way`]'s status, before the one waiting is told.
    fn leaving_park(&self) {
        self.set(ServiceState::Stopped, |s| {
            s.pid = None;
            s.detail = None;
            s.next_restart_in_ms = None;
        });
    }

    /// After a reload's new manifest, whether a parked service stays
    /// parked (#340 follow-up): safe mode holds it (F07 §3.3: an
    /// operator's restart starts it), or an emergency stop parked it, or
    /// one is in force now (T04 §4.9: the resume starts it). It keeps its
    /// detail; one parked while a stop is in force is listed with the
    /// stop's, so the resume finds it. Either way its next start runs the
    /// new manifest.
    fn kept_parked(&self) -> bool {
        let (state, detail) = self
            .shared
            .status()
            .get(&self.name)
            .map_or((ServiceState::Stopped, String::new()), |s| {
                (s.state, s.detail.clone().unwrap_or_default())
            });
        let held = state == ServiceState::Failed && detail == HELD_DETAIL;
        if held || parked_by_stop(state, Some(&detail)) {
            return true;
        }
        if self.requests.stopping() {
            self.set(ServiceState::Stopped, |s| {
                s.pid = None;
                s.next_restart_in_ms = None;
                s.detail = Some(STOPPED_DETAIL.into());
            });
            return true;
        }
        false
    }

    async fn run(mut self) {
        let mut next = match self.parked.take() {
            None => Next::Start,
            Some(Parked::Held) => {
                self.set(ServiceState::Failed, |s| {
                    s.detail = Some(HELD_DETAIL.into());
                });
                Next::Park
            }
            Some(Parked::Stopped) => {
                self.set(ServiceState::Stopped, |s| {
                    s.detail = Some(STOPPED_DETAIL.into());
                });
                Next::Park
            }
        };
        loop {
            if matches!(next, Next::Park) {
                match self.commands.recv().await {
                    // A reload's restart (`lisa`'s new arguments) leaves it
                    // parked as a new manifest does.
                    Some(Command::Restart(reason, done))
                        if reason == RELOADED && self.kept_parked() =>
                    {
                        if let Some(done) = done {
                            let _ = done.send(());
                        }
                        continue;
                    }
                    Some(Command::Restart(_, done)) => {
                        self.fresh();
                        self.under_way(done);
                    }
                    Some(Command::Replace(spec, done)) => {
                        self.adopt(*spec);
                        if self.kept_parked() {
                            let _ = done.send(false);
                            continue;
                        }
                        self.leaving_park();
                        let _ = done.send(true);
                    }
                    Some(Command::Stop(ack)) => {
                        let _ = ack.send(());
                        continue;
                    }
                    Some(Command::Hold) => {
                        self.set(ServiceState::Failed, |s| {
                            s.detail = Some(HELD_DETAIL.into());
                        });
                        continue;
                    }
                    None => return,
                }
            }
            // A probe that would read where it may not: never started, a
            // stop answered, a restart changes nothing (a new manifest may).
            if let Some(reason) = probe_refusal(&self.spec, &self.cfg) {
                self.set(ServiceState::Failed, |s| s.detail = Some(reason));
                next = Next::Park;
                continue;
            }
            match self.wait_for_deps().await {
                DepWait::Ready => {}
                DepWait::Stop(ack) => {
                    // No longer waiting: the detail must not say so.
                    self.set(ServiceState::Stopped, |s| {
                        s.pid = None;
                        s.detail = None;
                    });
                    let _ = ack.send(());
                    next = Next::Park;
                    continue;
                }
                DepWait::Gone => return,
            }
            let end = self.run_once().await;
            next = self.after(end).await;
        }
    }

    /// Wait until every service this one comes after is ready, woken by
    /// their state changes and by services coming or going (never
    /// polling). The services are looked up each time: a reload adds and
    /// removes them (T04-11). A stop meanwhile is answered; a restart has
    /// nothing to stop; a new manifest is taken (and its `after`).
    async fn wait_for_deps(&mut self) -> DepWait {
        loop {
            self.membership.borrow_and_update();
            let Some((name, state)) = self.shared.first_pending(&self.spec.after) else {
                return DepWait::Ready;
            };
            let waiting = format!("{WAITING_PREFIX}{name}");
            self.set(ServiceState::Stopped, |s| {
                s.detail = Some(waiting);
                s.next_restart_in_ms = None;
            });
            let dep = async move {
                // A task that ended is one a reload removed: the membership
                // change says what to wait for next.
                let changed = match state {
                    Some(mut state) => state.changed().await.is_ok(),
                    None => false,
                };
                if !changed {
                    std::future::pending::<()>().await;
                }
            };
            let membership = &mut self.membership;
            let cmd = tokio::select! {
                () = dep => continue,
                _ = membership.changed() => continue,
                cmd = self.commands.recv() => cmd,
            };
            match cmd {
                Some(Command::Stop(ack)) => return DepWait::Stop(ack),
                Some(Command::Restart(_, done)) => {
                    if let Some(done) = done {
                        let _ = done.send(());
                    }
                }
                Some(Command::Replace(spec, done)) => {
                    self.adopt(*spec);
                    let _ = done.send(true);
                }
                // Not parked: nothing to hold.
                Some(Command::Hold) => {}
                None => return DepWait::Gone,
            }
        }
    }

    async fn run_once(&mut self) -> End {
        self.set(ServiceState::Starting, |s| {
            s.pid = None;
            s.started_at = Some(Utc::now());
            s.ready_at = None;
            s.next_restart_in_ms = None;
            s.detail = None;
        });
        let request = match self.requests.request(&self.spec, SpawnId::new()).await {
            Ok(request) => request,
            Err(RequestError::Unavailable(why)) => return End::Unavailable(why),
            Err(RequestError::Refused(why)) => {
                return End::Failed {
                    ran: None,
                    error: format!("the request was refused: {why}"),
                };
            }
            Err(RequestError::Fatal(why)) => return End::Fatal(why),
        };
        let mut process = match self.launch.spawn(request).await {
            Ok(p) => p,
            Err(e) => return End::Unavailable(format!("the helper is unavailable: {e}")),
        };
        let timeout = Duration::from_secs(u64::from(self.spec.ready.timeout_seconds));
        let start_deadline = Instant::now() + timeout;
        let mut started = false;
        let mut ready_since: Option<Instant> = None;
        let probe = probe(self.spec.ready.clone(), timeout);
        tokio::pin!(probe);
        let ran = |exit: Option<ExitInfo>, ready_since: Option<Instant>| Ran {
            exit,
            ready_for: ready_since.map(|t| t.elapsed()),
        };
        loop {
            tokio::select! {
                event = process.events.recv() => match event {
                    Some(ServiceEvent::Started { pid }) => {
                        self.last_wait = None;
                        started = true;
                        self.set(ServiceState::Starting, |s| s.pid = pid);
                        if self.audit("service.started", json!({"pid": pid})).await.is_err() {
                            let exit = self.stop_process(&mut process).await;
                            return End::AuditFailed(Some(ran(exit, None)));
                        }
                    }
                    Some(ServiceEvent::Output { bytes, .. }) => self.log.write(&bytes),
                    Some(ServiceEvent::Exited(exit)) => {
                        return End::Exited(ran(Some(exit), ready_since));
                    }
                    Some(ServiceEvent::Refused { code, message }) => {
                        return End::Refused { code, message };
                    }
                    Some(ServiceEvent::Failed(error)) => {
                        return End::Failed { ran: started.then(|| ran(None, ready_since)), error };
                    }
                    None => {
                        return End::Failed {
                            ran: started.then(|| ran(None, ready_since)),
                            error: "the process connection closed".into(),
                        };
                    }
                },
                ok = &mut probe, if started && ready_since.is_none() => {
                    if ok {
                        ready_since = Some(Instant::now());
                        self.set(ServiceState::Ready, |s| s.ready_at = Some(Utc::now()));
                    } else {
                        let exit = self.stop_process(&mut process).await;
                        return End::NotReady(ran(exit, None));
                    }
                }
                () = tokio::time::sleep_until(start_deadline), if !started => {
                    self.stop_process(&mut process).await;
                    return End::Failed { ran: None, error: "did not start within its timeout".into() };
                }
                cmd = self.commands.recv() => {
                    // Running: there is nothing to hold.
                    if matches!(cmd, Some(Command::Hold)) {
                        continue;
                    }
                    self.set(ServiceState::Stopping, |_| {});
                    let exit = self.stop_process(&mut process).await;
                    let ran = started.then(|| ran(exit, ready_since));
                    return match cmd {
                        Some(Command::Stop(ack)) => End::Stopped { ran, ack },
                        Some(Command::Restart(reason, done)) => End::Restart(ran, reason, done),
                        Some(Command::Replace(spec, done)) => End::Replace(ran, spec, done),
                        // The supervisor no longer has it: nothing may run unsupervised.
                        Some(Command::Hold) | None => End::Stopped { ran, ack: oneshot::channel().0 },
                    };
                }
            }
        }
    }

    /// The stop signal, the grace period, then `KILL`.
    async fn stop_process(&mut self, process: &mut ServiceProcess) -> Option<ExitInfo> {
        let _ = process.signals.send(signal_of(self.spec.stop.signal)).await;
        let grace = match self.spec.source {
            ServiceSource::Builtin => self.cfg.stop_grace,
            ServiceSource::Generation => {
                Duration::from_secs(u64::from(self.spec.stop.grace_seconds))
            }
        };
        if let Some(exit) = self.wait_exit(process, grace).await {
            return Some(exit);
        }
        let _ = process.signals.send(Signal::Kill).await;
        let wait = self.cfg.kill_wait;
        self.wait_exit(process, wait).await
    }

    async fn wait_exit(
        &mut self,
        process: &mut ServiceProcess,
        limit: Duration,
    ) -> Option<ExitInfo> {
        let deadline = Instant::now() + limit;
        loop {
            let event = tokio::time::timeout_at(deadline, process.events.recv())
                .await
                .ok()?;
            match event {
                Some(ServiceEvent::Exited(exit)) => return Some(exit),
                Some(ServiceEvent::Output { bytes, .. }) => self.log.write(&bytes),
                Some(ServiceEvent::Started { .. }) => {}
                Some(ServiceEvent::Failed(_) | ServiceEvent::Refused { .. }) | None => return None,
            }
        }
    }

    /// The one `service.exited` record of a run that started.
    async fn exited(&self, ran: &Ran, next: &str) -> Result<(), String> {
        let at = Utc::now();
        let current = *self.state.borrow();
        let exit = ran.exit.as_ref();
        self.set(current, |s| {
            s.pid = None;
            s.last_exit = exit.map(|e| LastExit {
                at,
                code: e.code,
                signal: e.signal.clone(),
            });
            if exit.is_none() {
                s.detail = Some("the helper did not report the exit".into());
            }
        });
        let mut data = json!({
            "code": exit.and_then(|e| e.code),
            "signal": exit.and_then(|e| e.signal.clone()),
            "oom_kill": exit.is_some_and(|e| e.oom_kill),
            "ready": ran.ready_for.is_some(),
            "next": next,
        });
        if next == "failed" && self.spec.critical {
            // F07 §4.3 step 1: this failure puts the kernel in safe mode.
            data["safe_mode"] = json!(true);
        }
        self.audit("service.exited", data).await
    }

    /// [`RequestError::Fatal`]: `failed` at once, audited, not retried.
    async fn fatal(&mut self, reason: String) -> Next {
        let audited = self
            .audit(
                "service.exited",
                json!({"started": false, "next": "failed", "detail": reason}),
            )
            .await;
        self.set(ServiceState::Failed, |s| s.detail = Some(reason));
        if audited.is_ok() {
            Next::Park
        } else {
            self.audit_down()
        }
    }

    /// Park after an audit failure: never run unaudited.
    fn audit_down(&self) -> Next {
        self.set(ServiceState::Failed, |s| {
            s.pid = None;
            s.detail = Some(AUDIT_DOWN.into());
        });
        Next::Park
    }

    /// Decide what follows an attempt (T04 §4.6), writing exactly one
    /// `service.exited` for a run that started.
    async fn after(&mut self, end: End) -> Next {
        self.requests.ended(&self.spec).await;
        let end = match self.stops(end) {
            Ok(end) => end,
            Err(ran) => return self.ended_by_stop(ran.as_ref()).await,
        };
        let (ran, reason) = match end {
            End::Fatal(reason) => return self.fatal(reason).await,
            End::Stopped { ran, ack } => {
                let audited = match &ran {
                    Some(r) => self.exited(r, "stopped").await,
                    None => Ok(()),
                };
                self.set(ServiceState::Stopped, |s| s.pid = None);
                let _ = ack.send(());
                return if audited.is_ok() {
                    Next::Park
                } else {
                    self.audit_down()
                };
            }
            End::Restart(ran, reason, done) => {
                let next = self.restarted(ran, reason).await;
                if let Some(done) = done {
                    let _ = done.send(());
                }
                return next;
            }
            End::Replace(ran, spec, done) => return self.replaced(ran, *spec, done).await,
            End::AuditFailed(ran) => {
                if let Some(r) = &ran {
                    let _ = self.exited(r, "stopped").await;
                }
                return self.audit_down();
            }
            End::Refused { code, message } if code == "blocked" => {
                // An emergency stop froze the account: not a crash. Resume
                // (T04-8) or an operator restart starts it again.
                self.set(ServiceState::Stopped, |s| {
                    s.detail = Some(format!("{BLOCKED_PREFIX}{message}"));
                });
                return Next::Park;
            }
            End::Refused { code, message } if code == "too_many_spawns" => {
                return self
                    .retry_uncounted(format!("the helper is busy: {message}"))
                    .await;
            }
            End::Unavailable(error) => {
                return self.retry_uncounted(error).await;
            }
            End::Refused { code, message } => (None, format!("refused ({code}): {message}")),
            End::Failed { ran, error } => (ran, error),
            End::NotReady(ran) => (Some(ran), "not ready within its timeout".to_owned()),
            End::Exited(ran) => {
                if ran.ready_for.is_some_and(|d| d >= self.cfg.ready_reset) {
                    self.step = 0;
                }
                let policy = self.spec.restart;
                let code = ran.exit.as_ref().and_then(|e| e.code);
                let clean = code == Some(0);
                // Not applicable here (exit 0 before ready), or done.
                let done = (clean && ran.ready_for.is_none() && policy != RestartPolicy::Always)
                    || policy == RestartPolicy::Never
                    || (clean && policy == RestartPolicy::OnFailure);
                if done {
                    self.set(ServiceState::Exited, |_| {});
                    if self.exited(&ran, "stopped").await.is_err() {
                        return self.audit_down();
                    }
                    self.set(ServiceState::Stopped, |s| {
                        s.detail = clean.then(|| EXITED_ZERO.to_owned());
                    });
                    return Next::Park;
                }
                let how = ran.exit.as_ref().map_or_else(
                    || "the helper did not report the exit".to_owned(),
                    |e| {
                        e.code.map_or_else(
                            || format!("exited with signal {}", e.signal.as_deref().unwrap_or("?")),
                            |c| format!("exited with code {c}"),
                        )
                    },
                );
                (Some(ran), how)
            }
        };
        if self.requests.stopping() {
            return self.ended_by_stop(ran.as_ref()).await;
        }
        self.counted_failure(ran, reason).await
    }

    /// An immediate restart for `reason`: the run that ended (if it
    /// started) recorded, then `service.restarted`.
    async fn restarted(&self, ran: Option<Ran>, reason: &'static str) -> Next {
        if let Some(r) = &ran
            && self.exited(r, "restart").await.is_err()
        {
            return self.audit_down();
        }
        let restarted = self
            .audit(
                "service.restarted",
                json!({"reason": reason, "backoff_ms": 0}),
            )
            .await;
        if restarted.is_ok() {
            Next::Start
        } else {
            self.audit_down()
        }
    }

    /// The counted restarts, for [`Supervisor::status`].
    fn publish(&self) {
        self.shared
            .windows()
            .insert(self.name.clone(), self.window.iter().copied().collect());
    }

    /// A reload's new manifest (T04-11): the old run's record first, then
    /// the new manifest, then its first attempt; `done` once under way.
    async fn replaced(
        &mut self,
        ran: Option<Ran>,
        spec: ServiceManifest,
        done: oneshot::Sender<bool>,
    ) -> Next {
        let ended = match &ran {
            Some(r) => self.exited(r, "restart").await,
            None => Ok(()),
        };
        self.adopt(spec);
        let next = if ended.is_ok() {
            self.restarted(None, RELOADED).await
        } else {
            self.audit_down()
        };
        let _ = done.send(true);
        next
    }

    /// `end` itself when no emergency stop is in force; otherwise, for an
    /// exit or a failure, the run it ended: that is the stop's, whatever the
    /// restart policy would make of it (#320 re-review: a `never` service
    /// took the `done` branch, parked without the stop's detail, and the
    /// resume left it stopped).
    fn stops(&self, end: End) -> Result<End, Option<Ran>> {
        if !self.requests.stopping() {
            return Ok(end);
        }
        match end {
            End::Exited(ran) | End::NotReady(ran) => Err(Some(ran)),
            End::Failed { ran, .. } => Err(ran),
            other => Ok(other),
        }
    }

    /// An attempt that ended while an emergency stop is in force: the
    /// stop's doing (its `kill_all{tool}` reaches the generation's tool
    /// services before it stops them), not a crash. Audited `stopped` and
    /// parked for the resume ([`resumable`]; #320 re-review: counted, it
    /// could fail a service at its limit and put the kernel in safe mode).
    async fn ended_by_stop(&self, ran: Option<&Ran>) -> Next {
        if let Some(r) = ran
            && self.exited(r, "stopped").await.is_err()
        {
            return self.audit_down();
        }
        self.set(ServiceState::Stopped, |s| {
            s.pid = None;
            s.next_restart_in_ms = None;
            s.detail = Some(STOPPED_DETAIL.into());
        });
        Next::Park
    }

    /// A failure that counts toward the crash loop: back off and retry, or
    /// `Failed` once the restart limit is reached in the window.
    async fn counted_failure(&mut self, ran: Option<Ran>, reason: String) -> Next {
        let now = Instant::now();
        while self
            .window
            .front()
            .is_some_and(|t| now.duration_since(*t) > self.cfg.crash_window)
        {
            self.window.pop_front();
        }
        if self.window.len() >= self.cfg.crash_max as usize {
            self.set(ServiceState::Exited, |_| {});
            let restarts = self.window.len();
            let failure = self.spec.critical.then(|| CriticalFailure {
                service: self.name.clone(),
                restarts,
                window_seconds: self.cfg.crash_window.as_secs(),
                last_exit: ran
                    .as_ref()
                    .and_then(|r| r.exit.as_ref())
                    .map(|e| (e.code, e.signal.clone())),
                reason: reason.clone(),
            });
            // F07 §4.3 step 1: the marker first, then the record that says so.
            if let (Some(failure), Some(on_critical)) = (&failure, &self.shared.on_critical) {
                on_critical.failed(failure.clone()).await;
            }
            let audited = if let Some(r) = &ran {
                self.exited(r, "failed").await
            } else {
                // Never started: the transition itself is the record.
                let mut data = json!({"started": false, "next": "failed", "detail": reason});
                if self.spec.critical {
                    data["safe_mode"] = json!(true);
                }
                self.audit("service.exited", data).await
            };
            self.set(ServiceState::Failed, |s| {
                s.restarts_in_window = restarts;
                s.detail = Some(format!("crash loop: {reason}"));
            });
            if let Some(failure) = failure {
                let _ = self.shared.critical.send(failure);
            }
            return if audited.is_ok() {
                Next::Park
            } else {
                self.audit_down()
            };
        }
        if let Some(r) = &ran {
            self.set(ServiceState::Exited, |_| {});
            if self.exited(r, "restart").await.is_err() {
                return self.audit_down();
            }
        }
        self.window.push_back(now);
        self.publish();
        let delay = self.cfg.backoff(self.step);
        self.step += 1;
        self.last_wait = None;
        let restarts = self.window.len();
        self.backoff(delay, reason, restarts, true).await
    }

    /// The helper is unreachable or busy: retry at the longest backoff,
    /// without counting toward the crash loop.
    async fn retry_uncounted(&mut self, reason: String) -> Next {
        let delay = self.cfg.backoff(usize::MAX);
        let restarts = self
            .shared
            .status()
            .get(&self.name)
            .map_or(0, |s| s.restarts_in_window);
        let audit = self.last_wait.as_deref() != Some(reason.as_str());
        self.last_wait = Some(reason.clone());
        self.backoff(delay, reason, restarts, audit).await
    }

    async fn backoff(
        &mut self,
        delay: Duration,
        reason: String,
        restarts: usize,
        audit: bool,
    ) -> Next {
        let ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self.set(ServiceState::Backoff, |s| {
            s.restarts_in_window = restarts;
            s.next_restart_in_ms = Some(ms);
            s.detail = Some(reason.clone());
        });
        if audit
            && self
                .audit(
                    "service.restarted",
                    json!({"reason": reason, "backoff_ms": ms, "restarts_in_window": restarts}),
                )
                .await
                .is_err()
        {
            return self.audit_down();
        }
        tokio::select! {
            () = tokio::time::sleep(delay) => Next::Start,
            cmd = self.commands.recv() => match cmd {
                Some(Command::Stop(ack)) => {
                    self.set(ServiceState::Stopped, |s| s.next_restart_in_ms = None);
                    let _ = ack.send(());
                    Next::Park
                }
                Some(Command::Hold) => {
                    self.set(ServiceState::Failed, |s| {
                        s.next_restart_in_ms = None;
                        s.detail = Some(HELD_DETAIL.into());
                    });
                    Next::Park
                }
                Some(Command::Restart(_, done)) => {
                    if let Some(done) = done {
                        let _ = done.send(());
                    }
                    Next::Start
                }
                Some(Command::Replace(spec, done)) => {
                    self.adopt(*spec);
                    let _ = done.send(true);
                    Next::Start
                }
                // The supervisor no longer has it: park, and the task ends.
                None => Next::Park,
            }
        }
    }
}

/// Whether the service became ready within `timeout` (T04 §4.6 `[ready]`).
/// Targets are loopback addresses only (checked with the manifest).
async fn probe(ready: ReadySpec, timeout: Duration) -> bool {
    let target = ready.target.unwrap_or_default();
    let kind = ready.kind;
    if kind == ReadyKind::Delay {
        let secs = target.parse::<u64>().unwrap_or(1);
        tokio::time::sleep(Duration::from_secs(secs)).await;
        return true;
    }
    tokio::time::timeout(timeout, async move {
        loop {
            let ok = match kind {
                ReadyKind::None | ReadyKind::Delay => true,
                ReadyKind::Tcp => tokio::net::TcpStream::connect(&target).await.is_ok(),
                ReadyKind::File => {
                    let path = PathBuf::from(&target);
                    tokio::task::spawn_blocking(move || file_present(&path))
                        .await
                        .unwrap_or(false)
                }
                // One attempt never takes the whole readiness timeout.
                ReadyKind::Http => tokio::time::timeout(PROBE_ATTEMPT, http_ok(&target))
                    .await
                    .unwrap_or(false),
            };
            if ok {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .is_ok()
}

/// The longest one HTTP probe attempt may take.
const PROBE_ATTEMPT: Duration = Duration::from_secs(2);

/// `GET` the URL over HTTP/1.0; 2xx and 3xx count as ready.
async fn http_ok(url: &str) -> bool {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let (authority, path) = rest.find('/').map_or((rest, "/"), |i| rest.split_at(i));
    let Ok(mut stream) = tokio::net::TcpStream::connect(authority).await else {
        return false;
    };
    let request = format!("GET {path} HTTP/1.0\r\nHost: {authority}\r\n\r\n");
    if stream.write_all(request.as_bytes()).await.is_err() {
        return false;
    }
    let mut head = [0u8; 12];
    if stream.read_exact(&mut head).await.is_err() {
        return false;
    }
    // "HTTP/1.x NNN"
    head.starts_with(b"HTTP/1.") && matches!(head[9], b'2' | b'3')
}

/// `logs/<service>.log`, rotated at a size with a number of old files kept
/// (the scheduler's runs use it too).
pub(crate) struct LogFile {
    path: PathBuf,
    file: Option<File>,
    size: u64,
    max: u64,
    keep: usize,
}

impl LogFile {
    fn new(path: PathBuf, cfg: &SupervisorConfig) -> Self {
        Self::with_limits(path, cfg.log_max_bytes, cfg.log_keep)
    }

    pub(crate) fn with_limits(path: PathBuf, max: u64, keep: usize) -> Self {
        Self {
            path,
            file: None,
            size: 0,
            max,
            keep,
        }
    }

    fn open(&mut self) -> std::io::Result<&mut File> {
        if self.file.is_none() {
            let open = || {
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o640)
                    .open(&self.path)
            };
            let file = match open() {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // `logs/` not made yet: 0750, as step 1 makes it.
                    if let Some(dir) = self.path.parent() {
                        std::os::unix::fs::DirBuilderExt::mode(
                            fs::DirBuilder::new().recursive(true),
                            0o750,
                        )
                        .create(dir)?;
                    }
                    open()?
                }
                other => other?,
            };
            self.size = file.metadata()?.len();
            self.file = Some(file);
        }
        self.file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("log not open"))
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        self.file = None;
        let numbered = |n: usize| PathBuf::from(format!("{}.{n}", self.path.display()));
        let _ = fs::remove_file(numbered(self.keep));
        for n in (1..self.keep).rev() {
            let from = numbered(n);
            if from.exists() {
                fs::rename(&from, numbered(n + 1))?;
            }
        }
        fs::rename(&self.path, numbered(1))?;
        self.size = 0;
        Ok(())
    }

    /// Best effort: a log that cannot be written never stops the service.
    pub(crate) fn write(&mut self, bytes: &[u8]) {
        let result = (|| {
            let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            if self.size > 0 && self.size.saturating_add(len) > self.max {
                self.rotate()?;
            }
            let file = self.open()?;
            file.write_all(bytes)?;
            self.size = self.size.saturating_add(len);
            Ok::<(), std::io::Error>(())
        })();
        if let Err(error) = result {
            tracing::warn!(%error, path = %self.path.display(), "could not write a service log");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ServiceEvent, Step, translate};
    use andromeda_executor::spawner::ProcessEvent;

    /// A terminal event on a service's connection fails the service; the
    /// apt channel's events are skipped; the end of the connection fails it.
    #[test]
    fn a_terminal_event_is_a_protocol_error() {
        let mut pid = None;
        for event in [
            ProcessEvent::Pty(b"x".to_vec()),
            ProcessEvent::PtyWritten(1),
        ] {
            assert!(matches!(
                translate(Some(event), &mut pid),
                Step::ProtocolError(why) if why.starts_with("protocol error")
            ));
        }
        assert!(matches!(
            translate(None, &mut pid),
            Step::Emit(ServiceEvent::Failed(_))
        ));
        assert!(matches!(
            translate(Some(ProcessEvent::Stdout(b"hi".to_vec())), &mut pid),
            Step::Emit(ServiceEvent::Output { stderr: false, bytes }) if bytes == b"hi"
        ));
    }
}
