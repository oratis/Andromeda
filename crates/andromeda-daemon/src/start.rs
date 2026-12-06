//! Startup step 13 (T04 §4.3; T04-6 part 2).
//!
//! Owners of the startup steps still pending (coordinator, 2026-12-06):
//! - step 7 (the helper and the posture): Track B, T07. Its helper link
//!   (`posture::HelperLink`, which reconnects) is what step 13 spawns
//!   through (`impl Launch for HelperLink`), and its posture changes
//!   restart the services when personal mounts appear (T06 §4.14);
//! - the rest of step 8 (the boot counter, the fallback, recovery,
//!   factory updates): Track B's T08 stack;
//! - steps 10–11 (the model gateway and LISA's token): Track C, T05,
//!   through [`crate::gateway::LisaEnvSource`]; until they land,
//!   `gateway::NoGateway` stands in and `lisa` waits;
//! - step 13 (this module) and step 14 (the scheduler, T04-9): Track A.
//!
//! Step 13 ([`start_services`]) runs the supervisor over the built-in
//! `lisa` (T11 §4.2.2) and the current generation's
//! `harness/services/*.toml`, registers what safe mode holds as `failed`
//! (T04-12) and, during an emergency stop, everything as `stopped`, and
//! builds each request with [`KernelRequests`]: LISA's environment is new
//! for every start (T11 §4.2.3, with a token rotated by step 11), after
//! T11 §4.2.4's preflight P1 ([`InstalledLisa`]). [`KernelStopHooks`] is
//! what an emergency stop and its resume do to the services (T04-8).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use andromeda_core::{NetworkNeed, Paths};
use andromeda_executor::proto::{HelperCapabilities, Requirements, SpawnId, SpawnRequest};
use andromeda_harness::{ServiceAccount, ServiceManifest, ServiceSource};
use andromeda_lisa::launch;

use crate::gateway::LisaEnvSource;
use crate::safe_mode::{AtStart, SafeMode};
use crate::stop::{HookFuture, StopHooks};
use crate::supervisor::{
    BasicRequests, BoxFut, Launch, Parked, RequestError, STOPPED_DETAIL, ServiceAudit,
    ServiceRequests, ServiceState, Supervisor, SupervisorConfig,
};

/// Step 13 spawns through step 7's link: whichever helper client is
/// connected at that moment. While none is, the spawn answers that the
/// helper is unavailable, which the supervisor waits out (the longest
/// backoff, not a crash), so the services come up when the helper
/// connects or comes back.
///
/// Each spawn requires what that helper reports it has ([`requirements`]
/// over the link's capabilities, which the link publishes before the
/// client they belong to), so a helper that connects after step 13, or
/// comes back with less, is held to its own report.
impl Launch for crate::posture::HelperLink {
    fn spawn(
        &self,
        request: SpawnRequest,
    ) -> BoxFut<'_, Result<crate::supervisor::ServiceProcess, String>> {
        let client = self.current();
        let request = require_reported(request, self.capabilities().as_deref());
        Box::pin(async move {
            let Some(client) = client else {
                return Err("no privileged helper is connected".into());
            };
            Launch::spawn(&*client, request).await
        })
    }
}

/// The built-in `lisa` service (T11 §4.2.2): `serve --web` from the
/// installed package, in the workspace, critical, ready when
/// `GET 127.0.0.1:5757/healthz` answers, stopped with TERM and 10 s.
///
/// # Errors
/// The install paths do not make a valid manifest (not UTF-8).
pub fn lisa_manifest(paths: &Paths) -> Result<ServiceManifest, String> {
    let quote = |s: &str| serde_json::to_string(s).unwrap_or_default();
    let argv: Vec<String> = launch::argv(paths).iter().map(|a| quote(a)).collect();
    let cwd = launch::cwd(paths);
    let cwd = cwd.to_str().ok_or("the workspace path is not UTF-8")?;
    let text = format!(
        "schema = 1\nname = \"{name}\"\naccount = \"harness\"\nargv = [{argv}]\ncwd = {cwd}\n\
         restart = \"always\"\ncritical = true\n\
         [ready]\nkind = \"http\"\ntarget = {target}\ntimeout_seconds = {timeout}\n\
         [stop]\nsignal = \"{signal}\"\ngrace_seconds = {grace}\n",
        name = launch::SERVICE,
        argv = argv.join(", "),
        cwd = quote(cwd),
        target = quote(&launch::ready_target()),
        timeout = launch::READY_TIMEOUT_SECONDS,
        signal = launch::STOP_SIGNAL,
        grace = launch::STOP_GRACE_SECONDS,
    );
    ServiceManifest::parse("lib/services/lisa.toml", &text, ServiceSource::Builtin)
        .map_err(|e| e.to_string())
}

/// The current generation's services (`harness/services/*.toml`, by file
/// name). One that does not parse is left out and logged: T08 validated
/// the generation, so this is not expected, and LISA still starts.
#[must_use]
pub fn generation_services(paths: &Paths) -> Vec<ServiceManifest> {
    let dir = paths.harness_view().join("services");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut files: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .collect();
    files.sort();
    files
        .iter()
        .filter_map(|path| {
            let name = path.file_name()?.to_str()?;
            let shown = format!("harness/services/{name}");
            let parsed = std::fs::read_to_string(path)
                .map_err(|e| e.to_string())
                .and_then(|text| {
                    ServiceManifest::parse(&shown, &text, ServiceSource::Generation)
                        .map_err(|e| e.to_string())
                });
            parsed
                .inspect_err(|e| tracing::error!(service = %shown, error = %e, "service left out"))
                .ok()
        })
        .collect()
}

/// What each spawn requires: every isolation mechanism the helper
/// reported it has (a mechanism that stops working then fails the spawn
/// instead of running a service without it).
#[must_use]
pub fn requirements(caps: &HelperCapabilities) -> Requirements {
    Requirements {
        landlock: caps.landlock.fs,
        seccomp: caps.seccomp.available,
        cgroup: caps.cgroup.delegated,
    }
}

/// A request held to what the connected helper reports (`caps`): it
/// requires every mechanism there and no other. Without a report it is
/// left as built.
#[must_use]
pub fn require_reported(
    mut request: SpawnRequest,
    caps: Option<&HelperCapabilities>,
) -> SpawnRequest {
    if let Some(caps) = caps {
        request.require = requirements(caps);
    }
    request
}

/// T11 §4.2.4's checks before each start of `lisa` that `andromedad` can
/// make (P1 now; P2–P4 are T08's drift checks and come with them).
pub trait LisaPreflight: Send + Sync + 'static {
    /// # Errors
    /// Why this start must not happen ([`RequestError::Fatal`]).
    fn check(&self, paths: &Paths) -> BoxFut<'_, Result<(), String>>;
}

/// P1: the installed `package.json` is the locked LISA version and
/// `node --version` the locked Node (T11 §4.2.4, `launch::check_installed`).
#[derive(Debug, Clone, Copy, Default)]
pub struct InstalledLisa;

/// How long `node --version` may take.
pub const NODE_VERSION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

impl LisaPreflight for InstalledLisa {
    fn check(&self, paths: &Paths) -> BoxFut<'_, Result<(), String>> {
        let package = launch::lisa_package(paths).join("package.json");
        let node = launch::node_binary(paths);
        Box::pin(async move {
            let package_json = std::fs::read(&package)
                .map_err(|e| format!("preflight P1: cannot read {}: {e}", package.display()))?;
            let run = tokio::task::spawn_blocking(move || {
                std::process::Command::new(&node)
                    .arg("--version")
                    .env_clear()
                    .stdin(std::process::Stdio::null())
                    .output()
                    .map_err(|e| format!("preflight P1: cannot run {}: {e}", node.display()))
            });
            let output = tokio::time::timeout(NODE_VERSION_TIMEOUT, run)
                .await
                .map_err(|_| "preflight P1: `node --version` did not answer".to_owned())?
                .map_err(|e| format!("preflight P1: {e}"))??;
            let version = String::from_utf8_lossy(&output.stdout);
            launch::check_installed(&launch::Lock::shipped(), &package_json, &version)
                .map_err(|e| e.to_string())
        })
    }
}

/// Step 13's request builder: T06 §4.3.4's request for every service
/// (no network for a generation's service), and for `lisa` the gateway
/// only and T11 §4.2.3's environment, built anew for each start after
/// T11 §4.2.4's preflight. While an emergency stop is in force nothing is
/// built (a start then waits, not counted, until the resume).
pub struct KernelRequests {
    pub basic: BasicRequests,
    pub paths: Paths,
    pub lisa: Arc<dyn LisaEnvSource>,
    pub preflight: Arc<dyn LisaPreflight>,
    /// The emergency stop's flag.
    pub stopped: Arc<AtomicBool>,
}

/// The built-in `lisa`: only it may run as the harness account.
fn is_lisa(service: &ServiceManifest) -> bool {
    service.source == ServiceSource::Builtin
        && service.account == ServiceAccount::Harness
        && service.name.as_str() == launch::SERVICE
}

impl ServiceRequests for KernelRequests {
    fn request(
        &self,
        service: &ServiceManifest,
        spawn_id: SpawnId,
    ) -> BoxFut<'_, Result<SpawnRequest, RequestError>> {
        let mut request = self.basic.plain(service, spawn_id);
        let lisa = is_lisa(service);
        Box::pin(async move {
            if self.stopped.load(Ordering::SeqCst) {
                return Err(RequestError::Unavailable(STOPPED_DETAIL.into()));
            }
            if !lisa {
                request.network = NetworkNeed::None;
                return Ok(request);
            }
            self.preflight
                .check(&self.paths)
                .await
                .map_err(RequestError::Fatal)?;
            let env = self
                .lisa
                .for_next_start()
                .await
                .map_err(RequestError::Unavailable)?;
            let unset: Vec<&str> = env.unset.iter().map(String::as_str).collect();
            request.env = launch::environment(&self.paths, &env.set, &unset, &env.web_token)
                .map_err(|e| RequestError::Refused(e.to_string()))?;
            request.network = NetworkNeed::GatewayOnly;
            Ok(request)
        })
    }

    /// T11 §4.2.2: LISA's token goes when LISA stops, fails or is held.
    fn ended(&self, service: &ServiceManifest) -> BoxFut<'_, ()> {
        let lisa = is_lisa(service);
        Box::pin(async move {
            if lisa && let Err(error) = self.lisa.revoke().await {
                tracing::warn!(%error, "LISA's gateway token could not be revoked");
            }
        })
    }
}

/// T06 §4.14 (step 13): a posture that brings personal mounts the one before did not
/// have restarts the running services, so none keeps a view of the file
/// system from before (step 7's `PostureState::changes`). Services that are
/// failed or stopped stay so.
#[must_use = "the watcher runs until the posture's sender is dropped; abort it to stop it sooner"]
pub fn restart_on_new_mounts(
    mut changes: tokio::sync::watch::Receiver<Option<crate::posture::PostureChange>>,
    supervisor: Arc<Supervisor>,
) -> tokio::task::JoinHandle<()> {
    use crate::supervisor::ServiceState;
    // The posture in force at the start is not a change for the services
    // that start under it.
    changes.borrow_and_update();
    tokio::spawn(async move {
        while changes.changed().await.is_ok() {
            let mounts = changes
                .borrow_and_update()
                .as_ref()
                .map_or(0, |c| c.new_personal_mounts.len());
            if mounts == 0 {
                continue;
            }
            for service in supervisor.status() {
                if matches!(service.state, ServiceState::Ready | ServiceState::Starting) {
                    tracing::info!(service = %service.name, mounts, "new personal mounts: restarting");
                    let _ = supervisor
                        .restart_because(&service.name, "posture_changed")
                        .await;
                }
            }
        }
    })
}

/// What step 13 starts from.
pub struct ServicesStart<'a> {
    pub paths: &'a Paths,
    pub deployment_profile: &'a str,
    pub cfg: SupervisorConfig,
    /// The helper's client; `None`: nothing starts.
    pub launch: Option<Arc<dyn Launch>>,
    pub requirements: Requirements,
    pub lisa: Arc<dyn LisaEnvSource>,
    pub preflight: Arc<dyn LisaPreflight>,
    pub audit: Arc<dyn ServiceAudit>,
    /// What safe mode holds at this start (T04-12).
    pub held: &'a AtStart,
    /// The emergency stop's flag: while it is set, every service is
    /// registered `stopped` and started by the resume (T04 §4.3, §4.9).
    pub stopped: Arc<AtomicBool>,
    pub logs_dir: &'a Path,
}

/// Why step 13 started no supervisor, or the supervisor it started.
pub enum Services {
    /// The supervisor, and the services it registered without starting.
    Started(Arc<Supervisor>, BTreeMap<String, Parked>),
    /// No helper (step 7): nothing can be spawned.
    NoHelper,
    /// Not even `lisa` makes a valid set (a defect of this build).
    Failed(String),
}

impl std::fmt::Debug for Services {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Started(_, parked) => write!(f, "Started({parked:?})"),
            Self::NoHelper => f.write_str("NoHelper"),
            Self::Failed(e) => write!(f, "Failed({e})"),
        }
    }
}

/// Startup step 13: the supervisor over `lisa` and the generation's
/// services. Every service is registered, so `/v2/services` lists it and
/// a restart reaches it: a critical service safe mode holds is listed
/// `failed` and only an operator's restart starts it (F07 §3.3); during an
/// emergency stop every service is listed `stopped` until the resume. If
/// the generation's services do not form a valid set (a cycle, a missing
/// dependency), they are left out and `lisa` starts alone.
#[must_use]
pub fn start_services(s: &ServicesStart<'_>) -> Services {
    let Some(launch) = &s.launch else {
        return Services::NoHelper;
    };
    let held = |name: &str| match s.held {
        AtStart::Normal | AtStart::Recovered => false,
        AtStart::Held(Some(names)) => names.iter().any(|n| n == name),
        // The marker cannot be read: every critical service is held.
        AtStart::Held(None) => true,
    };
    let lisa = match lisa_manifest(s.paths) {
        Ok(lisa) => vec![lisa],
        Err(e) => {
            tracing::error!(error = %e, "the built-in lisa service cannot be described");
            vec![]
        }
    };
    let generation = generation_services(s.paths);
    let stopped = s.stopped.load(Ordering::SeqCst);
    let parked = |list: &[ServiceManifest]| -> BTreeMap<String, Parked> {
        list.iter()
            .filter_map(|m| {
                let name = m.name.as_str();
                if m.critical && held(name) {
                    tracing::warn!(service = name, "held by safe mode: registered, not started");
                    Some((name.to_owned(), Parked::Held))
                } else if stopped {
                    Some((name.to_owned(), Parked::Stopped))
                } else {
                    None
                }
            })
            .collect()
    };
    let requests: Arc<dyn ServiceRequests> = Arc::new(KernelRequests {
        basic: BasicRequests {
            path: "/usr/local/bin:/usr/bin:/bin".into(),
            network: NetworkNeed::None,
            require: s.requirements,
        },
        paths: s.paths.clone(),
        lisa: Arc::clone(&s.lisa),
        preflight: Arc::clone(&s.preflight),
        stopped: Arc::clone(&s.stopped),
    });
    let start = |services: Vec<ServiceManifest>| {
        let parked = parked(&services);
        Supervisor::start_parked(
            services,
            s.deployment_profile,
            launch,
            &requests,
            &s.audit,
            &s.cfg,
            s.logs_dir,
            &parked,
        )
        .map(|sup| Services::Started(Arc::new(sup), parked))
    };
    let all: Vec<ServiceManifest> = lisa.iter().cloned().chain(generation).collect();
    match start(all) {
        Ok(started) => started,
        Err(e) => {
            tracing::error!(error = %e, "the generation's services are left out");
            start(lisa).unwrap_or_else(|e| {
                tracing::error!(error = %e, "no service could be started");
                Services::Failed(e.to_string())
            })
        }
    }
}

/// The emergency stop's hooks in production (T04-8, T04 §4.9): what a stop
/// and a resume do to step 13's services. The helper's `kill_all` and
/// `unblock` come with step 7's link, and the gateway's switch with steps
/// 10–11's gateway; until then those hooks do nothing.
pub struct KernelStopHooks {
    supervisor: Arc<Supervisor>,
    safe_mode: SafeMode,
    /// What the stop stopped, and what step 13 registered stopped during
    /// one: what the resume starts again.
    stopped: StdMutex<BTreeSet<String>>,
}

impl KernelStopHooks {
    /// The hooks over `supervisor`; `parked` is what step 13 registered
    /// without starting (only the `stopped` ones are the resume's).
    #[must_use]
    pub fn new(
        supervisor: Arc<Supervisor>,
        safe_mode: SafeMode,
        parked: &BTreeMap<String, Parked>,
    ) -> Self {
        let stopped = parked
            .iter()
            .filter(|(_, p)| **p == Parked::Stopped)
            .map(|(name, _)| name.clone())
            .collect();
        Self {
            supervisor,
            safe_mode,
            stopped: StdMutex::new(stopped),
        }
    }

    fn stopped(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.stopped.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl StopHooks for KernelStopHooks {
    fn gateway(&self, _stopped: bool) -> HookFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    fn kill_agents(&self) -> HookFuture<'_, Result<u64, String>> {
        Box::pin(async { Ok(0) })
    }

    /// Every service that runs or would run is stopped (TERM, then KILL
    /// after its grace) and remembered for the resume.
    fn stop_services(&self) -> HookFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let running = self
                .supervisor
                .status()
                .into_iter()
                .filter(|s| !matches!(s.state, ServiceState::Stopped | ServiceState::Failed));
            let names: Vec<String> = running.map(|s| s.name).collect();
            self.stopped().extend(names);
            self.supervisor.stop_all().await;
            Ok(())
        })
    }

    fn kill_harness(&self) -> HookFuture<'_, Result<u64, String>> {
        Box::pin(async { Ok(0) })
    }

    /// Step 13 again for what the stop stopped, never a critical service
    /// safe mode holds now (F07 §6), whatever it held at the start.
    fn resume(&self) -> HookFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let names = std::mem::take(&mut *self.stopped());
            let critical: BTreeSet<String> = self
                .supervisor
                .status()
                .into_iter()
                .filter(|s| s.critical)
                .map(|s| s.name)
                .collect();
            let safe = self.safe_mode.health();
            for name in names {
                let holds = safe.active
                    && critical.contains(&name)
                    && safe.service.as_ref().is_none_or(|s| *s == name);
                if holds {
                    tracing::warn!(service = %name, "held by safe mode: not started by the resume");
                    continue;
                }
                self.supervisor.restart(&name).await;
            }
            Ok(())
        })
    }
}
