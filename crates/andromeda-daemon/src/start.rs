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
//! `harness/services/*.toml`, leaves out what safe mode holds (T04-12),
//! and builds each request with [`KernelRequests`]: LISA's environment is
//! new for every start (T11 §4.2.3, with a token rotated by step 11).

use std::path::Path;
use std::sync::Arc;

use andromeda_core::{NetworkNeed, Paths};
use andromeda_executor::proto::{HelperCapabilities, Requirements, SpawnId, SpawnRequest};
use andromeda_harness::{ServiceAccount, ServiceManifest, ServiceSource};
use andromeda_lisa::launch;

use crate::gateway::LisaEnvSource;
use crate::safe_mode::AtStart;
use crate::supervisor::{
    BasicRequests, BoxFut, Launch, RequestError, ServiceAudit, ServiceRequests, Supervisor,
    SupervisorConfig,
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

/// Step 13's request builder: T06 §4.3.4's request for every service
/// (no network for a generation's service), and for `lisa` the gateway
/// only and T11 §4.2.3's environment, built anew for each start.
pub struct KernelRequests {
    pub basic: BasicRequests,
    pub paths: Paths,
    pub lisa: Arc<dyn LisaEnvSource>,
}

impl ServiceRequests for KernelRequests {
    fn request(
        &self,
        service: &ServiceManifest,
        spawn_id: SpawnId,
    ) -> BoxFut<'_, Result<SpawnRequest, RequestError>> {
        let mut request = self.basic.plain(service, spawn_id);
        // Only the built-in service may run as the harness account.
        let is_lisa = service.source == ServiceSource::Builtin
            && service.account == ServiceAccount::Harness
            && service.name.as_str() == launch::SERVICE;
        Box::pin(async move {
            if !is_lisa {
                request.network = NetworkNeed::None;
                return Ok(request);
            }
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
    pub audit: Arc<dyn ServiceAudit>,
    /// What safe mode holds at this start (T04-12).
    pub held: &'a AtStart,
    /// `kernel/stopped`: steps 13 and 14 are skipped (T04 §4.3).
    pub stopped: bool,
    pub logs_dir: &'a Path,
}

/// Why step 13 started no supervisor, or the supervisor it started.
pub enum Services {
    Started(Arc<Supervisor>),
    /// No helper (step 7): nothing can be spawned.
    NoHelper,
    /// The emergency stop is in force.
    Stopped,
    /// Not even `lisa` makes a valid set (a defect of this build).
    Failed(String),
}

impl std::fmt::Debug for Services {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Started(_) => f.write_str("Started"),
            Self::NoHelper => f.write_str("NoHelper"),
            Self::Stopped => f.write_str("Stopped"),
            Self::Failed(e) => write!(f, "Failed({e})"),
        }
    }
}

/// Startup step 13: the supervisor over `lisa` and the generation's
/// services, less those safe mode holds. If the generation's services do
/// not form a valid set (a cycle, a missing dependency), they are left
/// out and `lisa` starts alone.
#[must_use]
pub fn start_services(s: &ServicesStart<'_>) -> Services {
    if s.stopped {
        return Services::Stopped;
    }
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
    let keep = |list: Vec<ServiceManifest>| -> Vec<ServiceManifest> {
        list.into_iter()
            .filter(|m| {
                let kept_out = m.critical && held(m.name.as_str());
                if kept_out {
                    tracing::warn!(service = %m.name.as_str(), "held by safe mode: not started");
                }
                !kept_out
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
    });
    let start = |services| {
        Supervisor::start(
            services,
            s.deployment_profile,
            launch,
            &requests,
            &s.audit,
            &s.cfg,
            s.logs_dir,
        )
    };
    let all: Vec<ServiceManifest> = lisa.iter().cloned().chain(generation).collect();
    match start(keep(all)) {
        Ok(sup) => Services::Started(Arc::new(sup)),
        Err(e) => {
            tracing::error!(error = %e, "the generation's services are left out");
            match start(keep(lisa)) {
                Ok(sup) => Services::Started(Arc::new(sup)),
                Err(e) => {
                    tracing::error!(error = %e, "no service could be started");
                    Services::Failed(e.to_string())
                }
            }
        }
    }
}
