//! Startup step 13, and what it takes from steps 7 and 10–11 (T04 §4.3;
//! T04-6 part 2).
//!
//! Owners of the startup steps still pending (coordinator, 2026-12-06):
//! - step 7 (the helper and the posture): Track B, T07;
//! - the rest of step 8 (the boot counter, the fallback, recovery,
//!   factory updates): Track B's T08 stack;
//! - steps 10–11 (the model gateway and LISA's token): Track C, T05;
//! - step 13 (this module) and step 14 (the scheduler, T04-9): Track A.
//!
//! [`HelperStart`] and [`GatewayStart`] are the contract between those
//! steps and step 13. Until steps 7 and 10–11 land, [`helper_unavailable`]
//! and [`NoGateway`] stand in. With no helper, step 13 starts nothing, as
//! T04 §4.3 row 7 says: the kernel runs, every execution answers
//! `sandbox_unavailable`.
//!
//! Step 13 ([`start_services`]) runs the supervisor over the built-in
//! `lisa` (T11 §4.2.2) and the current generation's
//! `harness/services/*.toml`, leaves out what safe mode holds (T04-12),
//! and builds each request with [`KernelRequests`]: LISA's environment is
//! new for every start (T11 §4.2.3, with a token rotated by step 11).

use std::path::Path;
use std::sync::Arc;

use andromeda_core::{IsolationAttestation, NetworkNeed, Paths, Posture};
use andromeda_executor::proto::{HelperCapabilities, Requirements, SpawnId, SpawnRequest};
use andromeda_executor::spawner::SpawnerClient;
use andromeda_harness::{ServiceAccount, ServiceManifest, ServiceSource};
use andromeda_lisa::launch;
use chrono::{DateTime, Utc};

use crate::safe_mode::AtStart;
use crate::supervisor::{
    BasicRequests, BoxFut, Launch, RequestError, ServiceAudit, ServiceRequests, Supervisor,
    SupervisorConfig,
};

/// Startup step 7's result (T04 §4.3). It never fails the start: a helper
/// that cannot be reached means a degraded posture, and every execution
/// answers `sandbox_unavailable`.
pub struct HelperStart {
    /// `None` when the helper could not be reached or the handshake failed.
    pub helper: Option<HelperHandle>,
    /// Determined after the handshake; `posture.determined` is written.
    pub posture: Arc<Posture>,
    pub posture_digest: String,
}

impl std::fmt::Debug for HelperStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HelperStart")
            .field("helper", &self.helper.is_some())
            .field("posture_digest", &self.posture_digest)
            .finish_non_exhaustive()
    }
}

/// The handshaken helper.
pub struct HelperHandle {
    /// The supervisor's `Launch`, and `/v2/exec`'s `ExecService` client.
    pub client: Arc<SpawnerClient>,
    /// `HelloOk.capabilities`.
    pub capabilities: Arc<HelperCapabilities>,
    /// What T02 is told it may rely on (`IsolationFacts`).
    pub executor: Arc<IsolationAttestation>,
    pub harness: Arc<IsolationAttestation>,
}

/// Until step 7 lands: no helper, and the pending posture (the strictest
/// one, `kernel::pending_posture`). Its digest cannot fail (a fixed
/// value); if it ever did, the empty digest matches no envelope, and
/// every decision is refused as stale (fail closed).
#[must_use]
pub fn helper_unavailable(now: DateTime<Utc>) -> HelperStart {
    let posture = crate::kernel::pending_posture(now);
    let posture_digest = posture.digest().unwrap_or_default();
    HelperStart {
        helper: None,
        posture: Arc::new(posture),
        posture_digest,
    }
}

/// LISA's environment for one start (T11 §4.2.3): T05's `LisaModelEnv`
/// resolved with a token issued for this start, and the kernel secret
/// `lisa_web_token`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LisaEnv {
    pub set: Vec<(String, String)>,
    pub unset: Vec<String>,
    pub web_token: String,
}

/// Steps 10–11's part for step 13.
pub trait LisaEnvSource: Send + Sync + 'static {
    /// Before **every** start of `lisa`: a new gateway token (the previous
    /// one revoked) and the model environment resolved with it.
    ///
    /// # Errors
    /// The gateway cannot issue one now: that start waits (not a crash).
    fn for_next_start(&self) -> BoxFut<'_, Result<LisaEnv, String>>;
}

/// Until steps 10–11 land: no gateway, so LISA does not start.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoGateway;

impl LisaEnvSource for NoGateway {
    fn for_next_start(&self) -> BoxFut<'_, Result<LisaEnv, String>> {
        Box::pin(async { Err("the model gateway is not started (steps 10–11)".into()) })
    }
}

/// Steps 10–11's result for step 13.
#[derive(Clone)]
pub struct GatewayStart {
    pub lisa: Arc<dyn LisaEnvSource>,
}

impl std::fmt::Debug for GatewayStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayStart").finish_non_exhaustive()
    }
}

impl GatewayStart {
    #[must_use]
    pub fn unavailable() -> Self {
        Self {
            lisa: Arc::new(NoGateway),
        }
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
