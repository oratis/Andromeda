//! Startup step 13 (T04 §4.3; T04-6 part 2).
//!
//! Owners of the startup steps still pending (coordinator, 2026-12-06):
//! - step 7 (the helper and the posture): Track B, T07. Its helper link
//!   (`posture::HelperLink`, which reconnects) is what step 13 spawns
//!   through (`impl Launch for HelperLink`), and its posture changes
//!   restart the services when personal mounts appear (T06 §4.14);
//! - the rest of step 8 (the boot counter, the fallback, recovery,
//!   factory updates): Track B's T08 stack;
//! - step 13 (this module) and step 14 (the scheduler, T04-9): Track A.
//!
//! Steps 10–11 hand step 13 [`crate::gateway::LisaEnvSource`]
//! (`gateway::LisaTokens`): a new token for every start of `lisa`.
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
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use andromeda_core::{NetworkNeed, Paths};
use andromeda_executor::proto::{Account, HelperCapabilities, Requirements, SpawnId, SpawnRequest};
use andromeda_harness::{ServiceAccount, ServiceManifest, ServiceSource};
use andromeda_lisa::launch;

use crate::gateway::LisaEnvSource;
use crate::safe_mode::{AtStart, SafeMode};
use crate::stop::{HookFuture, StopHooks};
use crate::supervisor::{
    BasicRequests, BoxFut, Launch, OnCritical, Parked, RequestError, STOPPED_DETAIL, ServiceAudit,
    ServiceRequests, ServiceState, Supervisor, SupervisorConfig,
};

/// Step 13 spawns through step 7's link: whichever helper client is
/// connected at that moment. While none is, the spawn answers that the
/// helper is unavailable, which the supervisor waits out (the longest
/// backoff, not a crash), so the services come up when the helper
/// connects or comes back.
///
/// Fail closed (T06 §4.14; #320 review): a spawn requires everything the
/// request was built with (step 13's floor), everything this connection's
/// handshake reported and everything the helper reports now
/// ([`require_reported`]). A push, or a selftest a process broke, can
/// only add to that. When the helper no longer reports one of them, the
/// spawn waits, with the mechanisms named ([`missing`]), instead of
/// running without it.
impl Launch for crate::posture::HelperLink {
    fn spawn(
        &self,
        mut request: SpawnRequest,
    ) -> BoxFut<'_, Result<crate::supervisor::ServiceProcess, String>> {
        let client = self.current();
        // The connection's own handshake is its floor; the latest report
        // (pushes included) only adds, and says what is missing now.
        let handshake = self.handshake();
        let now = self.reported();
        request.require = require_reported(request.require, handshake.as_deref(), now.as_deref());
        let lacking = now.as_deref().map(|caps| missing(request.require, caps));
        Box::pin(async move {
            let Some(client) = client else {
                return Err("no privileged helper is connected".into());
            };
            if let Some(lacking) = lacking.filter(|l| !l.is_empty()) {
                return Err(format!(
                    "the helper no longer reports {} (required): waiting for it",
                    lacking.join(", ")
                ));
            }
            Launch::spawn(&*client, request).await
        })
    }
}

/// The built-in `lisa` service (T11 §4.2.2): `serve --web` from the
/// installed package, in the workspace, critical, ready when
/// `GET 127.0.0.1:5757/healthz` answers, stopped with TERM and the
/// deployment's `[supervisor] stop_grace_seconds` (10 s, as here; the
/// supervisor applies it).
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

/// What a spawn through the link requires: `built` (what the request was
/// built with: step 13's floor) and every mechanism the connection's
/// `handshake` or its `current` report has. Never less than any of them.
#[must_use]
pub fn require_reported(
    built: Requirements,
    handshake: Option<&HelperCapabilities>,
    current: Option<&HelperCapabilities>,
) -> Requirements {
    [handshake, current]
        .into_iter()
        .flatten()
        .map(requirements)
        .fold(built, |a, b| Requirements {
            landlock: a.landlock || b.landlock,
            seccomp: a.seccomp || b.seccomp,
            cgroup: a.cgroup || b.cgroup,
        })
}

/// The mechanisms `require` needs that the helper's report `caps` lacks.
#[must_use]
pub fn missing(require: Requirements, caps: &HelperCapabilities) -> Vec<&'static str> {
    let have = requirements(caps);
    [
        (require.landlock && !have.landlock, "landlock"),
        (require.seccomp && !have.seccomp, "seccomp"),
        (require.cgroup && !have.cgroup, "cgroup"),
    ]
    .into_iter()
    .filter_map(|(lacks, name)| lacks.then_some(name))
    .collect()
}

/// What each service's last spawn hid (T06 §4.14): the personal mounts in
/// its `hidden_paths`. [`restart_on_new_mounts`] restarts a running
/// service whose last spawn did not hide every personal mount there is
/// now.
#[derive(Debug, Default)]
pub struct HiddenAtSpawn(StdMutex<BTreeMap<String, BTreeSet<PathBuf>>>);

impl HiddenAtSpawn {
    fn record(&self, service: &str, hidden: &[PathBuf]) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(service.to_owned(), hidden.iter().cloned().collect());
    }

    /// What `service`'s last spawn hid; nothing before its first.
    #[must_use]
    pub fn of(&self, service: &str) -> BTreeSet<PathBuf> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(service)
            .cloned()
            .unwrap_or_default()
    }
}

/// The posture in force, as the kernel context has it.
pub type CurrentPosture = Arc<dyn Fn() -> Arc<andromeda_core::Posture> + Send + Sync>;

/// T11 §4.2.4's checks before each start of `lisa` that `andromedad` can
/// make: P1 ([`InstalledLisa`]), and in production P2–P4 too
/// (`drift::KernelPreflight`, T08 §4.9's drift check).
pub trait LisaPreflight: Send + Sync + 'static {
    /// Every check, as one reason: what a scheduled run is skipped with.
    ///
    /// # Errors
    /// Why this start must not happen.
    fn check(&self, paths: &Paths) -> BoxFut<'_, Result<(), String>>;

    /// The same checks for step 13, each failing as T11 §4.2.4 says: a
    /// wait ([`RequestError::Unavailable`]), a counted failure
    /// ([`RequestError::Refused`]) or fatal ([`RequestError::Fatal`]).
    /// By default [`LisaPreflight::check`]'s refusal is fatal, as P1's is.
    ///
    /// # Errors
    /// Why this start must not happen, and how it fails.
    fn before_start(&self, paths: &Paths) -> BoxFut<'_, Result<(), RequestError>> {
        let checked = self.check(paths);
        Box::pin(async move { checked.await.map_err(RequestError::Fatal) })
    }
}

/// The reason a request was refused with, whatever the kind.
#[must_use]
pub fn reason(error: &RequestError) -> &str {
    match error {
        RequestError::Unavailable(why) | RequestError::Refused(why) | RequestError::Fatal(why) => {
            why
        }
    }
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
    /// The posture each request is built under.
    pub posture: CurrentPosture,
    /// What each spawn hid, for [`restart_on_new_mounts`].
    pub hidden: Arc<HiddenAtSpawn>,
    /// Step 10's egress proxy: `lisa` gets a `harness-*` credential of its
    /// own for each start (T06 §4.9.3; coordinator 2026-12-13, T11 §9
    /// #13). A generation's service gets none: it has no network in
    /// v0.2.0. `None`: no proxy, no proxy variables.
    pub egress: Option<andromeda_executor::EgressConfig>,
    /// The `harness-*` credential of the `lisa` spawn in progress.
    pub issued: HarnessIssued,
}

/// The spawn whose `harness-*` credential is live: one at a time, revoked
/// before the next start's is issued and whenever the attempt ends.
///
/// `ended` does not name the attempt, so revoking takes whatever spawn is
/// recorded. That relies on the supervisor running a service's attempts
/// one after another: `Service::after` calls `ended` before the next
/// attempt's `request` (#404 review). An end processed after the next
/// start's request would revoke the new spawn's credential: safe (LISA's
/// proxied requests get 407 until its next start), but an outage.
#[derive(Debug, Default)]
pub struct HarnessIssued(std::sync::Mutex<Option<SpawnId>>);

impl HarnessIssued {
    /// Revoke the live credential, if any, in `table`.
    fn revoke(&self, table: &andromeda_executor::egress::CredentialTable) {
        let spawn = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(spawn) = spawn {
            table.revoke(andromeda_executor::egress::CredentialKind::Harness, spawn);
        }
    }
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
        let name = service.name.as_str().to_owned();
        let tool = service.account == ServiceAccount::Tool;
        Box::pin(async move {
            if self.stopped.load(Ordering::SeqCst) {
                return Err(RequestError::Unavailable(STOPPED_DETAIL.into()));
            }
            // T06 §4.11, §4.14: a tool service never sees personal data.
            // Every tool profile hides personal mounts (the executor
            // refuses one that does not), and a service has no grant that
            // could unhide one, so it hides them all. `lisa`'s profile
            // (`service-lisa`) does not hide them: nothing to hide there.
            if tool {
                request
                    .hidden_paths
                    .clone_from(&(self.posture)().personal_mounts);
            }
            self.hidden.record(&name, &request.hidden_paths);
            if !lisa {
                request.network = NetworkNeed::None;
                return Ok(request);
            }
            // T11 §4.2.4: P1, then P2–P4 in production, before a token
            // is issued.
            self.preflight.before_start(&self.paths).await?;
            let env = self.lisa.for_next_start().await.map_err(|e| match e {
                crate::gateway::LisaEnvError::Unavailable(why) => RequestError::Unavailable(why),
                crate::gateway::LisaEnvError::Broken(why) => RequestError::Refused(why),
            })?;
            let unset: Vec<&str> = env.unset.iter().map(String::as_str).collect();
            request.env = launch::environment(&self.paths, &env.set, &unset, &env.web_token)
                .map_err(|e| RequestError::Refused(e.to_string()))?;
            request.network = NetworkNeed::GatewayOnly;
            // LISA's own proxied traffic (`web_search` and the rest of the
            // global fetch; its `web_fetch` resolves and pins addresses
            // itself, bypassing the proxy: T11 §4.4.3): a `harness-*`
            // credential for this spawn alone, the previous one revoked
            // first. Model calls stay on this host: NO_PROXY keeps the
            // loopback off the proxy for a client that honours it; one that
            // does not (LISA 016c44cf) sends its absolute-form request to
            // 7780, which serves its own origin as a gateway request (#403),
            // and every other loopback destination, CONNECT included, is
            // refused. Only the uppercase names; ALL_PROXY stays unset
            // (T05 §4.5.4).
            if let Some(egress) = &self.egress {
                self.issued.revoke(&egress.credentials);
                let andromeda_executor::envbuild::ProxyUrl(url) = egress.credentials.issue(
                    andromeda_executor::egress::CredentialKind::Harness,
                    spawn_id,
                    andromeda_executor::egress::EgressGrant::Live,
                    egress.listen,
                );
                *self
                    .issued
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(spawn_id);
                request.env.insert("HTTPS_PROXY".into(), url.clone());
                request.env.insert("HTTP_PROXY".into(), url);
                request
                    .env
                    .entry("NO_PROXY".into())
                    .or_insert_with(|| "127.0.0.1,localhost,::1".into());
            }
            Ok(request)
        })
    }

    /// T11 §4.2.2: LISA's token goes when LISA stops, fails or is held,
    /// and its `harness-*` credential with it (every end of an attempt
    /// comes here: an exit, a crash, a stop, a failure to start).
    fn ended(&self, service: &ServiceManifest) -> BoxFut<'_, ()> {
        let lisa = is_lisa(service);
        if lisa && let Some(egress) = &self.egress {
            self.issued.revoke(&egress.credentials);
        }
        Box::pin(async move {
            if lisa && let Err(error) = self.lisa.revoke().await {
                tracing::warn!(%error, "LISA's gateway token could not be revoked");
            }
        })
    }
    /// The kernel's stop flag: set before the stop's hooks run, cleared by
    /// the resume before it starts anything.
    fn stopping(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }
}

/// How long the mount watcher lets a burst of posture changes settle
/// before it restarts anything.
pub const MOUNT_SETTLE: std::time::Duration = std::time::Duration::from_secs(2);

/// T06 §4.14 (step 13): when the posture has personal mounts that a
/// running tool service's last spawn did not hide ([`HiddenAtSpawn`]), that
/// service is restarted, its new spawn hiding them, audited
/// `service.restarted{reason: "posture_changed"}`. What counts is the
/// mounts there are, not the change's `new_personal_mounts`, so a
/// re-evaluation that lists every mount as new (after an audit failure)
/// restarts nothing, and a mount that comes and goes restarts a service at
/// most once. Changes are let `settle` before acting. `lisa` (whose
/// profile does not hide personal mounts) and services that are failed
/// or stopped are left as they are.
#[must_use = "the watcher runs until the posture's sender is dropped; abort it to stop it sooner"]
pub fn restart_on_new_mounts(
    mut changes: tokio::sync::watch::Receiver<Option<crate::posture::PostureChange>>,
    supervisor: Arc<Supervisor>,
    hidden: Arc<HiddenAtSpawn>,
    settle: std::time::Duration,
) -> tokio::task::JoinHandle<()> {
    // The posture in force at the start is what the first spawns hide.
    changes.borrow_and_update();
    tokio::spawn(async move {
        while changes.changed().await.is_ok() {
            loop {
                tokio::select! {
                    more = changes.changed() => if more.is_err() { return },
                    () = tokio::time::sleep(settle) => break,
                }
            }
            let mounts: BTreeSet<PathBuf> = changes
                .borrow_and_update()
                .as_ref()
                .map(|c| c.posture.personal_mounts.iter().cloned().collect())
                .unwrap_or_default();
            for service in supervisor.status() {
                let running = matches!(service.state, ServiceState::Ready | ServiceState::Starting);
                if service.account != "tool" || !running {
                    continue;
                }
                let unhidden = mounts.difference(&hidden.of(&service.name)).count();
                if unhidden > 0 {
                    tracing::info!(service = %service.name, unhidden, "personal mounts it does not hide: restarting");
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
    /// The posture each request is built under.
    pub posture: CurrentPosture,
    /// What each spawn hid.
    pub hidden: Arc<HiddenAtSpawn>,
    /// Step 10's egress proxy, for `lisa`'s `harness-*` credential.
    pub egress: Option<andromeda_executor::EgressConfig>,
    pub audit: Arc<dyn ServiceAudit>,
    /// Safe mode's step 1, run by a failing critical service's own task
    /// before its failure is audited (T04-12, F07 §4.3).
    pub on_critical: Option<Arc<dyn OnCritical>>,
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
        posture: Arc::clone(&s.posture),
        hidden: Arc::clone(&s.hidden),
        egress: s.egress.clone(),
        issued: HarnessIssued::default(),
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
            s.on_critical.clone(),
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
/// and a resume do to step 13's services: the helper's `kill_all` and
/// `unblock` through step 7's link (with no helper connected they fail,
/// and the stop is recorded incomplete), and the gateway's switch
/// (`GatewayStop`, #315).
pub struct KernelStopHooks {
    supervisor: Arc<Supervisor>,
    safe_mode: SafeMode,
    /// Step 7's link: `kill_all` and `unblock` (T06 §4.12.8).
    helper: Option<crate::posture::HelperLink>,
    /// The executor service: the stop's `kill_all{tool}` goes through it,
    /// so the executions it ends are recorded `stopped` (§4.12.8, #349
    /// review), not `signaled`.
    executor: Option<Arc<andromeda_executor::ExecService>>,
    /// Step 10's switch (#315): the stop refuses the gateway's requests,
    /// cuts its streams and revokes every token; the resume clears it.
    gateway: crate::gateway::GatewayStop,
    /// What the stop stopped, and what step 13 registered stopped during
    /// one: what the resume starts again, with whatever is listed with the
    /// stop's detail by then (a reload's, #340 follow-up). A name leaves
    /// once the resume has seen to it, so a resume that is cut short leaves
    /// the rest to the next.
    stopped: StdMutex<BTreeSet<String>>,
    /// The last resume ran with the helper's block still on, or none ran
    /// since the start, when an earlier andromedad may have left it: a tool
    /// service whose start is under way at the next one may yet be refused.
    still_blocked: std::sync::atomic::AtomicBool,
}

impl KernelStopHooks {
    /// The hooks over `supervisor`; `parked` is what step 13 registered
    /// without starting (only the `stopped` ones are the resume's).
    #[must_use]
    pub fn new(
        supervisor: Arc<Supervisor>,
        safe_mode: SafeMode,
        gateway: crate::gateway::GatewayStop,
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
            helper: None,
            executor: None,
            gateway,
            stopped: StdMutex::new(stopped),
            still_blocked: true.into(),
        }
    }

    /// The helper's `kill_all` and `unblock` go through `link`.
    #[must_use]
    pub fn with_helper(mut self, link: crate::posture::HelperLink) -> Self {
        self.helper = Some(link);
        self
    }

    /// The stop's `kill_all{tool}` goes through `executor` when there is one.
    #[must_use]
    pub fn with_executor(mut self, executor: Option<Arc<andromeda_executor::ExecService>>) -> Self {
        self.executor = executor;
        self
    }

    /// `kill_all` of `accounts` through the helper connected now. With no
    /// link, nothing was ever spawned through one here: 0.
    async fn kill(&self, accounts: &[Account], block_new: bool) -> Result<u64, String> {
        let Some(link) = &self.helper else {
            return Ok(0);
        };
        let client = link
            .current()
            .ok_or("no privileged helper is connected: nothing could be killed")?;
        let ok = client
            .kill_all(accounts, block_new)
            .await
            .map_err(|e| e.to_string())?;
        Ok(u64::from(ok.killed_spawns) + u64::from(ok.swept_pids.unwrap_or(0)))
    }

    fn stopped(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.stopped.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl StopHooks for KernelStopHooks {
    /// The stop's flag is already set (cleared, for the resume): a token
    /// being issued is revoked with the rest (`GatewayStop::set_stopped`).
    fn gateway(&self, stopped: bool) -> HookFuture<'_, Result<(), String>> {
        Box::pin(async move { self.gateway.set_stopped(stopped).await })
    }

    /// `kill_all{account: tool, block_new: true}` (T06 §4.12.8): agent
    /// executions run as the tool account (00 §2.2), and so do the
    /// generation's tool services: the supervisor counts their exits as
    /// the stop's, not crashes (`KernelRequests::stopping`), and the next
    /// hook remembers them for the resume.
    ///
    /// Through the executor service when there is one: it marks its running
    /// executions `stopped` first (T06 §4.12.8), then asks the same helper.
    fn kill_agents(&self) -> HookFuture<'_, Result<u64, String>> {
        Box::pin(async move {
            match &self.executor {
                Some(executor) => {
                    let ok = executor
                        .kill_all(&[Account::Tool], true)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok(u64::from(ok.killed_spawns) + u64::from(ok.swept_pids.unwrap_or(0)))
                }
                None => self.kill(&[Account::Tool], true).await,
            }
        })
    }

    /// Every service that runs or would run is stopped (TERM, then KILL
    /// after its grace) and remembered for the resume.
    fn stop_services(&self) -> HookFuture<'_, Result<(), String>> {
        Box::pin(async move {
            // What runs or would run, including what the stop's
            // `kill_all{tool}` already ended (`supervisor::resumable`).
            let names: Vec<String> = self
                .supervisor
                .status()
                .into_iter()
                .filter(crate::supervisor::resumable)
                .map(|s| s.name)
                .collect();
            self.stopped().extend(names);
            self.supervisor.stop_all().await;
            Ok(())
        })
    }

    /// Once `lisa` stopped: `kill_all{account: harness}`, for LISA's hooks
    /// and MCP children (T06 §4.12.8). New harness spawns wait for the
    /// resume anyway (step 13's requests and the scheduler check the flag).
    fn kill_harness(&self) -> HookFuture<'_, Result<u64, String>> {
        Box::pin(self.kill(&[Account::Harness], false))
    }

    /// Step 13 again for what the stop stopped, never a critical service
    /// safe mode holds now (F07 §6), whatever it held at the start.
    fn resume(&self) -> HookFuture<'_, Result<(), String>> {
        Box::pin(async move {
            // Lift the spawn block first (T06 §4.12.8).
            let unblocked = match self
                .helper
                .as_ref()
                .map(crate::posture::HelperLink::current)
            {
                None => Ok(()),
                Some(None) => {
                    Err("no privileged helper is connected: agents stay blocked".to_owned())
                }
                Some(Some(client)) => client
                    .unblock(&[Account::Tool])
                    .await
                    .map_err(|e| e.to_string()),
            };
            let was_blocked = self
                .still_blocked
                .swap(unblocked.is_err(), std::sync::atomic::Ordering::SeqCst);
            // And what the stop parked since it ran: a service a reload
            // added, or kept parked, while the stop was in force (#340
            // follow-up); one an earlier resume started in vain, because
            // the helper still blocked its account, refused by now or not
            // yet.
            let parked: Vec<String> = self
                .supervisor
                .status()
                .into_iter()
                .filter(|s| {
                    crate::supervisor::parked_by_stop(s.state, s.detail.as_deref())
                        || (was_blocked
                            && s.account == Account::Tool.as_str()
                            && s.state == crate::supervisor::ServiceState::Starting)
                })
                .map(|s| s.name)
                .collect();
            self.stopped().extend(parked);
            let names = self.stopped().clone();
            let critical: BTreeSet<String> = self
                .supervisor
                .status()
                .into_iter()
                .filter(|s| s.critical)
                .map(|s| s.name)
                .collect();
            let active = self.safe_mode.health().active;
            // Every service the marker holds; an unreadable marker holds
            // every critical one. A rollback that awaits `lisa_ready`
            // holds nothing.
            let held: Option<Vec<String>> = self.safe_mode.marker().map(|m| {
                let rolled_back = m
                    .auto_rollback
                    .as_ref()
                    .is_some_and(|a| a.result == crate::safe_mode::RollbackResult::RolledBack);
                if rolled_back { Vec::new() } else { m.held() }
            });
            for name in names {
                let holds = active
                    && critical.contains(&name)
                    && held.as_ref().is_none_or(|list| list.contains(&name));
                if holds {
                    tracing::warn!(service = %name, "held by safe mode: not started by the resume");
                    self.supervisor.hold(&name).await;
                    self.stopped().remove(&name);
                    continue;
                }
                self.supervisor.restart_because(&name, "resumed").await;
                self.stopped().remove(&name);
            }
            unblocked
        })
    }
}
