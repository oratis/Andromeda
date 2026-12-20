//! T04-11 part 2: the reload after a generation is activated (T04 §4.6,
//! T08 §4.8 steps 8–10), against the running kernel.
//!
//! - [`KernelParts`] answers [`reload_and_verify`]'s ports for the parts
//!   Track A runs: the policy engine (the kernel context's rules), the
//!   supervisor (services stopped, restarted and started while it runs;
//!   `lisa`), the scheduler, and the checks `policy.load`,
//!   `service.ready:<name>` and `lisa.health`; `packages.present` through
//!   the kernel's package step ([`PresentProbe`], when the executor is
//!   open). The parts of other tracks (the gateway, the MCP tool list, the
//!   interface panels, the channel services) and their checks
//!   (`model.route`, `tool.selftest`) have no API to call yet: each port
//!   fails, saying what is missing, so a change that needs one is rolled
//!   back rather than taken as verified.
//! - [`settle`] runs steps 8 and 9 for what T08-8's `apply` (or T08-11's
//!   `rollback`) made current (the store's lock held to read and to
//!   record, released for the reloads and the checks: [`verify_with`]),
//!   records the result in `meta.json`, and only then calls T08-8's `acknowledge` (#282
//!   review): a crash before that leaves the journal and no result, so the
//!   next start sees an activation that was never verified. A failed
//!   verification, once recorded, rolls back to the previous generation's
//!   content (T08-11, proposer `system`) while the failed generation is
//!   still current, audited `generation.rolled_back`, and settles that
//!   too.
//!
//! The caller (T08-7 part 2's `Applier`) writes `generation.activated`
//! before it calls [`settle`], and turns [`Settled`] into the change's
//! state: `applied`, or `rolled_back` with [`Verification::failures`].

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex, OnceLock, PoisonError};
use std::time::Duration;

use andromeda_core::{GenerationId, PackageManager, Paths, Principal};
use andromeda_harness::apply::{
    Applied, ApplyError, ApplyLayout, PackageStep, Rollback, acknowledge, rollback_if_current,
};
use andromeda_harness::manifest::harness::{Loop, Verify};
use andromeda_harness::reload::{Activation, Check, changed_tools};
use andromeda_harness::store::{GenerationStore, VerifyCheck, VerifyResult};
use andromeda_harness::{HarnessToml, ServiceManifest, ServiceSource, ToolManifest, start_order};
use chrono::{DateTime, Utc};
use serde_json::json;
use tokio::time::Instant;

use crate::approvals::{ApprovalAudit, AuditEntry};
use crate::kernel::BootContext;
use crate::reload::{
    CheckPorts, GatewayReloaded, Limits, PolicyReloaded, PortFuture, ReloadPorts, Verification,
    reload_and_verify,
};
use crate::scheduler::Scheduler;
use crate::supervisor::{
    BLOCKED_PREFIX, EXITED_ZERO, HELD_DETAIL, Membership, RELOADED, STOPPED_DETAIL, ServiceState,
    Supervisor,
};

/// A port of another track that has no API to call yet: it fails, so the
/// change is rolled back, and says what it waits for.
fn not_wired<T>(what: &'static str) -> PortFuture<'static, Result<T, String>> {
    Box::pin(async move { Err(format!("not wired: {what}")) })
}

/// What each port of another track waits for (the report of T04-11 part
/// 2 lists who brings it).
pub mod missing {
    /// `reload.gateway` and `model.route` without a model gateway (parts
    /// built without one, as some tests build them).
    pub const GATEWAY: &str = "these kernel parts have no model gateway";
    /// `reload.ui_panels` (T13, T08-16).
    pub const UI_PANELS: &str = "interface panels are T13's (T08-16, deferred to v0.3)";
    /// `reload.channels` (T11).
    pub const CHANNELS: &str = "this build runs no channel service (T11 M2 `serve --channels`)";
    /// `packages.present` without the executor (T08-10).
    pub const PACKAGES: &str = "querying installed packages needs the executor, which is not \
        open here";
}

/// How much of a check's time the port keeps to say why it ran out (the
/// runner's own timeout says only that it did).
const REPORT_MARGIN: Duration = Duration::from_millis(100);

/// `harness.toml` of the generation `view` holds: its `[loop]` and
/// `[verify]`, the defaults without one.
fn harness_toml(view: &Path) -> Result<(Loop, Verify), String> {
    let path = view.join("harness.toml");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((Loop::default(), Verify::default()));
        }
        Err(e) => return Err(format!("cannot read harness.toml: {e}")),
    };
    // Pricing only decides a warning for the change preview.
    let (toml, _) = HarnessToml::parse(&text, true).map_err(|e| format!("harness.toml: {e}"))?;
    Ok((toml.loop_, toml.verify))
}

/// `harness/services/*.toml` of the generation the `harness` link names,
/// by file name; unlike step 13's reading, one that does not parse is an
/// error, not left out.
fn generation_set(paths: &Paths) -> Result<Vec<ServiceManifest>, String> {
    let dir = paths.harness_view().join("services");
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("harness/services: {e}")),
    };
    let mut files = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| format!("harness/services: {e}"))?.path();
        if path.extension().is_some_and(|x| x == "toml") {
            files.push(path);
        }
    }
    files.sort();
    files
        .iter()
        .map(|path| {
            let shown = format!(
                "harness/services/{}",
                path.file_name().unwrap_or_default().to_string_lossy()
            );
            let text = std::fs::read_to_string(path).map_err(|e| format!("{shown}: {e}"))?;
            ServiceManifest::parse(&shown, &text, ServiceSource::Generation)
                .map_err(|e| e.to_string())
        })
        .collect()
}

/// The parts Track A runs, as they are while the kernel serves (step 13's
/// supervisor, step 14's scheduler, the session service's context).
pub struct KernelParts {
    paths: Paths,
    context: Arc<BootContext>,
    supervisor: Option<Arc<Supervisor>>,
    scheduler: Option<Arc<Scheduler>>,
    /// `[loop]` of the generation in force, which LISA runs with: a policy
    /// reload that changes it restarts `lisa`.
    lisa_loop: StdMutex<Loop>,
    /// Step 10's model gateway: `reload.gateway` and `model.route`.
    gateway: Option<Arc<crate::gateway::GatewayPorts>>,
    /// The kernel's executor, for `tool.selftest` (T08 §4.8).
    selftests: Option<Arc<dyn crate::selftest::SelftestRunner>>,
    /// `packages.present`'s query; none without the executor (no package
    /// step runs then either).
    present: Option<Arc<dyn PresentProbe>>,
}

/// `packages.present` (T08 §4.8): whether the packages an activation added
/// are installed, queried through the executor (T08-10's
/// `check_present`). `Err` names those missing or that cannot be told.
pub trait PresentProbe: Send + Sync {
    fn present<'a>(
        &'a self,
        added: &'a [(PackageManager, andromeda_harness::PackageEntry)],
    ) -> PortFuture<'a, Result<(), String>>;
}

impl std::fmt::Debug for KernelParts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelParts")
            .field("supervisor", &self.supervisor.is_some())
            .field("scheduler", &self.scheduler.is_some())
            .field("gateway", &self.gateway.is_some())
            .field("selftests", &self.selftests.is_some())
            .finish_non_exhaustive()
    }
}

impl KernelParts {
    /// With step 10's model gateway (T05-14): `reload.gateway` installs the
    /// new generation's models and budgets there, and `model.route`
    /// probes its default route.
    #[must_use]
    pub fn with_gateway(mut self, gateway: Arc<crate::gateway::GatewayPorts>) -> Self {
        self.gateway = Some(gateway);
        self
    }

    /// With the kernel's executor (`Booted.executor`): a changed tool's
    /// selftest runs there (`tool.selftest`, [`crate::selftest`]).
    #[must_use]
    pub fn with_selftests(mut self, runner: Arc<dyn crate::selftest::SelftestRunner>) -> Self {
        self.selftests = Some(runner);
        self
    }

    /// The parts over the generation the `harness` link names now.
    #[must_use]
    pub fn new(
        paths: Paths,
        context: Arc<BootContext>,
        supervisor: Option<Arc<Supervisor>>,
        scheduler: Option<Arc<Scheduler>>,
    ) -> Self {
        let lisa_loop = harness_toml(&paths.harness_view()).map_or_else(
            |error| {
                tracing::warn!(%error, "the current [loop] cannot be read: taking the defaults");
                Loop::default()
            },
            |(lisa_loop, _)| lisa_loop,
        );
        Self {
            paths,
            context,
            supervisor,
            scheduler,
            lisa_loop: StdMutex::new(lisa_loop),
            gateway: None,
            selftests: None,
            present: None,
        }
    }

    /// With `packages.present`'s query (the kernel's package step).
    #[must_use]
    pub fn with_present(mut self, present: Arc<dyn PresentProbe>) -> Self {
        self.present = Some(present);
        self
    }

    /// The ports for reloading and verifying `generation`, now current.
    #[must_use]
    pub fn for_generation(&self, generation: GenerationId) -> KernelPorts<'_> {
        KernelPorts {
            parts: self,
            generation,
            policy: StdMutex::new(None),
            services: OnceLock::new(),
            not_run: StdMutex::new(Vec::new()),
        }
    }

    fn supervisor(&self) -> Result<&Arc<Supervisor>, String> {
        self.supervisor
            .as_ref()
            .ok_or_else(|| "no supervisor runs (startup step 13 started none)".to_owned())
    }

    /// Until `name` is ready, or fails, within `limit`. With
    /// `not_run_passes`, a service this deployment's profile does not run,
    /// and one that exited 0 to say it does not apply here, pass (#282
    /// review: the change is not rolled back for those).
    async fn ready(
        &self,
        name: &str,
        limit: Duration,
        not_run_passes: bool,
    ) -> Result<Ran, String> {
        let supervisor = self.supervisor()?;
        let mut state = match supervisor.membership(name) {
            Membership::Supervised(state) => state,
            Membership::OtherProfile if not_run_passes => return Ok(Ran::Ready),
            Membership::OtherProfile => {
                return Err(format!("{name} is not run by this deployment's profile"));
            }
            Membership::Unknown => return Err(format!("{name} is not supervised")),
        };
        let deadline = Instant::now() + limit.saturating_sub(REPORT_MARGIN);
        loop {
            // Seen first: a change after the row is read wakes the wait.
            state.borrow_and_update();
            let Some(row) = supervisor.status().into_iter().find(|s| s.name == name) else {
                return Err(format!("{name} is no longer supervised"));
            };
            let detail = row.detail.clone().unwrap_or_default();
            // Kept parked by the reload (`Supervisor::install`): safe mode
            // holds it, or an emergency stop parked it. Its next start (an
            // operator's restart, the resume) runs the new manifest; until
            // then there is no run to verify, and the change is not rolled
            // back for it (#340 follow-up).
            if kept_parked(row.state, &detail) {
                return Ok(Ran::Parked);
            }
            match row.state {
                ServiceState::Ready => return Ok(Ran::Ready),
                ServiceState::Stopped if not_run_passes && detail == EXITED_ZERO => {
                    return Ok(Ran::Ready);
                }
                ServiceState::Failed => return Err(format!("{name} failed: {detail}")),
                _ => {}
            }
            match tokio::time::timeout_at(deadline, state.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(format!("{name} is no longer supervised")),
                Err(_) => {
                    let state = serde_json::to_value(row.state)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    return Err(format!("{name} was not ready in time: {state} ({detail})"));
                }
            }
        }
    }
}

/// What [`KernelParts::ready`] found: ready (or passing as such), or kept
/// parked by the reload, with no run to verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ran {
    Ready,
    Parked,
}

/// Whether a status row is one a reload keeps parked: held by safe mode,
/// or parked by an emergency stop.
fn kept_parked(state: ServiceState, detail: &str) -> bool {
    match state {
        ServiceState::Failed => detail == HELD_DETAIL,
        ServiceState::Stopped => detail == STOPPED_DETAIL || detail.starts_with(BLOCKED_PREFIX),
        _ => false,
    }
}

/// [`reload_and_verify`]'s ports for one generation: [`KernelParts`]'s,
/// or a test's.
pub trait Ports: ReloadPorts + CheckPorts {}

impl<T: ReloadPorts + CheckPorts> Ports for T {}

/// The kernel's side of steps 8–9 that [`settle`] runs against.
pub trait Parts: Send + Sync {
    /// The ports for reloading and verifying `generation`, now current.
    fn ports(&self, generation: GenerationId) -> Box<dyn Ports + '_>;

    /// `generation` is current and settled.
    fn settled(&self, generation: GenerationId);
}

impl Parts for KernelParts {
    fn ports(&self, generation: GenerationId) -> Box<dyn Ports + '_> {
        Box::new(self.for_generation(generation))
    }

    /// The kernel context names it (the envelopes issued from now on), its
    /// rules reloaded already if they changed.
    fn settled(&self, generation: GenerationId) {
        self.context.set_generation(generation, None);
    }
}

/// [`KernelParts`]'s ports for one generation.
pub struct KernelPorts<'a> {
    parts: &'a KernelParts,
    generation: GenerationId,
    /// This activation's policy reload, for `policy.load`.
    policy: StdMutex<Option<Result<(), String>>>,
    /// The new generation's services with `lisa`, read and checked as a
    /// whole (`start_order`) before the first is stopped, started or
    /// restarted.
    services: OnceLock<Result<Vec<ServiceManifest>, String>>,
    /// The checks that passed without running (a service kept parked).
    not_run: StdMutex<Vec<(String, String)>>,
}

impl KernelPorts<'_> {
    /// `harness/services/<name>.toml` of the new generation.
    fn manifest(&self, name: &str) -> Result<ServiceManifest, String> {
        let shown = format!("harness/services/{name}.toml");
        let path = self
            .parts
            .paths
            .harness_view()
            .join("services")
            .join(format!("{name}.toml"));
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{shown}: {e}"))?;
        ServiceManifest::parse(&shown, &text, ServiceSource::Generation).map_err(|e| e.to_string())
    }

    /// The new generation's services with `lisa`, when they form a valid
    /// set: one that does not parse, a duplicate, a missing service in
    /// `after` or a cycle refuses them all, removals included (T08-6
    /// refuses such a generation; this is the kernel's own check before it
    /// changes anything, #340 review).
    fn new_set(&self) -> Result<Vec<ServiceManifest>, String> {
        self.services
            .get_or_init(|| {
                let paths = &self.parts.paths;
                let mut all = vec![crate::start::lisa_manifest(paths)?];
                all.extend(generation_set(paths)?);
                start_order(&all).map_err(|e| format!("the generation's services: {e}"))?;
                Ok(all)
            })
            .clone()
    }

    /// Start or restart `name` with the new generation's manifest.
    async fn install(&self, name: String) -> Result<(), String> {
        let supervisor = self.parts.supervisor()?;
        let set = self.new_set()?;
        let manifest = self.manifest(&name)?;
        supervisor.install(manifest, &set).await.map(|_| ())
    }
}

impl ReloadPorts for KernelPorts<'_> {
    /// The built-in rules with the new generation's `policy/*.toml` go into
    /// the kernel context; `[loop]` changed restarts `lisa`.
    fn policy(&self) -> PortFuture<'_, Result<PolicyReloaded, String>> {
        Box::pin(async move {
            let paths = self.parts.paths.clone();
            let read = tokio::task::spawn_blocking(move || {
                let rules = crate::boot::compile_rules(&paths).map_err(|e| e.to_string())?;
                let (lisa_loop, _) = harness_toml(&paths.harness_view())?;
                Ok::<_, String>((rules, lisa_loop))
            })
            .await
            .map_err(|e| format!("reading the rules: {e}"))
            .and_then(|read| read);
            let (rules, lisa_loop) = match read {
                Ok(read) => read,
                Err(why) => {
                    *self.policy.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some(Err(why.clone()));
                    return Err(why);
                }
            };
            self.parts
                .context
                .set_generation(self.generation, Some(Arc::new(rules)));
            *self.policy.lock().unwrap_or_else(PoisonError::into_inner) = Some(Ok(()));
            let mut in_force = self
                .parts
                .lisa_loop
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let lisa_args_changed = *in_force != lisa_loop;
            *in_force = lisa_loop;
            Ok(PolicyReloaded { lisa_args_changed })
        })
    }

    /// The new generation's providers, routes and budgets go into the model
    /// gateway (T05-14); LISA's model environment changed restarts `lisa`.
    fn gateway(&self) -> PortFuture<'_, Result<GatewayReloaded, String>> {
        let Some(gateway) = self.parts.gateway.clone() else {
            return not_wired(missing::GATEWAY);
        };
        let paths = self.parts.paths.clone();
        Box::pin(async move {
            let lisa_args_changed = tokio::task::spawn_blocking(move || gateway.reload(&paths))
                .await
                .map_err(|e| format!("reloading the model gateway: {e}"))??;
            Ok(GatewayReloaded { lisa_args_changed })
        })
    }

    /// The service is stopped with its stop signal and forgotten, once the
    /// new set is known to be valid.
    fn stop_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let supervisor = self.parts.supervisor()?;
            self.new_set()?;
            supervisor.remove(&name).await.map(|_| ())
        })
    }

    /// Stopped as its old manifest says, started with the new one.
    fn restart_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        Box::pin(self.install(name))
    }

    fn start_service(&self, name: String) -> PortFuture<'_, Result<(), String>> {
        Box::pin(self.install(name))
    }

    /// The scheduler runs the new generation's schedules from now on.
    fn schedules(&self) -> PortFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let scheduler = self
                .parts
                .scheduler
                .as_ref()
                .ok_or("no scheduler runs (startup step 14 started none)")?;
            let paths = self.parts.paths.clone();
            let loaded = tokio::task::spawn_blocking(move || crate::scheduler::load(&paths))
                .await
                .map_err(|e| format!("reading the schedules: {e}"))?;
            scheduler.reload(loaded).await
        })
    }

    /// Nothing to send: the MCP server (T09) is LISA's child and reads the
    /// generation's tools when it starts (T09 §4.6; LISA does not handle
    /// `list_changed`, T11 §12 #10), and every `Tool` change restarts
    /// `lisa` (`ReloadPlan`), so the restart below is the reload. A changed
    /// tool with a selftest is verified by `tool.selftest`.
    fn tools(&self) -> PortFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    fn ui_panels(&self) -> PortFuture<'_, Result<(), String>> {
        not_wired(missing::UI_PANELS)
    }

    fn restart_channels(&self) -> PortFuture<'_, Result<(), String>> {
        not_wired(missing::CHANNELS)
    }

    /// Answers once the running `lisa` has stopped and the next start is
    /// under way, so `lisa.health` sees the new run.
    fn restart_lisa(&self) -> PortFuture<'_, Result<(), String>> {
        Box::pin(async move {
            self.parts
                .supervisor()?
                .restart_and_wait(andromeda_lisa::launch::SERVICE, RELOADED)
                .await
        })
    }
}

/// [`CheckPorts::skipped`]'s reason for `model.route` on a generation that
/// routes no default (`chat`) model (release item 46, T08 §4.8).
pub const NO_DEFAULT_ROUTE: &str = "no_default_route";

impl KernelPorts<'_> {
    /// Record `check` as passed without running when its service was
    /// kept parked.
    fn parked(&self, check: &Check, ran: Ran) {
        if ran == Ran::Parked {
            self.not_run
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((check.name(), "not run (parked)".to_owned()));
        }
    }
}

impl CheckPorts for KernelPorts<'_> {
    fn not_run(&self) -> Vec<(String, String)> {
        self.not_run
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Unknown until the gateway's port answers it (Track C): not knowing
    /// must not skip `model.route`, so it runs (and fails, not wired).
    /// The default route's provider needs no key, or its key is stored;
    /// without a gateway, as before: `model.route` runs and says why not.
    fn route_key_stored(&self) -> bool {
        self.parts
            .gateway
            .as_ref()
            .is_none_or(|gateway| gateway.route_key_stored())
    }

    /// `model.route` does not apply to a generation that routes no default
    /// (`chat`) model (release item 46): recorded `no_default_route`. Read
    /// after step 8 reloaded the gateway, so it is the new generation's
    /// routes. Without a gateway it runs, and fails saying so.
    fn skipped(&self, check: &Check) -> Option<String> {
        match check {
            Check::ModelRoute => self
                .parts
                .gateway
                .as_ref()
                .filter(|gateway| !gateway.routes_a_default_model())
                .map(|_| NO_DEFAULT_ROUTE.to_owned()),
            _ => None,
        }
    }

    fn run(&self, check: Check, limit: Duration) -> PortFuture<'_, Result<(), String>> {
        match check {
            // The rules compiled with the built-in ones and are in force.
            Check::PolicyLoad => {
                let loaded = self
                    .policy
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                Box::pin(async move {
                    loaded.unwrap_or_else(|| Err("the rules were not reloaded".into()))
                })
            }
            Check::ServiceReady(name) => Box::pin(async move {
                let ran = self.parts.ready(&name, limit, true).await?;
                self.parked(&Check::ServiceReady(name), ran);
                Ok(())
            }),
            // LISA's health endpoint is its readiness probe (T11 §4.2.2).
            Check::LisaHealth => Box::pin(async move {
                let ran = self
                    .parts
                    .ready(andromeda_lisa::launch::SERVICE, limit, false)
                    .await?;
                self.parked(&Check::LisaHealth, ran);
                Ok(())
            }),
            // The gateway's probe of the default route, as the kernel.
            Check::ModelRoute => match self.parts.gateway.clone() {
                Some(gateway) => Box::pin(async move { gateway.check_route().await }),
                None => not_wired(missing::GATEWAY),
            },
            // Through the kernel's executor; without one it fails, saying so.
            Check::ToolSelftest(name) => Box::pin(async move {
                crate::selftest::check(self.parts.selftests.as_deref(), &self.parts.paths, &name)
                    .await
            }),
            Check::PackagesPresent(added) => match &self.parts.present {
                Some(present) => Box::pin(async move { present.present(&added).await }),
                None => not_wired(missing::PACKAGES),
            },
        }
    }
}

/// What [`settle`] works on: T08-8's store and layout, and what a
/// rollback needs.
pub struct Settle {
    pub store: GenerationStore,
    pub layout: ApplyLayout,
    /// T08-10's step: a rollback removes what the change installed.
    pub packages: Arc<dyn PackageStep + Send + Sync>,
    /// Where `generation.rolled_back` goes (the audit log).
    pub audit: Arc<dyn ApprovalAudit>,
    /// apt packages wait for the next start (V11: the apt channel is
    /// closed): not checked now.
    pub apt_deferred: bool,
}

/// How an activation settled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settled {
    /// Verified: recorded in `meta.json`, the journal acknowledged.
    Verified(Verification),
    /// Not verified (`failed`, recorded in `meta.json`): the previous
    /// generation's content is current again as `generation`, audited
    /// `generation.rolled_back`, reloaded and verified in turn (`again`).
    RolledBack {
        failed: Verification,
        generation: GenerationId,
        again: Verification,
    },
    /// Not verified, and another activation made `current` current: after
    /// this one's journal went (its failed result recorded, #340 review), or
    /// while it was verified (item 45: nothing recorded). Nothing is rolled
    /// back, which would undo it.
    Superseded {
        failed: Verification,
        current: GenerationId,
    },
    /// Not verified, and no rollback (`why`): the new generation stays
    /// current. When its failed result could not be recorded, its journal
    /// stays too, and the next start sees an activation never verified.
    Unrecovered { failed: Verification, why: String },
}

/// A verification that could not run, or whose result could not be kept.
fn not_verified(mut v: Verification, name: &str, why: String) -> Verification {
    v.result.ok = false;
    v.result.checks.push(VerifyCheck {
        name: name.to_owned(),
        ok: false,
        ms: 0,
        skipped: None,
    });
    v.failures.push((name.to_owned(), why));
    v
}

fn nothing() -> Verification {
    Verification {
        result: VerifyResult {
            ok: true,
            checks: Vec::new(),
        },
        failures: Vec::new(),
        lisa_restarted: false,
        not_run: Vec::new(),
    }
}

/// What steps 8 and 9 need to know about `applied`.
struct Facts {
    activation: Activation,
    selftests: BTreeSet<String>,
    limits: Limits,
}

/// A changed tool declares a selftest in the new generation; one whose
/// manifest cannot be read is taken to (its check then fails).
fn declares_selftest(view: &Path, tool: &str) -> bool {
    match std::fs::read_to_string(view.join("tools").join(tool).join("tool.toml")) {
        Ok(text) => ToolManifest::parse(tool, &text).map_or(true, |m| m.selftest.is_some()),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

/// Every tool directory of the generation `view` holds.
fn all_tools(view: &Path) -> BTreeSet<String> {
    std::fs::read_dir(view.join("tools")).map_or_else(
        |_| BTreeSet::new(),
        |entries| {
            entries
                .flatten()
                .filter(|e| e.path().is_dir())
                .filter_map(|e| e.file_name().to_str().map(str::to_owned))
                .collect()
        },
    )
}

fn facts(
    store: &GenerationStore,
    layout: &ApplyLayout,
    applied: &Applied,
    apt_deferred: bool,
) -> Result<Facts, String> {
    let old = store
        .manifest(applied.previous)
        .map_err(|e| e.to_string())?;
    let new = store
        .manifest(applied.generation)
        .map_err(|e| e.to_string())?;
    // The `harness` link names the new generation's view (step 7).
    let view = &layout.view.link;
    // Another factory layer: any tool may have changed.
    let tools_changed = changed_tools(&old, &new).unwrap_or_else(|| all_tools(view));
    let selftests = tools_changed
        .iter()
        .filter(|t| declares_selftest(view, t))
        .cloned()
        .collect();
    let packages_added = applied
        .packages
        .as_ref()
        .map(|(diff, _)| {
            diff.install
                .iter()
                .filter(|(manager, _)| !(apt_deferred && *manager == PackageManager::Apt))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let a = &applied.affected;
    let (_, verify) = harness_toml(view)?;
    Ok(Facts {
        activation: Activation {
            kinds: a.kinds.clone(),
            services_added: a.services_added.clone(),
            services_removed: a.services_removed.clone(),
            services_changed: a.services_changed.clone(),
            restart_lisa: a.restart_lisa,
            restart_channels: a.restart_channels,
            tools_changed,
            packages_added,
        },
        selftests,
        limits: Limits::of(&verify),
    })
}

/// A verification, and whether its result is in `meta.json`.
struct Verified {
    v: Verification,
    recorded: bool,
    /// [`record`]'s re-check found `current` moved while the lock was
    /// free (item 45): what it names now. Nothing was recorded.
    moved: Option<GenerationId>,
}

/// Steps 8 and 9 for `applied`, the result kept in its `meta.json` (a
/// failure to read what they need too). A result that cannot be kept is a
/// failure. See [`verify_with`] for when the store's lock is held.
async fn verify(s: &Settle, parts: &dyn Parts, applied: &Applied) -> Verified {
    let store = s.store.clone();
    // It may wait for another holder: off the async threads.
    match tokio::task::spawn_blocking(move || store.lock()).await {
        Ok(Ok(lock)) => verify_with(s, parts, applied, lock).await,
        Ok(Err(e)) => Verified {
            v: not_verified(nothing(), "verify.lock", e.to_string()),
            recorded: false,
            moved: None,
        },
        Err(e) => Verified {
            v: not_verified(nothing(), "verify.lock", e.to_string()),
            recorded: false,
            moved: None,
        },
    }
}

/// [`verify`] from the store's lock (`lock`), taken by the caller.
///
/// The lock is held to read what the verification needs and where the
/// store stands, released for the reloads and the checks, and taken
/// again to record the result (item 45, coordinator 2026-12-14; T08
/// §4.8): a restarted `lisa`'s preflight (P4's drift scan) takes the lock
/// itself, so holding it through `restart_lisa` and `lisa.health` left
/// LISA's start waiting on it until the health check timed out.
///
/// After an activation (runtime settle) nothing else can activate
/// meanwhile: its journal stays until the result is recorded, and T08-8's
/// `apply`, T08-11's `rollback` and drift adoption all refuse while one is
/// pending; P4 may put protected drift back, which makes no generation.
/// The start's verification has no journal (step 8 acknowledged it; a
/// factory update never had one): the kernel's applier refuses applies and
/// rollbacks while it runs instead (`start_verification_pending`,
/// `PartsCell::start_verifying`; coordinator, 2026-12-14, #467). Either
/// way the result is recorded only after [`record`]'s re-check, the
/// backstop, and a run the store moved under anyway comes back as moved
/// ([`Verified::moved`]): superseded, not failed.
async fn verify_with(
    s: &Settle,
    parts: &dyn Parts,
    applied: &Applied,
    lock: andromeda_harness::store::StoreLock,
) -> Verified {
    let (store, layout, of) = (s.store.clone(), s.layout.clone(), applied.clone());
    let apt_deferred = s.apt_deferred;
    let read = tokio::task::spawn_blocking(move || {
        (facts(&store, &layout, &of, apt_deferred), Mark::of(&store))
    })
    .await;
    drop(lock);
    let (facts, before) = match read {
        Ok((facts, mark)) => (facts, mark),
        Err(e) => (Err(e.to_string()), Err(e.to_string())),
    };
    let v = match facts {
        Ok(facts) => {
            let answers = parts.ports(applied.generation);
            reload_and_verify(
                &facts.activation,
                &facts.selftests,
                &*answers,
                &*answers,
                facts.limits,
            )
            .await
        }
        Err(why) => not_verified(nothing(), "verify.read", why),
    };
    record(s, applied, v, before).await
}

/// Where the store stands: what `current` names and the newest
/// generation (`None` when there is none). [`record`] compares it before
/// and after the reloads and the checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Mark {
    current: Option<GenerationId>,
    newest: Option<GenerationId>,
}

impl Mark {
    fn of(store: &GenerationStore) -> Result<Self, String> {
        Ok(Self {
            current: store.pointers().map_err(|e| e.to_string())?.current,
            newest: store.list().map_err(|e| e.to_string())?.into_iter().max(),
        })
    }
}

/// A generation number, or `none`.
fn shown(generation: Option<GenerationId>) -> String {
    generation.map_or_else(|| "none".to_owned(), |g| g.to_string())
}

/// `v` recorded in `applied`'s `meta.json`, under the store's lock taken
/// again, once nothing moved while it was free: `current` names what it
/// named when the verification started, no generation was written since
/// (`before`; when it could not be read, nothing is recorded: ADR 0007),
/// and `applied` still has no result. Otherwise nothing new is recorded: the failure says why
/// (`verify.superseded`, logged, and in the change's result), the journal
/// stays, and the next start verifies whatever is current then, through
/// the usual path. (A generation already superseded when the verification
/// started is recorded as before, #340 review.)
async fn record(
    s: &Settle,
    applied: &Applied,
    v: Verification,
    before: Result<Mark, String>,
) -> Verified {
    // ADR 0007: where the store stood could not be read, so whether it
    // moved is unknown: nothing is recorded.
    let before = match before {
        Ok(before) => before,
        Err(why) => {
            return Verified {
                v: not_verified(v, "verify.read", why),
                recorded: false,
                moved: None,
            };
        }
    };
    let store = s.store.clone();
    let result = v.result.clone();
    let generation = applied.generation;
    // It may wait for another holder: off the async threads.
    let kept = tokio::task::spawn_blocking(move || -> Result<Kept, String> {
        let lock = store.lock().map_err(|e| e.to_string())?;
        let now = Mark::of(&store)?;
        if now.current != before.current {
            return Ok(Kept::Moved {
                current: now.current,
                why: format!(
                    "current moved from {} to {} while generation {generation} was verified",
                    shown(before.current),
                    shown(now.current)
                ),
            });
        }
        if now.newest != before.newest {
            return Ok(Kept::Not(format!(
                "a generation was written while generation {generation} was verified (newest {})",
                shown(now.newest)
            )));
        }
        let mut meta = store.meta(generation).map_err(|e| e.to_string())?;
        if meta.verify.is_some() {
            return Ok(Kept::Not(format!(
                "generation {generation} already has a verification result"
            )));
        }
        meta.verify = Some(result);
        store.update_meta(&lock, &meta).map_err(|e| e.to_string())?;
        Ok(Kept::Recorded)
    })
    .await;
    match kept {
        Ok(Ok(Kept::Recorded)) => Verified {
            v,
            recorded: true,
            moved: None,
        },
        Ok(Ok(Kept::Moved { current, why })) => {
            tracing::warn!(%generation, why = %why, "the store moved while the generation was verified: superseded, nothing recorded");
            Verified {
                v: not_verified(v, "verify.superseded", why),
                recorded: false,
                moved: current,
            }
        }
        Ok(Ok(Kept::Not(why))) => {
            tracing::error!(%generation, why = %why, "the verification's result was not recorded: the store moved while it ran");
            Verified {
                v: not_verified(v, "verify.superseded", why),
                recorded: false,
                moved: None,
            }
        }
        Ok(Err(why)) => Verified {
            v: not_verified(v, "verify.record", why),
            recorded: false,
            moved: None,
        },
        Err(e) => Verified {
            v: not_verified(v, "verify.record", e.to_string()),
            recorded: false,
            moved: None,
        },
    }
}

/// What [`record`] did with a result.
enum Kept {
    Recorded,
    /// `current` moved meanwhile (to `current`): superseded.
    Moved {
        current: Option<GenerationId>,
        why: String,
    },
    /// Not recorded otherwise (`why`).
    Not(String),
}

/// T08-8's `acknowledge`, off the async threads; a failure is logged (the
/// journal stays, and the next start reports the activation again).
async fn acknowledge_logged(layout: &ApplyLayout, applied: &Applied) -> bool {
    let layout = layout.clone();
    let change = applied.change;
    let generation = applied.generation;
    let done = tokio::task::spawn_blocking(move || acknowledge(&layout, &change)).await;
    match done
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| e.to_string()))
    {
        Ok(()) => true,
        Err(error) => {
            tracing::error!(%error, %generation, "the activation's journal could not be removed");
            false
        }
    }
}

/// T08 §4.8 steps 8–10 for `applied`, which T08-8's `apply` (or T08-11's
/// `rollback`) made current and whose `generation.activated` the caller
/// has recorded. See the module documentation.
///
/// The journal of `applied` goes only once the verification's result is
/// in its `meta.json` (#282 review): when it passed, the generation
/// stays; when it failed, the result says so, and the rollback follows
/// (T08-11 refuses to run while a journal is pending). A crash in steps
/// 8 and 9 leaves the journal and no result; one before the rollback
/// leaves a current generation whose result failed. A failure that
/// cannot be recorded keeps the journal, and nothing is rolled back.
pub async fn settle(
    s: &Settle,
    parts: &dyn Parts,
    applied: &Applied,
    now: DateTime<Utc>,
) -> Settled {
    let first = verify(s, parts, applied).await;
    settle_after(s, parts, applied, first, now).await
}

/// [`settle`] from its first verification on: recorded or not, then the
/// acknowledgement, or the rollback and its own verification.
async fn settle_after(
    s: &Settle,
    parts: &dyn Parts,
    applied: &Applied,
    first: Verified,
    now: DateTime<Utc>,
) -> Settled {
    let Verified {
        v: failed,
        recorded,
        moved,
    } = first;
    if let Some(current) = moved {
        // The store moved while it was verified (item 45): another
        // activation made `current` current. Nothing was recorded and
        // nothing is rolled back, which would undo it.
        return Settled::Superseded { failed, current };
    }
    if failed.result.ok {
        acknowledge_logged(&s.layout, applied).await;
        parts.settled(applied.generation);
        return Settled::Verified(failed);
    }
    tracing::warn!(
        generation = %applied.generation,
        failures = ?failed.failures,
        "the new generation failed its verification: rolling back"
    );
    if !recorded {
        return unrecovered(
            failed,
            applied,
            "the verification's result could not be recorded (an activation's journal stays)"
                .into(),
        );
    }
    if !acknowledge_logged(&s.layout, applied).await {
        return unrecovered(
            failed,
            applied,
            "its journal could not be removed, so no rollback can run".into(),
        );
    }
    let (store, layout, packages) = (s.store.clone(), s.layout.clone(), Arc::clone(&s.packages));
    let (to, expected) = (applied.previous, applied.generation);
    // Only while the failed generation is current, checked under the lock
    // T08-11 takes: the lock was free since the result was recorded.
    let back = tokio::task::spawn_blocking(move || {
        rollback_if_current(
            &store,
            &layout,
            &Rollback {
                to,
                proposer: "system",
                now,
            },
            expected,
            &*packages,
        )
    })
    .await;
    let back = match back {
        Ok(Ok(back)) => back,
        Ok(Err(ApplyError::GenerationConflict {
            current: Some(current),
            ..
        })) => {
            tracing::warn!(
                generation = %applied.generation,
                %current,
                "the failed generation is no longer current: not rolled back"
            );
            return Settled::Superseded { failed, current };
        }
        Ok(Err(e)) => return unrecovered(failed, applied, e.to_string()),
        Err(e) => return unrecovered(failed, applied, e.to_string()),
    };
    // The rollback's activation record, before its journal goes.
    let recorded = s
        .audit
        .record(rolled_back_entry(applied, &back, &failed))
        .await;
    if let Err(error) = &recorded {
        tracing::error!(%error, "generation.rolled_back could not be recorded");
    }
    let Verified {
        v: again,
        recorded: kept,
        ..
    } = verify(s, parts, &back).await;
    if !again.result.ok {
        tracing::error!(
            generation = %back.generation,
            failures = ?again.failures,
            "the rollback failed its verification too; it stays"
        );
    }
    // Without its activation record, or without its result, the journal
    // stays: the next start reports the rollback, to record it. A
    // rollback whose own verification a crash cut short (after the failed
    // change was acknowledged) is not verified again at start yet: #345
    // lists that as missing from step 8.
    if recorded.is_ok() && kept {
        acknowledge_logged(&s.layout, &back).await;
    }
    parts.settled(back.generation);
    Settled::RolledBack {
        failed,
        generation: back.generation,
        again,
    }
}

/// What a start's verification of the current generation came to
/// ([`verify_at_start`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtStart {
    /// A change's generation, settled as [`settle`] settles an activation:
    /// verified, or rolled back to the generation it replaced (proposer
    /// `system`), or left current for a person.
    Change {
        change: andromeda_core::ChangeId,
        settled: Settled,
    },
    /// A factory update, verified (recorded).
    FactoryUpdate(Verification),
    /// A factory update that failed its verification (recorded): not rolled
    /// back. A rollback uses this image's factory layer (F07 §3), so going
    /// back to the generation it came from makes the same content again;
    /// the failed verification is the person's item (T04-12), the kernel
    /// context naming the generation.
    FactoryUpdateFailed(Verification),
    /// A factory update whose start verification the store moved under
    /// (item 45: an operator's apply or rollback during its checks): not
    /// recorded, and not a failure; `current` names the generation now
    /// current, whose own activation settles it.
    FactoryUpdateSuperseded {
        generation: GenerationId,
        current: GenerationId,
    },
}

/// The kinds a start's verification runs the checks of when the generation
/// does not say which changed (a factory update: any may have): the policy
/// (`policy.load`), the model files (`model.route`, when a key is stored)
/// and the tools (their `tool.selftest`).
const ALL_CHECKED: [andromeda_core::HarnessKind; 5] = [
    andromeda_core::HarnessKind::PolicyRule,
    andromeda_core::HarnessKind::HarnessParam,
    andromeda_core::HarnessKind::ModelProvider,
    andromeda_core::HarnessKind::ModelRoute,
    andromeda_core::HarnessKind::Tool,
];

/// T08 §4.8 step 9 at the start (T04 §4.3 step 8; Track A's T04-12
/// answer, 2026-12-13), once the kernel serves (steps 13 and 14 ran, so
/// LISA and the services were just started on this generation): the
/// current generation, when it needs it
/// ([`andromeda_harness::store::Meta::needs_start_verify`]), is checked
/// as an activation would be, with nothing reloaded (every part already
/// runs this generation). The checks: `policy.load`, `service.ready` for
/// every service of the generation, `lisa.health`, `tool.selftest` for the
/// tools that changed from the generation it came from, `model.route` when
/// the models may have changed and a key is stored.
///
/// A change's generation then settles as [`settle`] does: rolled back to
/// the generation it replaced while it is still current (T08-11's
/// `rollback_if_current`), audited `generation.rolled_back`. A factory
/// update is never rolled back ([`AtStart::FactoryUpdateFailed`]).
/// `None`: nothing to verify, or the store could not be read (logged).
///
/// The caller skips this while safe mode holds services: their
/// `service.ready` would fail for being held, not for the generation.
pub async fn verify_at_start(
    s: &Settle,
    parts: &dyn Parts,
    paths: &Paths,
    now: DateTime<Utc>,
) -> Option<AtStart> {
    let store = s.store.clone();
    let paths_owned = paths.clone();
    let read = tokio::task::spawn_blocking(move || -> Result<Option<_>, String> {
        let current = store
            .pointers()
            .map_err(|e| e.to_string())?
            .current
            .ok_or("no current generation")?;
        let meta = store.meta(current).map_err(|e| e.to_string())?;
        if !meta.needs_start_verify() {
            return Ok(None);
        }
        let previous = meta
            .parent
            .ok_or("a generation past the first has a parent")?;
        let services: Vec<String> = generation_set(&paths_owned)?
            .into_iter()
            .map(|m| m.name.to_string())
            .collect();
        Ok(Some((meta, previous, services)))
    })
    .await;
    let (meta, previous, services) = match read {
        Ok(Ok(Some(found))) => found,
        Ok(Ok(None)) => return None,
        Ok(Err(why)) => {
            tracing::error!(error = %why, "the start's verification could not read the current generation");
            return None;
        }
        Err(e) => {
            tracing::error!(error = %e, "the start's verification could not read the current generation");
            return None;
        }
    };
    let kinds = meta
        .classification
        .as_ref()
        .map_or_else(|| ALL_CHECKED.into_iter().collect(), |c| c.kinds.clone());
    let change = match meta.source {
        andromeda_harness::store::Source::Change { change } => Some(change),
        _ => None,
    };
    let applied = Applied {
        // A factory update has no change: its id names no journal.
        change: change.unwrap_or_default(),
        generation: meta.generation,
        previous,
        view: String::new(),
        affected: andromeda_harness::apply::Affected {
            kinds,
            services_added: services,
            services_removed: Vec::new(),
            services_changed: Vec::new(),
            restart_lisa: true,
            restart_channels: false,
        },
        packages: None,
        warnings: Vec::new(),
    };
    let fresh = Fresh {
        parts,
        generation: meta.generation,
    };
    // Under the store's lock: still current and still unverified (#395
    // review). [`verify_with`] releases it for the reloads and the checks
    // (no journal here: the applier refuses applies and rollbacks meanwhile,
    // `start_verification_pending`)
    // and records the result only after its re-check, so a concurrent
    // activation never gets this start's result on its generation; a
    // superseded run says so ([`AtStart::FactoryUpdateSuperseded`],
    // [`Settled::Superseded`]).
    let generation = meta.generation;
    let lock = still_unverified(s, generation).await?;
    tracing::info!(%generation, "verifying the current generation at the start");
    let first = verify_with(s, &fresh, &applied, lock).await;
    if let Some(change) = change {
        let settled = settle_after(s, &fresh, &applied, first, now).await;
        return Some(AtStart::Change { change, settled });
    }
    let Verified { v, moved, .. } = first;
    if let Some(current) = moved {
        tracing::info!(generation = %meta.generation, %current, "the factory update was superseded during the start's verification: nothing recorded");
        return Some(AtStart::FactoryUpdateSuperseded {
            generation: meta.generation,
            current,
        });
    }
    parts.settled(meta.generation);
    if v.result.ok {
        return Some(AtStart::FactoryUpdate(v));
    }
    tracing::error!(
        generation = %meta.generation,
        failures = ?v.failures,
        "the factory update failed its verification: it stays current, for a person (a rollback would make the same content)"
    );
    Some(AtStart::FactoryUpdateFailed(v))
}

/// The store's lock, when `generation` is still current and still needs
/// the start's verification once it is held; `None` otherwise (another
/// activation came first, or the store cannot be read: logged).
async fn still_unverified(
    s: &Settle,
    generation: GenerationId,
) -> Option<andromeda_harness::store::StoreLock> {
    let store = s.store.clone();
    let locked = tokio::task::spawn_blocking(move || -> Result<Option<_>, String> {
        let lock = store.lock().map_err(|e| e.to_string())?;
        let current = store.pointers().map_err(|e| e.to_string())?.current;
        let still = current == Some(generation)
            && store
                .meta(generation)
                .map_err(|e| e.to_string())?
                .needs_start_verify();
        Ok(still.then_some(lock))
    })
    .await;
    match locked {
        Ok(Ok(Some(lock))) => Some(lock),
        Ok(Ok(None)) => {
            tracing::info!(%generation, "another activation came first: nothing to verify at the start");
            None
        }
        Ok(Err(why)) => {
            tracing::error!(error = %why, "the start's verification could not lock the store");
            None
        }
        Err(e) => {
            tracing::error!(error = %e, "the start's verification could not lock the store");
            None
        }
    }
}

/// [`Parts`] for a start's verification: the generation every part was
/// just started on reloads nothing; any other (a rollback's, made after a
/// failure) reloads as usual.
struct Fresh<'a> {
    parts: &'a dyn Parts,
    generation: GenerationId,
}

impl Parts for Fresh<'_> {
    fn ports(&self, generation: GenerationId) -> Box<dyn Ports + '_> {
        let ports = self.parts.ports(generation);
        if generation == self.generation {
            Box::new(Started(ports))
        } else {
            ports
        }
    }

    fn settled(&self, generation: GenerationId) {
        self.parts.settled(generation);
    }
}

/// Ports whose reloads are done already: the part runs this generation.
struct Started<'a>(Box<dyn Ports + 'a>);

fn done<T: Send + 'static>(value: T) -> PortFuture<'static, Result<T, String>> {
    Box::pin(async move { Ok(value) })
}

impl ReloadPorts for Started<'_> {
    /// The real reload: it compiles the generation's rules with the
    /// built-in ones again (what step 9 did) and puts them in force, which
    /// is what `policy.load` checks (#395 review blocker: answered here, the
    /// check found nothing reloaded and failed every start).
    fn policy(&self) -> PortFuture<'_, Result<PolicyReloaded, String>> {
        self.0.policy()
    }
    fn gateway(&self) -> PortFuture<'_, Result<GatewayReloaded, String>> {
        done(GatewayReloaded {
            lisa_args_changed: false,
        })
    }
    fn stop_service(&self, _: String) -> PortFuture<'_, Result<(), String>> {
        done(())
    }
    fn restart_service(&self, _: String) -> PortFuture<'_, Result<(), String>> {
        done(())
    }
    fn start_service(&self, _: String) -> PortFuture<'_, Result<(), String>> {
        done(())
    }
    fn schedules(&self) -> PortFuture<'_, Result<(), String>> {
        done(())
    }
    fn tools(&self) -> PortFuture<'_, Result<(), String>> {
        done(())
    }
    fn ui_panels(&self) -> PortFuture<'_, Result<(), String>> {
        done(())
    }
    fn restart_channels(&self) -> PortFuture<'_, Result<(), String>> {
        done(())
    }
    fn restart_lisa(&self) -> PortFuture<'_, Result<(), String>> {
        done(())
    }
}

impl CheckPorts for Started<'_> {
    fn route_key_stored(&self) -> bool {
        self.0.route_key_stored()
    }
    fn skipped(&self, check: &Check) -> Option<String> {
        self.0.skipped(check)
    }
    fn run(&self, check: Check, limit: Duration) -> PortFuture<'_, Result<(), String>> {
        self.0.run(check, limit)
    }
    fn not_run(&self) -> Vec<(String, String)> {
        self.0.not_run()
    }
}

fn unrecovered(failed: Verification, applied: &Applied, why: String) -> Settled {
    tracing::error!(
        generation = %applied.generation,
        error = %why,
        "the new generation failed its verification and could not be rolled back"
    );
    Settled::Unrecovered { failed, why }
}

/// `generation.rolled_back` (T08 §4.8 step 9): which generation failed,
/// what is current now, and why.
fn rolled_back_entry(applied: &Applied, back: &Applied, failed: &Verification) -> AuditEntry {
    let failures: Vec<serde_json::Value> = failed
        .failures
        .iter()
        .map(|(check, why)| json!({"check": check, "why": why}))
        .collect();
    AuditEntry {
        kind: "generation.rolled_back",
        principal: Principal::Kernel,
        session: None,
        call: None,
        change: Some(applied.change),
        generation: Some(back.generation),
        summary: format!(
            "generation {} failed its verification: generation {} has the content of {}",
            applied.generation, back.generation, applied.previous
        ),
        data: json!({
            "from": applied.generation,
            "to": back.generation,
            "content_of": applied.previous,
            "reason": "verification_failed",
            "failures": failures,
        }),
    }
}
