//! After T08 activates a generation (T08 §4.8 steps 8 and 9, T04 §4.6):
//! tell each part what changed, then verify the result. The plan and the
//! choice of checks are `andromeda_harness::reload`'s; this runs them
//! through ports the kernel implements (T04-11 wires them as the parts
//! land), within `harness.toml`'s `[verify]` time limits.
//!
//! - **Step 8**, in this order: the policy engine, the gateway, the
//!   services (stop the removed ones, restart the changed ones, start the
//!   new ones), the scheduler, the MCP tool list, the interface panels,
//!   the channels, and last `lisa`, once everything it reads is reloaded.
//!   `lisa` restarts when the plan says so, or when the policy engine or
//!   the gateway reports that LISA's launch arguments changed. A reload
//!   that fails or runs out is recorded as a failed `reload.<part>`, which
//!   fails the verification ("记入验证结果").
//! - **Step 9** runs the checks one after another; `lisa.health` also
//!   within its own limit, and even when the restart failed.
//! - **One deadline** for both steps: `total_timeout_seconds` from the
//!   start. A reload or check it leaves no time for is not started and
//!   fails as not run. The caller rolls back on `ok: false`.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use andromeda_harness::reload::{Activation, Check, Outcome, ReloadPlan, checks, verify_result};
use andromeda_harness::store::VerifyResult;
use tokio::time::Instant;

/// A port's answer.
pub type PortFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What the gateway's reload found (T05).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GatewayReloaded {
    /// The routes LISA is started with changed: `lisa` restarts.
    pub lisa_args_changed: bool,
}

/// What the policy reload found (T02, T04).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PolicyReloaded {
    /// `harness.toml`'s `[loop]`, which goes into LISA's start parameters
    /// (T08 §4.3), changed: `lisa` restarts.
    pub lisa_args_changed: bool,
}

/// Step 8's parts. Each answers once its part has taken the new
/// generation, or why it could not. A reload cut off at the deadline is
/// dropped: a port must leave its part running (the old or the new
/// generation) when its future is dropped.
pub trait ReloadPorts: Send + Sync {
    /// Rules, the session template and `[loop]` (T02, T04).
    fn policy(&self) -> PortFuture<'_, Result<PolicyReloaded, String>>;
    /// Providers, routes and budgets (T05).
    fn gateway(&self) -> PortFuture<'_, Result<GatewayReloaded, String>>;
    /// The supervisor (T04 §4.6).
    fn stop_service(&self, name: String) -> PortFuture<'_, Result<(), String>>;
    fn restart_service(&self, name: String) -> PortFuture<'_, Result<(), String>>;
    fn start_service(&self, name: String) -> PortFuture<'_, Result<(), String>>;
    /// The scheduler (T04 §4.7).
    fn schedules(&self) -> PortFuture<'_, Result<(), String>>;
    /// The tools (T09): the restart of `lisa` every `Tool` change plans is
    /// their reload; nothing is sent (T09 §4.6, T08 §4.8).
    fn tools(&self) -> PortFuture<'_, Result<(), String>>;
    /// Interface panels (T13).
    fn ui_panels(&self) -> PortFuture<'_, Result<(), String>>;
    /// The channel services.
    fn restart_channels(&self) -> PortFuture<'_, Result<(), String>>;
    fn restart_lisa(&self) -> PortFuture<'_, Result<(), String>>;
}

/// Step 9's checks. `service.ready` passes for a service this deployment's
/// profile does not run, and for one that exits 0 to say it does not apply
/// here: the change is not rolled back for those.
pub trait CheckPorts: Send + Sync {
    /// The default route's key is in the secret store: `model.route` has
    /// something to probe.
    fn route_key_stored(&self) -> bool;
    /// Run `check`, giving up after `limit`.
    fn run(&self, check: Check, limit: Duration) -> PortFuture<'_, Result<(), String>>;
    /// Whether `check` does not apply to the generation being verified, and
    /// why: it is then recorded passed with that reason
    /// ([`VerifyCheck::skipped`](andromeda_harness::store::VerifyCheck)),
    /// not run. `model.route` on a generation that routes no default
    /// (`chat`) model is `no_default_route` (release item 46): a factory
    /// state without a route must verify, or every first failed change
    /// would strand the system. A change that removes the base's default
    /// route is warned of at validation (`removes_default_route`).
    fn skipped(&self, _check: &Check) -> Option<String> {
        None
    }
    /// The checks that passed without running, and why: a service a
    /// reload kept parked (held by safe mode, or parked by an emergency
    /// stop) has no run to verify (#340 re-review).
    fn not_run(&self) -> Vec<(String, String)> {
        Vec::new()
    }
}

/// `harness.toml`'s `[verify]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// `total_timeout_seconds`: steps 8 and 9 together.
    pub total: Duration,
    /// `lisa_health_timeout_seconds`.
    pub lisa_health: Duration,
}

impl Limits {
    #[must_use]
    pub fn of(v: &andromeda_harness::manifest::harness::Verify) -> Self {
        Self {
            total: Duration::from_secs(u64::from(v.total_timeout_seconds)),
            lisa_health: Duration::from_secs(u64::from(v.lisa_health_timeout_seconds)),
        }
    }
}

/// How the activation fared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// For `meta.json`: the checks, the failed reloads, and whether all
    /// passed.
    pub result: VerifyResult,
    /// Each failure and why, for the change's `rolled_back` record.
    pub failures: Vec<(String, String)>,
    /// Step 8 restarted (or tried to restart) `lisa`.
    pub lisa_restarted: bool,
    /// Checks that passed without running ([`CheckPorts::not_run`]):
    /// recorded "not run (parked)", so they are never read as a pass of
    /// their own.
    pub not_run: Vec<(String, String)>,
}

impl Verification {
    /// Whether `lisa.health` ran and passed. A `lisa` kept parked passes
    /// the verification (the change is not rolled back for it) but is not
    /// healthy: a fallback must ask this, never `result.ok`, before it
    /// counts LISA as healthy (ADR 0007, #340 re-review).
    #[must_use]
    pub fn lisa_healthy(&self) -> bool {
        let name = Check::LisaHealth.name();
        self.result.checks.iter().any(|c| c.name == name && c.ok)
            && !self.not_run.iter().any(|(n, _)| *n == name)
    }
}

/// Steps 8 and 9 for `a`. Not under the store's lock (item 45, T08 §4.8):
/// a restarted `lisa`'s preflight takes it; the caller holds it to read
/// and to record (`activation::verify_with`). `selftests`: the changed
/// tools that declare a selftest in the new generation. Both steps share
/// one deadline, `limits.total` from now.
pub async fn reload_and_verify(
    a: &Activation,
    selftests: &BTreeSet<String>,
    reloads: &dyn ReloadPorts,
    ports: &dyn CheckPorts,
    limits: Limits,
) -> Verification {
    let plan = ReloadPlan::of(a);
    let mut run = Run {
        deadline: Instant::now() + limits.total,
        total: limits.total,
        outcomes: Vec::new(),
    };
    let lisa_restarted = reload(&plan, reloads, &mut run).await;
    // A failed reload is recorded, a successful one is not: whether the
    // gateway holds this generation's routes (#466 review).
    let gateway_failed = run.outcomes.iter().any(|o| o.name == "reload.gateway");
    for check in checks(
        &plan,
        a,
        selftests,
        ports.route_key_stored(),
        lisa_restarted,
    ) {
        let own = (check == Check::LisaHealth).then_some(limits.lisa_health);
        let name = check.name();
        // `model.route` (and whether it applies) is read from the gateway:
        // when its reload failed or never started, the gateway still holds
        // the previous generation's routes, and neither a probe nor a skip
        // would say anything true of this one (#466 review, ADR 0007).
        if check == Check::ModelRoute && gateway_failed {
            run.outcomes.push(Outcome {
                name,
                failure: Some(GATEWAY_NOT_RELOADED.to_owned()),
                ms: 0,
                skipped: None,
            });
            continue;
        }
        if let Some(reason) = ports.skipped(&check) {
            run.outcomes.push(Outcome {
                name,
                failure: None,
                ms: 0,
                skipped: Some(reason),
            });
            continue;
        }
        run.step(name, own, |limit| ports.run(check, limit)).await;
    }
    let outcomes = run.outcomes;
    Verification {
        result: verify_result(&outcomes),
        failures: outcomes
            .iter()
            .filter_map(|o| Some((o.name.clone(), o.failure.clone()?)))
            .collect(),
        lisa_restarted,
        not_run: ports.not_run(),
    }
}

/// `model.route`'s failure when `reload.gateway` did not succeed.
pub const GATEWAY_NOT_RELOADED: &str = "not run: reload.gateway did not succeed, so the gateway does not hold this generation's routes";

/// One deadline for steps 8 and 9, and what they recorded.
struct Run {
    deadline: Instant,
    total: Duration,
    outcomes: Vec<Outcome>,
}

impl Run {
    /// `hook` (given its limit) if time is left, within the time left and
    /// `own`. One the deadline left no time for is not started at all: a
    /// started reload could stop a part and be dropped half done (#282
    /// review). Failures are recorded; a success returns its value.
    async fn step<'p, T>(
        &mut self,
        name: String,
        own: Option<Duration>,
        hook: impl FnOnce(Duration) -> PortFuture<'p, Result<T, String>>,
    ) -> Option<T> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            self.outcomes.push(Outcome {
                name,
                failure: Some(format!(
                    "not run: the limit of {:?} for reloading and verifying had passed",
                    self.total
                )),
                ms: 0,
                skipped: None,
            });
            return None;
        }
        let limit = own.map_or(left, |own| own.min(left));
        let (result, ms) = timed(limit, hook(limit)).await;
        let recorded = name.starts_with("reload.");
        match result {
            Ok(value) => {
                // Checks are recorded passed or failed; reloads only failed.
                if !recorded {
                    self.outcomes.push(Outcome {
                        name,
                        failure: None,
                        ms,
                        skipped: None,
                    });
                }
                Some(value)
            }
            Err(failure) => {
                self.outcomes.push(Outcome {
                    name,
                    failure: Some(failure),
                    ms,
                    skipped: None,
                });
                None
            }
        }
    }
}

/// Step 8. Failed reloads go into `run`; returns whether `lisa` was to be
/// restarted (its health is checked even when the restart failed).
async fn reload(plan: &ReloadPlan, ports: &dyn ReloadPorts, run: &mut Run) -> bool {
    let mut lisa = plan.restart_lisa;
    if plan.policy
        && let Some(reloaded) = run
            .step("reload.policy".into(), None, |_| ports.policy())
            .await
    {
        lisa |= reloaded.lisa_args_changed;
    }
    if plan.gateway
        && let Some(reloaded) = run
            .step("reload.gateway".into(), None, |_| ports.gateway())
            .await
    {
        lisa |= reloaded.lisa_args_changed;
    }
    for name in &plan.services.stop {
        let label = format!("reload.service.stop:{name}");
        run.step(label, None, |_| ports.stop_service(name.clone()))
            .await;
    }
    for name in &plan.services.restart {
        let label = format!("reload.service.restart:{name}");
        run.step(label, None, |_| ports.restart_service(name.clone()))
            .await;
    }
    for name in &plan.services.start {
        let label = format!("reload.service.start:{name}");
        run.step(label, None, |_| ports.start_service(name.clone()))
            .await;
    }
    if plan.schedules {
        run.step("reload.schedules".into(), None, |_| ports.schedules())
            .await;
    }
    if plan.tools {
        run.step("reload.tools".into(), None, |_| ports.tools())
            .await;
    }
    if plan.ui_panels {
        run.step("reload.ui_panels".into(), None, |_| ports.ui_panels())
            .await;
    }
    if plan.restart_channels {
        run.step("reload.channels".into(), None, |_| ports.restart_channels())
            .await;
    }
    if lisa {
        run.step("reload.lisa".into(), None, |_| ports.restart_lisa())
            .await;
    }
    lisa
}

/// `hook` within `limit`, and how long it took in milliseconds.
async fn timed<T>(
    limit: Duration,
    hook: impl Future<Output = Result<T, String>>,
) -> (Result<T, String>, u64) {
    let start = Instant::now();
    let result = tokio::time::timeout(limit, hook)
        .await
        .unwrap_or_else(|_| Err(format!("timed out after {limit:?}")));
    let ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    (result, ms)
}
