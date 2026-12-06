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
//!   `lisa` restarts when T08-8 says so, or when the gateway reports that
//!   LISA's launch arguments changed. Each reload has the total limit; one
//!   that fails or runs out is recorded as a failed `reload.<part>`, which
//!   fails the verification ("记入验证结果").
//! - **Step 9** runs the checks one after another within the total limit;
//!   `lisa.health` also within its own. A check the total limit left no
//!   time for fails as not run. The caller rolls back on `ok: false`.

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

/// Step 8's parts. Each answers once its part has taken the new
/// generation, or why it could not.
pub trait ReloadPorts: Send + Sync {
    /// Rules and the session template (T02, T04).
    fn policy(&self) -> PortFuture<'_, Result<(), String>>;
    /// Providers and routes (T05).
    fn gateway(&self) -> PortFuture<'_, Result<GatewayReloaded, String>>;
    /// The supervisor (T04 §4.6).
    fn stop_service(&self, name: String) -> PortFuture<'_, Result<(), String>>;
    fn restart_service(&self, name: String) -> PortFuture<'_, Result<(), String>>;
    fn start_service(&self, name: String) -> PortFuture<'_, Result<(), String>>;
    /// The scheduler (T04 §4.7).
    fn schedules(&self) -> PortFuture<'_, Result<(), String>>;
    /// `notifications/tools/list_changed` (T09).
    fn tools(&self) -> PortFuture<'_, Result<(), String>>;
    /// Interface panels (T13).
    fn ui_panels(&self) -> PortFuture<'_, Result<(), String>>;
    /// The channel services.
    fn restart_channels(&self) -> PortFuture<'_, Result<(), String>>;
    fn restart_lisa(&self) -> PortFuture<'_, Result<(), String>>;
}

/// Step 9's checks.
pub trait CheckPorts: Send + Sync {
    /// The default route's key is in the secret store: `model.route` has
    /// something to probe.
    fn route_key_stored(&self) -> bool;
    /// Run `check`, giving up after `limit`.
    fn run(&self, check: Check, limit: Duration) -> PortFuture<'_, Result<(), String>>;
}

/// `harness.toml`'s `[verify]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// `total_timeout_seconds`: step 8, and again step 9.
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
}

/// Steps 8 and 9 for `a`. `selftests`: the changed tools that declare a
/// selftest in the new generation.
pub async fn reload_and_verify(
    a: &Activation,
    selftests: &BTreeSet<String>,
    reloads: &dyn ReloadPorts,
    ports: &dyn CheckPorts,
    limits: Limits,
) -> Verification {
    let plan = ReloadPlan::of(a);
    let mut outcomes = Vec::new();
    let lisa_restarted = reload(&plan, reloads, limits.total, &mut outcomes).await;
    let deadline = Instant::now() + limits.total;
    for check in checks(
        &plan,
        a,
        selftests,
        ports.route_key_stored(),
        lisa_restarted,
    ) {
        let name = check.name();
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            outcomes.push(Outcome {
                name,
                failure: Some(format!(
                    "not run: the verification limit of {:?} had passed",
                    limits.total
                )),
                ms: 0,
            });
            continue;
        }
        let limit = if check == Check::LisaHealth {
            left.min(limits.lisa_health)
        } else {
            left
        };
        let (failure, ms) = timed(limit, ports.run(check, limit)).await;
        outcomes.push(Outcome {
            name,
            failure: failure.err(),
            ms,
        });
    }
    Verification {
        result: verify_result(&outcomes),
        failures: outcomes
            .iter()
            .filter_map(|o| Some((o.name.clone(), o.failure.clone()?)))
            .collect(),
        lisa_restarted,
    }
}

/// Step 8. Failed reloads go into `outcomes`; returns whether `lisa` was
/// restarted.
async fn reload(
    plan: &ReloadPlan,
    ports: &dyn ReloadPorts,
    total: Duration,
    outcomes: &mut Vec<Outcome>,
) -> bool {
    let deadline = Instant::now() + total;
    let mut step = async |name: String, hook: PortFuture<'_, Result<(), String>>| {
        let left = deadline.saturating_duration_since(Instant::now());
        let (result, ms) = timed(left, hook).await;
        if let Err(failure) = result {
            outcomes.push(Outcome {
                name,
                failure: Some(failure),
                ms,
            });
        }
    };
    if plan.policy {
        step("reload.policy".into(), ports.policy()).await;
    }
    let mut lisa = plan.restart_lisa;
    if plan.gateway {
        let gateway = Box::pin(async {
            let reloaded = ports.gateway().await?;
            lisa |= reloaded.lisa_args_changed;
            Ok(())
        });
        step("reload.gateway".into(), gateway).await;
    }
    for name in &plan.services.stop {
        step(
            format!("reload.service.stop:{name}"),
            ports.stop_service(name.clone()),
        )
        .await;
    }
    for name in &plan.services.restart {
        step(
            format!("reload.service.restart:{name}"),
            ports.restart_service(name.clone()),
        )
        .await;
    }
    for name in &plan.services.start {
        step(
            format!("reload.service.start:{name}"),
            ports.start_service(name.clone()),
        )
        .await;
    }
    if plan.schedules {
        step("reload.schedules".into(), ports.schedules()).await;
    }
    if plan.tools {
        step("reload.tools".into(), ports.tools()).await;
    }
    if plan.ui_panels {
        step("reload.ui_panels".into(), ports.ui_panels()).await;
    }
    if plan.restart_channels {
        step("reload.channels".into(), ports.restart_channels()).await;
    }
    if lisa {
        step("reload.lisa".into(), ports.restart_lisa()).await;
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
