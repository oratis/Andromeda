//! T08 §4.8 steps 8 and 9 (T08-9): which parts an activation tells to
//! reload, and which checks then verify the new generation. Pure: the
//! kernel (T04-11) runs the plan through its own ports and records the
//! outcome in `meta.json`'s `verify` ([`VerifyResult`]).
//!
//! - **Step 8** ([`ReloadPlan::of`]) follows the reload table of §4.8 as
//!   T11 §12 #10 settled it, one arm per kind so a new kind cannot slip
//!   through: rules and parameters go to the policy engine, parameters
//!   (the budgets, F05 §3.6), providers and routes to the gateway, services
//!   to the supervisor (T04 §4.6: start, stop, restart), schedules to the
//!   scheduler, interface panels to T13. Tools restart `lisa`, which is
//!   their reload (its MCP server reads the tools at start; LISA's client
//!   ignores `tools/list_changed`, T11 F7, until L10, so none is sent);
//!   hooks and LISA's configuration restart `lisa`; channels
//!   restart only the channel services. T08-8's flags add what its LISA
//!   paths need. Skills reload in LISA itself.
//! - **Step 9** ([`checks`]) runs only the checks the change touches, in
//!   the order of the verification table. A reload that failed is a failed
//!   check of its own (`reload.<part>`), so it rolls the change back like
//!   any other failure ("记入验证结果").

use std::collections::{BTreeMap, BTreeSet};

use andromeda_core::{HarnessKind, PackageManager};

use crate::manifest::packages::PackageEntry;

use crate::store::{Domain, EntryOp, Manifest, VerifyCheck, VerifyResult};

/// What an activation changed: T08-8's `Affected`, with the tools whose
/// directory changed and the packages the change added.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Activation {
    /// Every kind of component whose content changed.
    pub kinds: BTreeSet<HarnessKind>,
    /// `services/<name>.toml` that appeared, disappeared or changed.
    pub services_added: Vec<String>,
    pub services_removed: Vec<String>,
    pub services_changed: Vec<String>,
    /// A LISA-domain path whose change needs `lisa` restarted (T11 §4.12).
    pub restart_lisa: bool,
    /// `channels.json` changed: the channel services restart.
    pub restart_channels: bool,
    /// `tools/<name>/` whose content changed ([`changed_tools`]).
    pub tools_changed: BTreeSet<String>,
    /// Packages the change installed (T08-10's diff), with their manager,
    /// without the apt packages deferred to the next start (#248 V11):
    /// those are not there yet, and the change stands.
    pub packages_added: Vec<(PackageManager, PackageEntry)>,
}

/// What the supervisor does with the service manifests (T04 §4.6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceActions {
    pub start: Vec<String>,
    pub stop: Vec<String>,
    pub restart: Vec<String>,
}

impl ServiceActions {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.start.is_empty() && self.stop.is_empty() && self.restart.is_empty()
    }
}

/// Step 8: who is told what. A part nothing changed for is left alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // one flag per row of §4.8's reload table
pub struct ReloadPlan {
    /// `PolicyRule`, `HarnessParam`: rules and the session template reload
    /// (T02, T04); envelopes already issued are judged by the new rules at
    /// their next authorization. It says whether LISA's launch arguments
    /// (`[loop]`) changed; `lisa` then restarts.
    pub policy: bool,
    /// `ModelProvider`, `ModelRoute`, and `HarnessParam` for the budgets:
    /// the gateway reloads (T05 `reload`, F05 §3.6). It says whether LISA's
    /// launch arguments changed; `lisa` then restarts.
    pub gateway: bool,
    /// `Service`.
    pub services: ServiceActions,
    /// `Schedule`.
    pub schedules: bool,
    /// `Tool`: the restart of `lisa` (below) is the reload: the MCP server
    /// is LISA's child and reads the generation's tools when it starts
    /// (T09 §4.6); no `tools/list_changed` is sent, LISA ignores it until
    /// L10.
    pub tools: bool,
    /// `UiPanel` (T13).
    pub ui_panels: bool,
    /// `Tool`, `Hook`, `LisaConfig` (T11 §12 #10), or T08-8's flag.
    pub restart_lisa: bool,
    /// `Channel`, or T08-8's flag.
    pub restart_channels: bool,
}

impl ReloadPlan {
    /// The plan for `a`, following §4.8's reload table.
    #[must_use]
    pub fn of(a: &Activation) -> Self {
        let mut plan = Self {
            services: ServiceActions {
                start: a.services_added.clone(),
                stop: a.services_removed.clone(),
                restart: a.services_changed.clone(),
            },
            restart_lisa: a.restart_lisa,
            restart_channels: a.restart_channels,
            ..Self::default()
        };
        // Every kind has its arm: a new one does not compile until it says
        // what it reloads (#282 review).
        for kind in &a.kinds {
            match kind {
                HarnessKind::PolicyRule => plan.policy = true,
                HarnessKind::HarnessParam => {
                    plan.policy = true;
                    plan.gateway = true;
                }
                HarnessKind::ModelProvider | HarnessKind::ModelRoute => plan.gateway = true,
                HarnessKind::Schedule => plan.schedules = true,
                HarnessKind::Tool => {
                    plan.tools = true;
                    plan.restart_lisa = true;
                }
                HarnessKind::UiPanel => plan.ui_panels = true,
                HarnessKind::Hook | HarnessKind::LisaConfig => plan.restart_lisa = true,
                HarnessKind::Channel => plan.restart_channels = true,
                // Services act by the lists above. The rest are read when
                // used, or reloaded by LISA itself; packages are step 4's
                // and checked by `packages.present`.
                HarnessKind::Service
                | HarnessKind::Skill
                | HarnessKind::Agent
                | HarnessKind::Memory
                | HarnessKind::Package => {}
            }
        }
        plan
    }

    /// Nothing to tell anyone (a change of skills, memory or agents only).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// One check of step 9, named as `meta.json` records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    /// `policy.load`: the rules parse and no built-in rule is shadowed.
    PolicyLoad,
    /// `tool.selftest:<name>`: the tool's selftest exits 0 in its time.
    ToolSelftest(String),
    /// `service.ready:<name>`: the readiness probe passes.
    ServiceReady(String),
    /// `model.route`: the default route answers a connectivity probe.
    ModelRoute,
    /// `lisa.health`: LISA's health endpoint answers in its time.
    LisaHealth,
    /// `packages.present`: every added package can be queried, by its
    /// manager.
    PackagesPresent(Vec<(PackageManager, PackageEntry)>),
}

impl Check {
    #[must_use]
    pub fn name(&self) -> String {
        match self {
            Self::PolicyLoad => "policy.load".into(),
            Self::ToolSelftest(tool) => format!("tool.selftest:{tool}"),
            Self::ServiceReady(service) => format!("service.ready:{service}"),
            Self::ModelRoute => "model.route".into(),
            Self::LisaHealth => "lisa.health".into(),
            Self::PackagesPresent(_) => "packages.present".into(),
        }
    }
}

/// What step 9 checks after `plan` ran, in the order of §4.8's table.
/// `selftests`: the changed tools that declare a selftest (in the new
/// generation's `tool.toml`). `route_key_stored`: the default route's key
/// is in the secret store (without it there is nothing to probe); the
/// route is probed only when routes or providers changed, not for a budget.
/// `lisa_restarted`: step 8 restarted `lisa`, by the plan or because the
/// gateway reported new launch arguments.
#[must_use]
pub fn checks(
    plan: &ReloadPlan,
    a: &Activation,
    selftests: &BTreeSet<String>,
    route_key_stored: bool,
    lisa_restarted: bool,
) -> Vec<Check> {
    let mut out = Vec::new();
    if plan.policy {
        out.push(Check::PolicyLoad);
    }
    out.extend(
        a.tools_changed
            .iter()
            .filter(|t| selftests.contains(*t))
            .map(|t| Check::ToolSelftest(t.clone())),
    );
    let mut ready: Vec<&String> = plan
        .services
        .start
        .iter()
        .chain(&plan.services.restart)
        .collect();
    ready.sort();
    ready.dedup();
    out.extend(ready.into_iter().map(|s| Check::ServiceReady(s.clone())));
    let routes = [HarnessKind::ModelProvider, HarnessKind::ModelRoute]
        .iter()
        .any(|k| a.kinds.contains(k));
    if routes && route_key_stored {
        out.push(Check::ModelRoute);
    }
    if lisa_restarted {
        out.push(Check::LisaHealth);
    }
    if !a.packages_added.is_empty() {
        out.push(Check::PackagesPresent(a.packages_added.clone()));
    }
    out
}

/// One outcome of step 8 or 9.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// A [`Check::name`], or `reload.<part>` for a reload of step 8.
    pub name: String,
    /// `None` when it passed; why it did not otherwise.
    pub failure: Option<String>,
    pub ms: u64,
    /// The check does not apply to this generation, and why
    /// ([`VerifyCheck::skipped`]): not run, and passed.
    pub skipped: Option<String>,
}

/// What `meta.json` records: every outcome, and whether all passed. The
/// reasons stay with the change (its `rolled_back` record).
#[must_use]
pub fn verify_result(outcomes: &[Outcome]) -> VerifyResult {
    VerifyResult {
        ok: outcomes.iter().all(|o| o.failure.is_none()),
        checks: outcomes
            .iter()
            .map(|o| VerifyCheck {
                name: o.name.clone(),
                ok: o.failure.is_none(),
                ms: o.ms,
                skipped: o.skipped.clone(),
            })
            .collect(),
    }
}

/// The tools whose directory differs between two generations' overlays
/// on the same factory layer: `None` when the layers differ (a factory
/// update), where any tool may have changed.
#[must_use]
pub fn changed_tools(old: &Manifest, new: &Manifest) -> Option<BTreeSet<String>> {
    if old.factory_digest != new.factory_digest {
        return None;
    }
    // Andromeda-domain paths under `tools/<name>/`, with what each does.
    let tools = |m: &Manifest| -> BTreeMap<(String, String), EntryOp> {
        m.entries
            .iter()
            .filter(|e| e.domain == Domain::Andromeda)
            .filter_map(|e| {
                let (name, _) = e.path.strip_prefix("tools/")?.split_once('/')?;
                Some(((name.to_owned(), e.path.clone()), e.op.clone()))
            })
            .collect()
    };
    let (before, after) = (tools(old), tools(new));
    Some(
        before
            .keys()
            .chain(after.keys())
            .filter(|key| before.get(*key) != after.get(*key))
            .map(|(name, _)| name.clone())
            .collect(),
    )
}
