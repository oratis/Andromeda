//! T08 §4.8 steps 8 and 9 (T08-9): which parts an activation tells to
//! reload, and which checks then verify the new generation. Pure: the
//! kernel (T04-11) runs the plan through its own ports and records the
//! outcome in `meta.json`'s `verify` ([`VerifyResult`]).
//!
//! - **Step 8** ([`ReloadPlan::of`]) follows the reload table of §4.8:
//!   rules and parameters go to the policy engine, providers and routes to
//!   the gateway, services to the supervisor (T04 §4.6: start, stop,
//!   restart), schedules to the scheduler, tools to the MCP server's
//!   `tools/list_changed`, interface panels to T13. Whether `lisa` restarts
//!   is T11's conclusion, which T08-8 already drew ([`Activation`]'s
//!   `restart_lisa`); skills reload in LISA itself.
//! - **Step 9** ([`checks`]) runs only the checks the change touches, in
//!   the order of the verification table. A reload that failed is a failed
//!   check of its own (`reload.<part>`), so it rolls the change back like
//!   any other failure ("记入验证结果").

use std::collections::{BTreeMap, BTreeSet};

use andromeda_core::HarnessKind;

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
    /// Packages the change added (T08-10's diff).
    pub packages_added: Vec<String>,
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
    /// their next authorization.
    pub policy: bool,
    /// `ModelProvider`, `ModelRoute`: the gateway reloads (T05). It says
    /// whether LISA's launch arguments changed; `lisa` then restarts.
    pub gateway: bool,
    /// `Service`.
    pub services: ServiceActions,
    /// `Schedule`.
    pub schedules: bool,
    /// `Tool`: the MCP server sends `notifications/tools/list_changed` (T09).
    pub tools: bool,
    /// `UiPanel` (T13).
    pub ui_panels: bool,
    /// `Hook`, `LisaConfig`, `Channel` as T11 decides (T08-8).
    pub restart_lisa: bool,
    pub restart_channels: bool,
}

impl ReloadPlan {
    /// The plan for `a`, following §4.8's reload table.
    #[must_use]
    pub fn of(a: &Activation) -> Self {
        let any = |kinds: &[HarnessKind]| kinds.iter().any(|k| a.kinds.contains(k));
        Self {
            policy: any(&[HarnessKind::PolicyRule, HarnessKind::HarnessParam]),
            gateway: any(&[HarnessKind::ModelProvider, HarnessKind::ModelRoute]),
            services: ServiceActions {
                start: a.services_added.clone(),
                stop: a.services_removed.clone(),
                restart: a.services_changed.clone(),
            },
            schedules: any(&[HarnessKind::Schedule]),
            tools: any(&[HarnessKind::Tool]),
            ui_panels: any(&[HarnessKind::UiPanel]),
            restart_lisa: a.restart_lisa,
            restart_channels: a.restart_channels,
        }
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
    /// `packages.present`: every added package can be queried.
    PackagesPresent(Vec<String>),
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
/// is in the secret store (without it there is nothing to probe).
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
    if plan.gateway && route_key_stored {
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
