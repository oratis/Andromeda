//! T08-7 part 2a: `/v2/changes` in production (T08 §4.5, §4.6, §4.11).
//!
//! Every row is mounted through the endpoint table (`boot::routes`), so the
//! table's principals, the emergency stop, the body limits and the viewer
//! rule (no redactor, no viewer: these rows answer `viewer` 403) all hold.
//!
//! - **Submit** (`POST /v2/changes`): the body is T08-5's `ChangeRequest`,
//!   with its limits (`propose`: 1–256 operations, 8 MiB decoded in all and
//!   2 MiB a file, the path rules, `mode` 0644 or 0755, the title and
//!   rationale lengths, no path twice, or `rollback_to` instead of
//!   operations). The harness names one of its own open sessions; an
//!   operator names none. Then T08-6's `validate` with the kernel's own
//!   checks ([`KernelChecks`]), T08-12's `preview`, and
//!   `ChangeService::submit`, which asks T02 ([`KernelJudge`]).
//! - **Reads**: `GET /v2/changes?state=&limit=` and `GET /v2/changes/{id}`;
//!   `POST /v2/changes/{id}/preview`.
//! - **Withdraw**: the proposing session (the harness names it) or an
//!   operator.
//! - **Apply**: `expected_digest`, and the harness's own open session.
//!   The applier is the kernel's [`ApplierSlot`]: boot puts the production
//!   applier in (`applier.rs`, T08-7 part 2); with [`NotWired`] in its
//!   place an apply answers 503 and the change stays `approved`, untouched.
//!
//! The broker's decisions reach the changes through `ChangeService::sync`:
//! at start, after every change request that writes (submit, withdraw,
//! apply), and every [`SYNC_EVERY`] from [`maintain`], which also runs
//! `retain` daily. Reads write nothing.

use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use andromeda_core::{
    ChangeDirection, ChangeId, HostPattern, Paths, Principal, PrincipalSeparation, SecretName,
    SessionId,
};
use andromeda_gateway::SecretStore;
use andromeda_gateway::registry::{compile_models, models_direction, upstream_hosts};
use andromeda_harness::change::{
    ChangeError as ProposeError, ChangeRequest, ChannelUrls, ImagePackageManagers, ModelFacts,
    ModelRegistry, ModelsText, Operation, PathError, PolicyRules, Proposal, SecretValues,
    ServiceManifests, Submitter, TextFile, Validation, Validators, WireOp, classify_path, preview,
    propose, validate,
};
use andromeda_harness::change::{DEFAULT_ROUTE_UNKNOWN, REMOVES_DEFAULT_ROUTE};
use andromeda_harness::store::Domain;
use andromeda_harness::store::GenerationStore;
use andromeda_harness::view::Layout;
use andromeda_harness::{ManifestError, ServiceManifest, ServiceSource, start_order};
use andromeda_policy::{
    ChangeFacts, ChangeRule, PathVars, RouteRemoval, RuleSet, RuleSource, change_rows,
    rules_direction,
};
use andromeda_runtime::sessions::{KernelContext, SessionError, SessionService, SessionView};
use axum::Extension;
use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::activation_tasks::Activations;
use crate::changes::{
    APPLY_NOT_WIRED, Activated, Applier, ApplyFailure, ApprovedChange, Caller, ChangeError,
    ChangeJudge, ChangeRecord, ChangeService, ChangeState, Effect, Judgement, Reason, Recovered,
    Refusal,
};
use crate::endpoints::error;
use crate::kernel::BootContext;
use crate::listen::Caller as Peer;
use crate::start_recovery::ChangeOutcome;
use andromeda_runtime::sessions::PortFuture;

/// How often [`maintain`] follows the broker.
pub const SYNC_EVERY: Duration = Duration::from_secs(30);

/// How often [`maintain`] removes finished records past their keep.
pub const RETAIN_EVERY: TimeDelta = TimeDelta::days(1);

/// `GET /v2/changes` without `limit`, and its ceiling.
pub const DEFAULT_LIST: usize = 50;
pub const MAX_LIST: usize = 500;

// ---- T02, through the proposer ----

/// The production [`ChangeJudge`] (T02 §4.10, §4.12):
/// - the harness's change is judged in the session that proposes it
///   (`SessionService::judge_change`: its envelope, grants, mode and
///   taint), and a session that is not open is denied;
/// - an operator's change is the table on its own (`change_rows`):
///   untainted, a person present, row 3 when principals are fully
///   separate;
/// - the kernel's own change (a drift revert, `system`) is the table as a
///   tainted proposer.
///
/// Whatever the proposer, each exposed command tool the proposal puts gets
/// a `tool_program_exposed` reason ([`tool_program_reasons`]): an approval
/// detail, not a change of the effect.
///
/// A change on another base than the context's generation is denied
/// `generation_conflict`, as `evaluate` does for a session.
pub struct KernelJudge {
    pub sessions: SessionService,
    pub context: Arc<BootContext>,
    /// Where a proposal's staged content is read from, and the layout its
    /// tool paths resolve in.
    pub store: GenerationStore,
    pub layout: Layout,
}

/// The reason code of [`tool_program_reasons`], registered in T02 §4.8
/// (`ReasonCode::ToolProgramExposed`, an approval detail).
pub const TOOL_PROGRAM_EXPOSED: &str = andromeda_policy::ReasonCode::ToolProgramExposed.as_str();

/// The scope of a tool's hosts, as the person approving must read it
/// (#402 review): per-tool host scoping is cooperative against other code
/// running in the same account, a v0.2.0 residual (T06 §4.9.3). Added to a
/// tool's `tool_program_exposed` message when its `requires.network` is not
/// empty; a tool change never carries `adds_egress` as a reason (every
/// `tools/` path is executable content, row 7), so this is its only text.
pub const SHARED_ACCOUNT_HOSTS: &str =
    "other code running in the session's account may also be able to reach these hosts";

/// T02 §4.5's approval detail (#386): one reason per tool whose files the
/// proposal puts anything under (`tools/<name>/…`) when the resulting tool
/// (the base generation's, with the proposal's `tool.toml` if it puts one)
/// is an exposed command tool (`expose_to_harness = true`, `entry.type =
/// "command"`), naming the exact program harness sessions will be able to
/// run: the path its envelope grant names, resolved the same way
/// (`tool_exec::exposed_program`). Nothing for a tool the proposal
/// deletes, one not exposed, or `mcp_*`.
///
/// # Errors
/// A manifest that cannot be read or parsed (ADR 0007: the detail is not
/// left out silently; the judgement fails, `policy_unavailable`).
pub fn tool_program_reasons(
    store: &GenerationStore,
    layout: &Layout,
    proposal: &Proposal,
) -> Result<Vec<Reason>, String> {
    use andromeda_harness::ToolManifest;
    use andromeda_harness::change::Operation;
    use andromeda_harness::tool_exec::{exposed_program, generation_tool};
    let tool_of = |path: &str| -> Option<String> {
        let rest = path.strip_prefix("tools/")?;
        let (name, _) = rest.split_once('/')?;
        (!name.is_empty()).then(|| name.to_owned())
    };
    let mut names = std::collections::BTreeSet::new();
    let mut manifests = std::collections::BTreeMap::new();
    let mut deleted = std::collections::BTreeSet::new();
    for op in &proposal.operations {
        match op {
            Operation::Put {
                domain: Domain::Andromeda,
                path,
                sha256,
                ..
            } => {
                let Some(name) = tool_of(path) else { continue };
                if path == &format!("tools/{name}/tool.toml") {
                    manifests.insert(name.clone(), sha256.clone());
                }
                names.insert(name);
            }
            Operation::Delete {
                domain: Domain::Andromeda,
                path,
            } => {
                if let Some(name) = path
                    .strip_prefix("tools/")
                    .map(|rest| rest.strip_suffix("/tool.toml").unwrap_or(rest))
                    .filter(|n| !n.is_empty() && !n.contains('/'))
                {
                    deleted.insert(name.to_owned());
                }
            }
            Operation::Put { .. } | Operation::Delete { .. } => {}
        }
    }
    let mut reasons = Vec::new();
    for name in names.difference(&deleted) {
        let tool = match manifests.get(name) {
            Some(sha256) => {
                let bytes = store
                    .objects()
                    .get(sha256)
                    .map_err(|e| format!("tools/{name}/tool.toml: {e}"))?;
                let text = std::str::from_utf8(&bytes)
                    .map_err(|e| format!("tools/{name}/tool.toml: {e}"))?;
                Some(ToolManifest::parse(name, text).map_err(|e| e.to_string())?)
            }
            None => {
                generation_tool(store, layout, proposal.base_generation, name).map_err(|e| {
                    format!(
                        "tools/{name}/tool.toml in generation {}: {e}",
                        proposal.base_generation
                    )
                })?
            }
        };
        let Some(tool) = tool else { continue };
        let Some(program) = exposed_program(layout, name, &tool) else {
            continue;
        };
        let program = program
            .to_str()
            .ok_or_else(|| format!("tools/{name}: the program path is not UTF-8"))?;
        let base = format!(
            "harness sessions will be able to run {program} (a generation tool, T02 §4.5), even where the session's Exec template restricts programs"
        );
        let message = if tool.requires.network.is_empty() {
            base
        } else {
            format!(
                "{base}; its runs reach {} (requires.network), and {SHARED_ACCOUNT_HOSTS}",
                tool.requires.network.join(", ")
            )
        };
        reasons.push(reason(TOOL_PROGRAM_EXPOSED, message));
    }
    Ok(reasons)
}

impl std::fmt::Debug for KernelJudge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelJudge").finish_non_exhaustive()
    }
}

fn reason(code: &str, message: impl Into<String>) -> Reason {
    Reason {
        code: code.to_owned(),
        message: message.into(),
    }
}

fn deny(code: &str, message: impl Into<String>) -> Judgement {
    Judgement {
        effect: Effect::Deny,
        reasons: vec![reason(code, message)],
        tainted: false,
        taint_sources: Vec::new(),
    }
}

/// The table's answer as a judgement: a confirmation of `never` allows.
/// The kernel's own change goes to a person: an allow becomes a question.
fn kernel_asks(mut judged: Judgement) -> Judgement {
    if judged.effect == Effect::Allow {
        judged.effect = Effect::Ask;
        judged.reasons.push(reason(
            "kernel_change_asks",
            "content the kernel found outside the pipeline: a person decides (T08 §4.9)",
        ));
    }
    judged
}

/// What V5 found about the base generation's default (`chat`) model route
/// (release item 46), from the report the change passed: removed when it
/// warned [`REMOVES_DEFAULT_ROUTE`]; unknown when it warned
/// [`DEFAULT_ROUTE_UNKNOWN`] (the base's model files do not compile), or the
/// report did not pass, so V5 may not have run (ADR 0007: never taken as
/// "no"); otherwise kept.
fn route_removal(validation: &Validation) -> RouteRemoval {
    let warned = |code: &str| validation.findings.iter().any(|f| f.code == code);
    if warned(REMOVES_DEFAULT_ROUTE) {
        RouteRemoval::Yes
    } else if !validation.ok || warned(DEFAULT_ROUTE_UNKNOWN) {
        RouteRemoval::Unknown
    } else {
        RouteRemoval::No
    }
}

fn by_table(
    proposal: &Proposal,
    removes_default_route: RouteRemoval,
    principal: Principal,
    separation: PrincipalSeparation,
    tainted: bool,
) -> Judgement {
    let rows = change_rows(
        &proposal.classification,
        removes_default_route,
        principal,
        separation,
        tainted,
    );
    let effect = match rows.rule {
        ChangeRule::Deny => Effect::Deny,
        ChangeRule::Allow | ChangeRule::Confirm(andromeda_core::ConfirmationPolicy::Never) => {
            Effect::Allow
        }
        ChangeRule::Confirm(_) => Effect::Ask,
    };
    Judgement {
        effect,
        reasons: rows
            .reasons
            .into_iter()
            .map(|(code, message)| reason(code.as_str(), message))
            .collect(),
        tainted,
        taint_sources: Vec::new(),
    }
}

impl ChangeJudge for KernelJudge {
    fn judge<'a>(
        &'a self,
        change: ChangeId,
        proposal: &'a Proposal,
        validation: &'a Validation,
    ) -> PortFuture<'a, Result<Judgement, String>> {
        Box::pin(async move {
            let mut judgement = self
                .judged(change, proposal, route_removal(validation))
                .await?;
            // A detail for the person approving: a denied change has no
            // one to approve it, and its own code stays its result.
            if judgement.effect == Effect::Deny {
                return Ok(judgement);
            }
            let (store, layout, staged) =
                (self.store.clone(), self.layout.clone(), proposal.clone());
            let exposed =
                tokio::task::spawn_blocking(move || tool_program_reasons(&store, &layout, &staged))
                    .await
                    .map_err(|e| format!("reading the proposal's tools: {e}"))??;
            judgement.reasons.extend(exposed);
            Ok(judgement)
        })
    }
}

impl KernelJudge {
    /// The judgement by the proposer, before the approval details.
    async fn judged(
        &self,
        change: ChangeId,
        proposal: &Proposal,
        removes_default_route: RouteRemoval,
    ) -> Result<Judgement, String> {
        {
            let snapshot = self.context.snapshot();
            let facts = ChangeFacts {
                id: change,
                content_digest: proposal.digest.as_str(),
                base_generation: proposal.base_generation,
                classification: &proposal.classification,
                removes_default_route,
            };
            let separation = snapshot.posture.principal_separation;
            match proposal.proposer {
                Submitter::Harness => {
                    let Some(session) = proposal.session else {
                        return Ok(deny("session_closed", "the harness named no session"));
                    };
                    match self
                        .sessions
                        .judge_change(session, &facts, Utc::now())
                        .await
                    {
                        Ok(judged) => Ok(Judgement {
                            effect: match judged.verdict.effect {
                                andromeda_core::Effect::Allow => Effect::Allow,
                                andromeda_core::Effect::Ask => Effect::Ask,
                                andromeda_core::Effect::Deny => Effect::Deny,
                            },
                            reasons: judged
                                .verdict
                                .reasons
                                .iter()
                                .map(|r| reason(&r.code, r.message.clone()))
                                .collect(),
                            tainted: judged.tainted,
                            taint_sources: judged
                                .taint_sources
                                .iter()
                                .filter_map(|s| serde_json::to_value(s).ok())
                                .collect(),
                        }),
                        Err(SessionError::NotFound(_)) => Ok(deny(
                            "session_closed",
                            "the proposing session is not an open session of the harness",
                        )),
                        Err(e) => Err(e.to_string()),
                    }
                }
                proposer @ (Submitter::Operator | Submitter::System) => {
                    if proposal.base_generation != snapshot.generation {
                        return Ok(deny(
                            "generation_conflict",
                            format!(
                                "the change is based on generation {}, the kernel runs {}",
                                proposal.base_generation, snapshot.generation
                            ),
                        ));
                    }
                    Ok(if proposer == Submitter::Operator {
                        by_table(
                            proposal,
                            removes_default_route,
                            Principal::Operator,
                            separation,
                            false,
                        )
                    } else {
                        // The kernel's own change counts as tainted (T02
                        // §4.10), and it is content found outside the
                        // pipeline (a drift revert, T08 §4.9): a person
                        // decides, even where T02's table would let a
                        // tainted Ring 2 change through unasked (#372
                        // review). A denial stays a denial.
                        kernel_asks(by_table(
                            proposal,
                            removes_default_route,
                            Principal::Kernel,
                            separation,
                            true,
                        ))
                    })
                }
            }
        }
    }
}

// ---- the applier slot ----

/// The applier until the production one is put in: it cannot apply, so
/// `ChangeService::apply` answers 503 before the change moves.
#[derive(Debug, Clone, Copy, Default)]
pub struct NotWired;

impl Applier for NotWired {
    fn wired(&self) -> bool {
        false
    }

    fn apply<'a>(
        &'a self,
        _: &'a ApprovedChange,
        _: DateTime<Utc>,
    ) -> PortFuture<'a, Result<Activated, ApplyFailure>> {
        Box::pin(async {
            Err(ApplyFailure {
                code: APPLY_NOT_WIRED.into(),
                message: "applying a change is not wired in this build".into(),
                activated: None,
            })
        })
    }
}

/// The kernel's applier (`Booted.applier`): [`NotWired`] until the
/// production applier is put in with [`ApplierSlot::set`] (T08-7 part 2,
/// Track B: one line once `serve` has its parts). The change service asks
/// it at every apply, so a swap holds from the next apply on.
#[derive(Clone)]
pub struct ApplierSlot(Arc<RwLock<Arc<dyn Applier>>>);

impl std::fmt::Debug for ApplierSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApplierSlot")
            .field("wired", &self.current().wired())
            .finish()
    }
}

impl Default for ApplierSlot {
    fn default() -> Self {
        Self(Arc::new(RwLock::new(Arc::new(NotWired))))
    }
}

impl ApplierSlot {
    /// Put in the applier every later apply uses.
    pub fn set(&self, applier: Arc<dyn Applier>) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = applier;
    }

    fn current(&self) -> Arc<dyn Applier> {
        Arc::clone(&self.0.read().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Applier for ApplierSlot {
    fn wired(&self) -> bool {
        self.current().wired()
    }

    fn unwired_part(&self, proposal: &Proposal) -> Option<&'static str> {
        self.current().unwired_part(proposal)
    }

    fn apply<'a>(
        &'a self,
        change: &'a ApprovedChange,
        now: DateTime<Utc>,
    ) -> PortFuture<'a, Result<Activated, ApplyFailure>> {
        let applier = self.current();
        Box::pin(async move { applier.apply(change, now).await })
    }

    fn roll_back(
        &self,
        to: andromeda_core::GenerationId,
        by: Principal,
        now: DateTime<Utc>,
    ) -> PortFuture<'_, Result<Activated, ApplyFailure>> {
        let applier = self.current();
        Box::pin(async move { applier.roll_back(to, by, now).await })
    }
}

// ---- T08-6's checks, the kernel's ----

/// What T08-6's seams need from the kernel (T08 §4.7): T05's secret store
/// and registry, T02's rules, T06's profile table, T04's service
/// manifests, T11's channel table, the package managers the image has.
/// Its fields are the crate's: the secret store's unaudited `put` and
/// `delete` are reached only through the audited endpoints (#347 review).
pub struct KernelChecks {
    pub(crate) secrets: Arc<SecretStore>,
    /// `lib/providers/builtin.toml`.
    pub(crate) providers: String,
    /// `lib/policy/builtin.toml`.
    pub(crate) policy: String,
    pub(crate) vars: PathVars,
    /// T05's price table is on.
    pub(crate) pricing: bool,
    pub(crate) packages: ImagePackageManagers,
    /// Step 13's built-in `lisa` (T11 §4.2.2), which a generation's service
    /// may come after; `None` when the install paths make none.
    pub(crate) lisa: Option<ServiceManifest>,
}

impl std::fmt::Debug for KernelChecks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelChecks").finish_non_exhaustive()
    }
}

/// What the executor can run for packages now, as the package step
/// (`ExecPackages`) sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageChannels {
    /// T06's `privileged_executor()`.
    pub privileged_executor: bool,
    /// The egress proxy runs ([`crate::executor::egress_proxy`]).
    pub egress_proxy: bool,
}

/// The directories of the `package-install` profile's `PATH`.
const PACKAGE_PATH: &[&str] = &["/usr/local/bin", "/usr/bin", "/bin"];

impl KernelChecks {
    /// From the install: the built-in providers and rules, the path
    /// variables, the price table, and the package managers the image has
    /// with what the executor can run now (`channels`): apt now only with
    /// the root executor and the egress proxy (else at the next start, and
    /// V11 says so on the change); npm, pip and cargo installs only with
    /// the proxy (else refused at proposal).
    ///
    /// # Errors
    /// A built-in file cannot be read.
    pub(crate) fn of(
        paths: &Paths,
        secrets: Arc<SecretStore>,
        pricing: bool,
        channels: PackageChannels,
    ) -> Result<Self, String> {
        let read = |path: std::path::PathBuf| {
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
        };
        let workspace = paths.workspace();
        let dirs: Vec<&std::path::Path> = PACKAGE_PATH.iter().map(std::path::Path::new).collect();
        Ok(Self {
            secrets,
            providers: read(paths.builtin_providers())?,
            policy: read(paths.builtin_policy())?,
            vars: PathVars {
                andromeda_home: paths.home().to_owned(),
                workspace: workspace.clone(),
                lisa_home: paths.lisa_home(),
                aliases: paths
                    .workspace_aliases()
                    .into_iter()
                    .map(|a| (a, workspace.clone()))
                    .collect(),
            },
            pricing,
            packages: ImagePackageManagers::probe(
                channels.privileged_executor && channels.egress_proxy,
                channels.egress_proxy,
                &dirs,
            ),
            lisa: crate::start::lisa_manifest(paths).ok(),
        })
    }
}

/// T05's store: V7's scan, V10's references.
struct StoredSecrets<'a>(&'a SecretStore);

impl SecretValues for StoredSecrets<'_> {
    fn scan(&self, haystack: &[u8]) -> Vec<SecretName> {
        self.0.scan(haystack)
    }

    fn contains(&self, name: &SecretName) -> bool {
        self.0.index().contains(name)
    }
}

/// The host of an origin (`scheme://host[:port]`).
fn origin_host(origin: &str) -> &str {
    let rest = origin.split_once("://").map_or(origin, |(_, r)| r);
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split(']').next().unwrap_or(v6);
    }
    authority.rsplit_once(':').map_or(authority, |(h, _)| h)
}

/// T05's registry: V5, V9, V10 (`compile_models`), V12 (`models_direction`).
pub(crate) struct Models<'a> {
    pub(crate) builtin: &'a str,
    pub(crate) secrets: &'a SecretStore,
}

impl Models<'_> {
    fn compiled(
        &self,
        files: ModelsText<'_>,
    ) -> Result<
        (
            andromeda_gateway::registry::CompiledModels,
            Vec<andromeda_gateway::registry::Finding>,
        ),
        String,
    > {
        compile_models(
            self.builtin,
            files.providers,
            files.routes,
            &self.secrets.index(),
        )
        .map_err(|e| e.to_string())
    }
}

impl ModelRegistry for Models<'_> {
    fn compile(&self, files: ModelsText<'_>) -> Result<ModelFacts, String> {
        let (models, findings) = self.compiled(files)?;
        let hosts = upstream_hosts(&models)
            .iter()
            .map(|origin| {
                HostPattern::exact(origin_host(origin))
                    .map_err(|_| format!("provider origin {origin}: not a host"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let secrets = models
            .providers()
            .iter()
            .filter_map(|p| p.secret.clone())
            .collect();
        Ok(ModelFacts {
            hosts,
            secrets,
            warnings: findings.into_iter().map(|f| (f.code, f.message)).collect(),
            default_route: models.routes().strong().is_some(),
        })
    }

    /// What does not compile on either side cannot be shown no wider.
    fn direction(&self, old: ModelsText<'_>, new: ModelsText<'_>) -> ChangeDirection {
        if old == new {
            return ChangeDirection::Neutral;
        }
        match (self.compiled(old), self.compiled(new)) {
            (Ok((old, _)), Ok((new, _))) => models_direction(&old, &new).direction,
            _ => ChangeDirection::Loosen,
        }
    }
}

/// T02's rules: V5 (`RuleSet::compile` with the built-in ones), V12
/// (`rules_direction`).
struct Rules<'a> {
    builtin: &'a str,
    vars: &'a PathVars,
}

impl Rules<'_> {
    fn compiled(&self, layer: &[TextFile<'_>]) -> Result<RuleSet, String> {
        let generation: Vec<RuleSource<'_>> = layer
            .iter()
            .map(|f| RuleSource {
                name: f.path,
                text: f.text,
            })
            .collect();
        RuleSet::compile(
            RuleSource {
                name: "builtin.toml",
                text: self.builtin,
            },
            &generation,
            self.vars,
        )
        .map_err(|e| e.to_string())
    }
}

impl PolicyRules for Rules<'_> {
    fn check(&self, layer: &[TextFile<'_>]) -> Result<(), String> {
        self.compiled(layer).map(|_| ())
    }

    fn direction(&self, old: &[TextFile<'_>], new: &[TextFile<'_>]) -> ChangeDirection {
        if old == new {
            return ChangeDirection::Neutral;
        }
        match (self.compiled(old), self.compiled(new)) {
            (Ok(old), Ok(new)) => rules_direction(&old, &new).direction,
            _ => ChangeDirection::Loosen,
        }
    }
}

/// T04's services (V5, V6): each manifest parsed as the supervisor parses
/// it (#197 is in: `ServiceManifest::parse` in place of `AfterOrder`), and
/// the set's start order with step 13's built-in `lisa`, which a
/// generation's service may come after.
struct Services<'a> {
    lisa: Option<&'a ServiceManifest>,
}

impl ServiceManifests for Services<'_> {
    fn check(&self, services: &[TextFile<'_>]) -> Result<(), ManifestError> {
        let mut set: Vec<ServiceManifest> = self.lisa.into_iter().cloned().collect();
        for f in services {
            set.push(ServiceManifest::parse(
                &format!("harness/{}", f.path),
                f.text,
                ServiceSource::Generation,
            )?);
        }
        start_order(&set).map(|_| ())
    }
}

/// T06's profiles a harness tool may name: the factory's, but not the
/// package channel's or LISA's own.
fn harness_profile(profile: &str) -> bool {
    andromeda_executor::profile::builtin::FACTORY
        .iter()
        .any(|(name, _)| *name == profile)
        && !matches!(profile, "package-install" | "service-lisa")
}

// ---- the routes ----

/// What the `/v2/changes` handlers share (`Booted.changes`). The checks,
/// and through them the secret store whose `put` and `delete` are not
/// audited, stay inside the crate (#347 review):
///
/// ```compile_fail
/// fn reach(s: &andromeda_daemon::change_routes::ChangesState) {
///     let _ = &s.checks;
/// }
/// ```
#[derive(Clone)]
pub struct ChangesState {
    pub service: ChangeService,
    pub sessions: SessionService,
    pub store: GenerationStore,
    pub layout: Layout,
    pub(crate) checks: Arc<KernelChecks>,
    /// One submit at a time from `admit` to `submit` (#347 re-review): a
    /// burst that all passed `admit` would stage its content and then be
    /// refused for the full queue, with no record to count it by.
    pub(crate) staging: Arc<tokio::sync::Mutex<()>>,
    /// The applies running, each on a task of its own; the rollbacks of
    /// `/v2/generations` run in the same set.
    pub(crate) activations: Activations,
    /// The broker's [`crate::approvals::ChangeFollower`], which it holds
    /// only weakly: kept alive with the routes.
    pub(crate) _follower: Arc<dyn crate::approvals::ChangeFollower>,
}

impl std::fmt::Debug for ChangesState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChangesState").finish_non_exhaustive()
    }
}

impl ChangesState {
    /// The staging lock, held from `admit` to the record (tests hold it to
    /// show who waits for it and who does not).
    #[must_use]
    pub fn staging(&self) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.staging)
    }
}

fn bad_request(message: impl Into<String>) -> Response {
    error(StatusCode::BAD_REQUEST, "bad_request", message, None)
}

/// T08-5, T08-6, T08-12 refused or failed (00 §4.4): the path codes are
/// `invalid_change` with the T08 code as the reason.
fn propose_error(e: &ProposeError) -> Response {
    let code = e.code();
    let message = e.to_string();
    match code {
        "bad_request" => bad_request(message),
        "ring0_immutable" => error(StatusCode::FORBIDDEN, code, message, None),
        "generation_conflict" => error(StatusCode::CONFLICT, code, message, None),
        "not_found" => error(StatusCode::NOT_FOUND, code, message, None),
        "internal" => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            message,
            None,
        ),
        reason => error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_change",
            message,
            Some(json!({"reason": reason})),
        ),
    }
}

fn change_error(e: &ChangeError) -> Response {
    let (status, code) = e.wire();
    let details = match e {
        ChangeError::Apply { code: reason, .. } if reason != code => {
            Some(json!({"reason": reason}))
        }
        ChangeError::PartNotWired(part) => Some(json!({"reason": APPLY_NOT_WIRED, "part": part})),
        _ => None,
    };
    error(
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        code,
        e.to_string(),
        details,
    )
}

/// The §4.5 `change` object: with `operations` as F04 §5.1's details
/// list them (`{op, domain, path, mode, sha256, size}`, no content: what
/// the digest covers, #347 review), `restarts` as the preview at submit
/// gave them, `result` in a final state.
#[must_use]
pub fn change_view(rec: &ChangeRecord) -> Value {
    let p = &rec.proposal;
    let operations: Vec<Value> = p
        .operations
        .iter()
        .map(|op| match op {
            Operation::Put {
                domain,
                path,
                mode,
                sha256,
                size,
            } => json!({"op": "put", "domain": domain, "path": path, "mode": mode,
                        "sha256": sha256, "size": size}),
            Operation::Delete { domain, path } => {
                json!({"op": "delete", "domain": domain, "path": path})
            }
        })
        .collect();
    let mut v = json!({
        "id": rec.id,
        "state": rec.state.as_str(),
        "base_generation": p.base_generation,
        "digest": p.digest,
        "title": p.title,
        "rationale": p.rationale,
        "proposer": p.proposer,
        "session": p.session,
        "rollback_to": p.rollback_to,
        "operations": operations,
        "classification": p.classification,
        "validation": rec.validation,
        "decision": rec.decision,
        "restarts": rec.restarts,
        "tainted": rec.tainted,
        "created_at": rec.created_at,
        "updated_at": rec.updated_at,
    });
    if rec.state.terminal() {
        v["result"] = json!(rec.result);
        v["finished_at"] = json!(rec.finished_at);
    }
    v
}

/// One line of `GET /v2/changes`: no content.
#[must_use]
pub fn change_summary(rec: &ChangeRecord) -> Value {
    let p = &rec.proposal;
    json!({
        "id": rec.id,
        "state": rec.state.as_str(),
        "base_generation": p.base_generation,
        "digest": p.digest,
        "title": p.title,
        "proposer": p.proposer,
        "session": p.session,
        "effect": rec.decision.as_ref().map(|d| d.effect),
        "created_at": rec.created_at,
        "updated_at": rec.updated_at,
        "finished_at": rec.finished_at,
    })
}

/// `id` is an open session the harness created: the only session a
/// harness request may name (T08 §4.5). Unknown, another's, closed and
/// corrupt are all `false`, one answer.
async fn own_open_session(sessions: &SessionService, id: SessionId) -> bool {
    matches!(
        sessions.get(Principal::Harness, id, 0).await,
        Ok(SessionView::Full(view)) if view.closed.is_none()
    )
}

fn not_own_session() -> Response {
    error(
        StatusCode::FORBIDDEN,
        "forbidden",
        "the session is not an open session of the harness",
        None,
    )
}

/// Who calls, as the change service sees it: the harness with the
/// session it names (one of its own open ones), or an operator, who names
/// none. `None` from the body for an operator.
async fn caller_of(
    s: &ChangesState,
    peer: Peer,
    session: Option<SessionId>,
) -> Result<Caller, Response> {
    match (peer.principal, session) {
        (Principal::Harness, Some(id)) => {
            if own_open_session(&s.sessions, id).await {
                Ok(Caller::Harness(id))
            } else {
                Err(not_own_session())
            }
        }
        (Principal::Harness, None) => Err(bad_request("the harness names its session")),
        (Principal::Operator, None) => Ok(Caller::Operator),
        (Principal::Operator, Some(_)) => Err(bad_request("only the harness names a session")),
        // The table admits only the harness and an operator here.
        _ => Err(error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "only the harness and an operator act on changes",
            None,
        )),
    }
}

/// Follow the broker after a change request (best effort: [`maintain`]
/// tries again).
async fn synced(s: &ChangesState) {
    if let Err(e) = s.service.sync(Utc::now()).await {
        tracing::warn!(error = %e, "changes could not follow the approval broker");
    }
}

/// Follow the generation in force: a pending change on an older one is
/// superseded ([`ChangeService::supersede`]), so it does not wait for a
/// decision that can only end in `generation_conflict`. For the
/// activations that are no change's own: a rollback (asked for, or after a
/// failed verification) and a drift adoption. Best effort: [`maintain`]
/// tries again.
pub(crate) async fn follow_generation(service: &ChangeService, store: &GenerationStore) {
    let store = store.clone();
    let current = match tokio::task::spawn_blocking(move || store.pointers()).await {
        Ok(Ok(pointers)) => pointers.current,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "changes could not follow the current generation");
            return;
        }
        Err(e) => {
            tracing::warn!(error = %e, "changes could not follow the current generation");
            return;
        }
    };
    if let Some(current) = current
        && let Err(e) = service.supersede(current, Utc::now()).await
    {
        tracing::warn!(error = %e, "changes on an older generation are not all superseded yet");
    }
}

fn blocking_failed(e: &tokio::task::JoinError) -> Response {
    error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
        e.to_string(),
        None,
    )
}

/// `POST /v2/changes` (T08 §4.5): 201 with the change in its state after
/// T02 (`rejected`, `approved` or `awaiting_approval`). A body that does not
/// parse is answered 400 and not audited (there is no proposal to
/// describe); every refusal of a parsed one is audited first
/// (`change.refused`, release item 53).
pub async fn submit(
    State(s): State<ChangesState>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> Response {
    let request: ChangeRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("the change: {e}")),
    };
    let submitter = match caller_of(&s, peer, request.session).await {
        Ok(Caller::Harness(_)) => Submitter::Harness,
        Ok(Caller::Operator) => Submitter::Operator,
        Err(refused) => {
            // Refused for who sends it: the session it names is not its own
            // (so not recorded as the record's session), or it named none.
            let proposer = match peer.principal {
                Principal::Harness => Submitter::Harness,
                Principal::Operator => Submitter::Operator,
                _ => return refused,
            };
            let asked = Asked::of(&request, None);
            let code = caller_refusal_code(peer.principal, request.session);
            return match audit_refusal(&s, &asked, proposer, code, None).await {
                Ok(()) => refused,
                Err(e) => change_error(&e),
            };
        }
    };
    // From admit to record in a task of its own, holding the staging lock
    // (#347 re-review): a request dropped mid-way (the client went away,
    // the connection idled out) leaves the staging to finish, the change
    // to be recorded and counted, and the lock to be released only then.
    let task = tokio::spawn(async move {
        let _staging = Arc::clone(&s.staging).lock_owned().await;
        staged(&s, request, submitter).await
    });
    task.await.unwrap_or_else(|e| blocking_failed(&e))
}

/// What staging a change came to ([`stage`]).
pub(crate) enum Staged {
    Recorded(Box<ChangeRecord>),
    /// `admit` or `ChangeService::submit` refused it (the pending cap, …).
    Refused(ChangeError),
    /// T08-5, T08-6 or T08-12 refused or failed.
    Invalid(ProposeError),
    Failed(tokio::task::JoinError),
}

/// From `admit` to the record, under the staging lock the caller holds:
/// before T08-5 stages anything, `admit` (T08 §4.14: no room, nothing
/// written); the lock is held until the change is recorded, so what
/// `admit` let in is counted before the next is asked. Used by
/// [`submit`] and by the drift scan's proposals (`drift::ChangeProposals`,
/// T08 §4.9).
pub(crate) async fn stage(
    s: &ChangesState,
    request: ChangeRequest,
    submitter: Submitter,
) -> Staged {
    // The harness's session was checked to be its own open one (`caller_of`).
    let asked = Asked::of(
        &request,
        request.session.filter(|_| submitter == Submitter::Harness),
    );
    if let Err(e) = s.service.admit(submitter, Utc::now()) {
        return refused_staged(s, &asked, submitter, e).await;
    }
    let (store, layout, checks) = (s.store.clone(), s.layout.clone(), Arc::clone(&s.checks));
    let made = tokio::task::spawn_blocking(move || {
        let mut proposal = propose(&store, &layout, &request, submitter)?;
        let secrets = StoredSecrets(&checks.secrets);
        let models = Models {
            builtin: &checks.providers,
            secrets: &checks.secrets,
        };
        let rules = Rules {
            builtin: &checks.policy,
            vars: &checks.vars,
        };
        let validators = Validators {
            secrets: &secrets,
            models: &models,
            policy: &rules,
            tool_profiles: &harness_profile,
            services: &Services {
                lisa: checks.lisa.as_ref(),
            },
            channels: &ChannelUrls,
            package_managers: &checks.packages,
            pricing_enabled: checks.pricing,
        };
        let validation = validate(&store, &layout, &mut proposal, &validators)?;
        let preview = preview(&store, &layout, &proposal)?;
        Ok::<_, ProposeError>((proposal, validation, preview))
    })
    .await;
    let (proposal, validation, preview) = match made {
        Ok(Ok(made)) => made,
        // A failure of the kernel's own (500) is not a refusal.
        Ok(Err(e)) if e.code() == "internal" => return Staged::Invalid(e),
        Ok(Err(e)) => {
            let first = refused_op(&asked, &e);
            return match audit_refusal(s, &asked, submitter, e.code(), first).await {
                Ok(()) => Staged::Invalid(e),
                Err(unavailable) => Staged::Refused(unavailable),
            };
        }
        Err(e) => return Staged::Failed(e),
    };
    let recorded = s
        .service
        .submit(proposal, &validation, &preview, Utc::now())
        .await;
    synced(s).await;
    match recorded {
        Ok(rec) => Staged::Recorded(Box::new(rec)),
        Err(e) => refused_staged(s, &asked, submitter, e).await,
    }
}

/// What a `change.refused` record takes from a parsed request (release
/// item 53): the session it was proposed in, when it is the harness's own,
/// and every path it names, `<domain>:<path>`, in order. No content.
struct Asked {
    session: Option<SessionId>,
    /// Every operation's domain and path, in the request's order.
    ops: Vec<(Domain, String)>,
    /// A refused `rollback_to`'s target: the record's `generation`.
    rollback_to: Option<andromeda_core::GenerationId>,
}

impl Asked {
    fn of(request: &ChangeRequest, session: Option<SessionId>) -> Self {
        let ops = request
            .operations
            .iter()
            .flatten()
            .map(|op| match op {
                WireOp::Put { domain, path, .. } | WireOp::Delete { domain, path } => {
                    (*domain, path.clone())
                }
            })
            .collect();
        Self {
            session,
            ops,
            rollback_to: request.rollback_to,
        }
    }

    /// The paths as listed, `<domain>:<path>`, the one at `first` first.
    fn paths(&self, first: Option<usize>) -> Vec<String> {
        let name = |(domain, path): &(Domain, String)| {
            let domain = serde_json::to_value(domain)
                .ok()
                .and_then(|d| d.as_str().map(str::to_owned))
                .unwrap_or_default();
            format!("{domain}:{path}")
        };
        let mut paths: Vec<String> = self.ops.iter().map(name).collect();
        if let Some(i) = first.filter(|i| *i < paths.len()) {
            let named = paths.remove(i);
            paths.insert(0, named);
        }
        paths
    }
}

/// Which operation a T08-5 path refusal is for: the first, in the
/// request's order, whose domain and path classify to that same refusal
/// (`propose` classifies them in that order and stops at the first), so a
/// path that two domains share is never taken for the other's.
fn refused_op(asked: &Asked, e: &ProposeError) -> Option<usize> {
    let ProposeError::Path(
        refusal @ (PathError::Ring0(named)
        | PathError::Unmapped(named)
        | PathError::Untracked(named)
        | PathError::Denied(named, _)),
    ) = e
    else {
        return None;
    };
    asked.ops.iter().position(|(domain, path)| {
        path == named
            && classify_path(*domain, path).is_err_and(|found| found.code() == refusal.code())
    })
}

/// The code [`caller_of`] refused a change request with.
fn caller_refusal_code(principal: Principal, session: Option<SessionId>) -> &'static str {
    match (principal, session) {
        // Not one of its own open sessions.
        (Principal::Harness, Some(_)) => "forbidden",
        (Principal::Harness | Principal::Operator, _) => "bad_request",
        _ => "forbidden",
    }
}

/// [`Staged::Refused`] for a refusal of the change service (`admit`'s
/// limits, `submit`'s), audited first when it is a refusal (4xx); a
/// failure of storage or of the kernel's own inputs is not.
async fn refused_staged(
    s: &ChangesState,
    asked: &Asked,
    submitter: Submitter,
    e: ChangeError,
) -> Staged {
    let (status, code) = e.wire();
    if status >= 500 {
        return Staged::Refused(e);
    }
    match audit_refusal(s, asked, submitter, code, None).await {
        Ok(()) => Staged::Refused(e),
        Err(unavailable) => Staged::Refused(unavailable),
    }
}

/// Release item 53: the one `change.refused` record of a refused request,
/// synced, before the refusal is answered. `Err` (the audit log refused
/// it) is answered instead: 503.
async fn audit_refusal(
    s: &ChangesState,
    asked: &Asked,
    proposer: Submitter,
    code: &str,
    first: Option<usize>,
) -> Result<(), ChangeError> {
    let tainted = match (proposer, asked.session) {
        (Submitter::Harness, Some(id)) => match s.sessions.get(Principal::Kernel, id, 0).await {
            Ok(SessionView::Full(view)) => {
                Some(!view.taint.sources.is_empty() || view.taint.dropped > 0)
            }
            _ => None,
        },
        (Submitter::Harness, None) => None,
        (Submitter::Operator, _) => Some(false),
        // The kernel's own change counts as tainted (T02 §4.10), as
        // `KernelJudge` judges it.
        (Submitter::System, _) => Some(true),
    };
    s.service
        .refused(&Refusal {
            proposer,
            session: asked.session,
            tainted,
            code: code.to_owned(),
            ring: (code == "ring0_immutable").then_some(andromeda_core::Ring::Ring0),
            paths: asked.paths(first),
            rollback_to: asked.rollback_to,
        })
        .await
}

/// [`submit`]'s answer for what [`stage`] came to.
async fn staged(s: &ChangesState, request: ChangeRequest, submitter: Submitter) -> Response {
    match stage(s, request, submitter).await {
        Staged::Recorded(rec) => (
            StatusCode::CREATED,
            Json(json!({"change": change_view(&rec)})),
        )
            .into_response(),
        Staged::Refused(e) => change_error(&e),
        Staged::Invalid(e) => propose_error(&e),
        Staged::Failed(e) => blocking_failed(&e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListQuery {
    state: Option<ChangeState>,
    limit: Option<usize>,
}

/// `GET /v2/changes?state=<state>&limit=<n>`: summaries, newest first.
pub async fn list(
    State(s): State<ChangesState>,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Response {
    let Query(query) = match query {
        Ok(q) => q,
        Err(e) => return bad_request(e.body_text()),
    };
    let limit = query.limit.unwrap_or(DEFAULT_LIST);
    if limit == 0 || limit > MAX_LIST {
        return bad_request(format!("limit is 1–{MAX_LIST}"));
    }
    let changes: Vec<Value> = s
        .service
        .list(query.state)
        .iter()
        .take(limit)
        .map(change_summary)
        .collect();
    Json(json!({"changes": changes})).into_response()
}

fn change_id(id: &str) -> Result<ChangeId, Response> {
    id.parse()
        .map_err(|_| bad_request(format!("{id} is not a change id")))
}

/// `GET /v2/changes/{id}`: the §4.5 object, with `result` once final. A
/// read writes nothing: the broker is followed by [`maintain`] and after
/// each change request, not here (#347 review NOTE).
pub async fn get_one(State(s): State<ChangesState>, Path(id): Path<String>) -> Response {
    let id = match change_id(&id) {
        Ok(id) => id,
        Err(refused) => return refused,
    };
    let Some(rec) = s.service.get(id) else {
        return change_error(&ChangeError::NotFound(id));
    };
    Json(json!({"change": change_view(&rec)})).into_response()
}

/// `POST /v2/changes/{id}/preview` (T08 §4.11): T08-12's preview, with
/// the decision's `requires_confirmation` and `why`.
pub async fn preview_one(State(s): State<ChangesState>, Path(id): Path<String>) -> Response {
    let id = match change_id(&id) {
        Ok(id) => id,
        Err(refused) => return refused,
    };
    let Some(rec) = s.service.get(id) else {
        return change_error(&ChangeError::NotFound(id));
    };
    let (store, layout, proposal) = (s.store.clone(), s.layout.clone(), rec.proposal.clone());
    let made = tokio::task::spawn_blocking(move || preview(&store, &layout, &proposal)).await;
    let preview = match made {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => return propose_error(&e),
        Err(e) => return blocking_failed(&e),
    };
    let decision = rec.decision.as_ref();
    Json(json!({
        "change": rec.id,
        "digest": preview.digest,
        "classification": preview.classification,
        "files": preview.files,
        "effects": preview.effects,
        "requires_confirmation": decision.is_some_and(|d| d.effect == Effect::Ask),
        "why": decision.map(|d| d.reasons.clone()).unwrap_or_default(),
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WithdrawBody {
    #[serde(default)]
    session: Option<SessionId>,
}

/// A JSON body, or the default for an empty one (an operator sends none).
fn body_or_default<T: for<'de> Deserialize<'de> + Default>(body: &Bytes) -> Result<T, Response> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    serde_json::from_slice(body).map_err(|e| bad_request(format!("the body: {e}")))
}

/// `POST /v2/changes/{id}/withdraw` (T08 §4.11): the proposing session or
/// an operator; 409 once final.
pub async fn withdraw(
    State(s): State<ChangesState>,
    Extension(peer): Extension<Peer>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let id = match change_id(&id) {
        Ok(id) => id,
        Err(refused) => return refused,
    };
    let body: WithdrawBody = match body_or_default(&body) {
        Ok(b) => b,
        Err(refused) => return refused,
    };
    let by = match caller_of(&s, peer, body.session).await {
        Ok(by) => by,
        Err(refused) => return refused,
    };
    let withdrawn = s.service.withdraw(id, by, Utc::now()).await;
    synced(&s).await;
    match withdrawn {
        Ok(rec) => Json(json!({"change": change_view(&rec)})).into_response(),
        Err(e) => change_error(&e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyBody {
    expected_digest: String,
    #[serde(default)]
    session: Option<SessionId>,
}

/// `POST /v2/changes/{id}/apply` (T08 §4.8): the change as applied, or
/// why not. Until the production applier is in, 503 and the change stays
/// `approved`.
///
/// The apply runs to its end in a task of its own ([`Activations`]): a
/// request dropped mid-way (the client gave up, or it is `lisa` and this
/// change restarts it) does not stop the reload, the verification, a
/// rollback and the journal's acknowledgement.
pub async fn apply(
    State(s): State<ChangesState>,
    Extension(peer): Extension<Peer>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let id = match change_id(&id) {
        Ok(id) => id,
        Err(refused) => return refused,
    };
    let body: ApplyBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => return bad_request(format!("the body: {e}")),
    };
    let by = match caller_of(&s, peer, body.session).await {
        Ok(by) => by,
        Err(refused) => return refused,
    };
    let activations = s.activations.clone();
    let applied = activations
        .run(async move {
            let applied = s
                .service
                .apply(id, &body.expected_digest, by, Utc::now())
                .await;
            synced(&s).await;
            // A failed verification rolled back to a new generation too.
            follow_generation(&s.service, &s.store).await;
            applied
        })
        .await
        .unwrap_or_else(|e| {
            Err(ChangeError::Apply {
                code: e.code().into(),
                message: e.message().into(),
            })
        });
    match applied {
        Ok(rec) => Json(json!({"change": change_view(&rec)})).into_response(),
        Err(e) => change_error(&e),
    }
}

/// Step 8's per-change outcomes (#345), settled right after the change
/// service opens and before anything follows the broker: what a crash
/// left in `applying`. Ids the service does not know, and changes not
/// being applied, are skipped; one that cannot be settled stays as it is
/// for the next start.
pub async fn settle_recovered(
    service: &ChangeService,
    outcomes: Vec<(ChangeId, Recovered)>,
    now: DateTime<Utc>,
) {
    for (change, outcome) in outcomes {
        match service.recovered(change, outcome, now).await {
            Ok(Some(rec)) => {
                tracing::info!(%change, state = rec.state.as_str(), "a change a crash left being applied is settled");
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!(%change, error = %e, "a change a crash left being applied could not be settled");
            }
        }
    }
}

/// #345's per-change outcome as [`ChangeService::recovered`] takes it, one
/// arm per variant: `Unknown` (the store names no generation for it) is
/// not evidence of anything, and is dropped.
pub(crate) fn recovered_of(outcome: &ChangeOutcome) -> Option<Recovered> {
    match outcome {
        ChangeOutcome::Activated {
            generation,
            previous,
            verified,
        } => Some(Recovered::Activated {
            generation: *generation,
            previous: *previous,
            verified: *verified,
        }),
        ChangeOutcome::RolledBack { failures } => Some(Recovered::RolledBack {
            failures: failures.clone(),
        }),
        ChangeOutcome::NotActivated => Some(Recovered::NotActivated),
        ChangeOutcome::Unknown => None,
    }
}

/// What the generation store says of a change still being applied, for
/// [`settle_stuck`]. Not knowing is never `NotActivated` (ADR 0007): a
/// change activated but not recorded would go back to `approved` and
/// could be applied twice. A store that cannot be read is logged, and the
/// change stays for the next start.
pub(crate) fn stuck_outcome(store: &GenerationStore, change: ChangeId) -> Option<Recovered> {
    match crate::start_recovery::outcome_of(store, change) {
        Ok(ChangeOutcome::Unknown) => None,
        Ok(outcome) => recovered_of(&outcome),
        Err(e) => {
            tracing::warn!(%change, error = %e, "the store cannot say what became of a change being applied; it stays");
            None
        }
    }
}

/// Every change a crash left in `applying` or `verifying`, settled by what
/// the generation store says became of it: #345's
/// `start_recovery::outcome_of`, which still knows after a crash that came
/// once step 8 had acknowledged the journals (this start's own list does
/// not survive that). `outcome_of` answers `None` when it cannot tell: the
/// change stays for the next start.
///
/// Also every `applied` change marked `verified: false` whose generation
/// the store says was rolled back (step 8's `failed_current`): it becomes
/// `rolled_back`, even when this start's own list was lost to a crash
/// after step 8. Any other answer leaves it applied.
pub async fn settle_stuck(
    service: &ChangeService,
    outcome_of: impl Fn(ChangeId) -> Option<Recovered>,
    now: DateTime<Utc>,
) {
    let stuck = service
        .list(Some(ChangeState::Applying))
        .into_iter()
        .chain(service.list(Some(ChangeState::Verifying)));
    let mut outcomes: Vec<_> = stuck
        .filter_map(|rec| outcome_of(rec.id).map(|outcome| (rec.id, outcome)))
        .collect();
    let unverified = service
        .list(Some(ChangeState::Applied))
        .into_iter()
        .filter(|rec| {
            rec.result
                .as_ref()
                .and_then(|r| r.get("verified"))
                .and_then(serde_json::Value::as_bool)
                == Some(false)
        });
    outcomes.extend(unverified.filter_map(|rec| match outcome_of(rec.id) {
        Some(rolled @ Recovered::RolledBack { .. }) => Some((rec.id, rolled)),
        _ => None,
    }));
    settle_recovered(service, outcomes, now).await;
}

/// The changes' upkeep while the kernel serves, until `stop`: follow the
/// broker every [`SYNC_EVERY`] (decisions, expiries, items cancelled by a
/// closed session) and the generation in force ([`follow_generation`]),
/// and remove finished records past their keep every [`RETAIN_EVERY`]
/// (once at the start).
pub async fn maintain(
    service: ChangeService,
    store: GenerationStore,
    stop: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(stop);
    let mut retained: Option<DateTime<Utc>> = None;
    loop {
        let now = Utc::now();
        if let Err(e) = service.sync(now).await {
            tracing::warn!(error = %e, "changes could not follow the approval broker");
        }
        follow_generation(&service, &store).await;
        if retained.is_none_or(|at| now - at >= RETAIN_EVERY) {
            match service.retain(now).await {
                Ok(_) => retained = Some(now),
                Err(e) => tracing::warn!(error = %e, "finished changes could not be removed"),
            }
        }
        tokio::select! {
            () = tokio::time::sleep(SYNC_EVERY) => {}
            () = &mut stop => return,
        }
    }
}
