//! Construct unsigned envelope contents from immutable policy and issuer-supplied facts.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::PathBuf,
};

use andromeda_core::{
    Budget, CapabilityId, ConfirmationPolicy, EgressControl, Envelope, GenerationId, Grant,
    GrantSource, HostPattern, NetworkNeed, PackageManager, PermissionMode, Posture, PostureKind,
    Principal, ProgramSelector, ProviderId, Resource, SessionId, SessionOrigin, Usage,
    grant::valid_model_pattern,
};
use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;

use crate::rules::{
    Compiled, RuleSet,
    schema::{Origin, Template},
};

/// T03 supplies an open parent whose envelope and nested grant signatures it already verified.
pub struct ParentFacts<'a> {
    pub envelope: &'a Envelope,
    /// The parent session's usage, counting what its open children hold (T03 §4.5).
    pub usage: &'a Usage,
    /// The same for each parent grant with a finite budget; an absent grant has used nothing.
    pub grant_usage: &'a BTreeMap<CapabilityId, Usage>,
    pub template_budget: &'a Budget,
    /// Current generation from the issuer's policy snapshot.
    pub generation: GenerationId,
    /// Root sessions have depth zero.
    pub depth: u32,
}

pub struct EnvelopeRequest<'a> {
    pub origin: &'a SessionOrigin,
    pub requested_mode: Option<PermissionMode>,
    pub posture: &'a Posture,
    pub parent: Option<ParentFacts<'a>>,
    /// Effective model routes from the gateway, never from a harness request.
    pub model_routes: &'a [(ProviderId, Vec<String>)],
    /// The current generation's exposed command tools (T02 §4.5 "代际工具的
    /// 授权", T09 §4.6), as the issuer read them from the generation, never
    /// from a harness request. A subagent copies its parent's grants
    /// instead; these are not looked at for it.
    pub tools: &'a [ToolExec],
    /// The envelope a re-issue replaces (T03 §4.9.3), already verified: a
    /// grant for a resource it held continues that grant, and a subagent
    /// keeps what it was lent instead of taking a new share.
    pub replaces: Option<&'a Envelope>,
    pub now: DateTime<Utc>,
}

/// One command tool the current generation exposes to the harness
/// (`expose_to_harness = true`, `entry.type = "command"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolExec {
    pub name: String,
    /// `$ANDROMEDA_HOME/harness/tools/<name>/<argv[0]>`, absolute.
    pub program: PathBuf,
    /// `none` when the manifest's `requires.network` is empty, otherwise
    /// `allowlist`.
    pub network: NetworkNeed,
    /// The manifest's `requires.secrets` is not empty: v0.2.0 grants such a
    /// tool nothing (no per-program secret channel yet).
    pub requires_secrets: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantSpec {
    pub resource: Resource,
    pub confirmation: ConfirmationPolicy,
    pub budget: Option<Budget>,
    /// A child's copy of a parent grant with a finite budget (Q14 (b)): the
    /// part of that grant the issuer holds for the child.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allocated_from: Option<GrantAllocation>,
    /// On a re-issue, the replaced envelope's `Generation` grant for the
    /// same resource, or for one this grant narrows (a posture's exec
    /// network ceiling, the model routes): the issuer keeps its ID, so the
    /// usage, confirmation, ledger lines and allocations recorded under it
    /// stay with it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continues: Option<CapabilityId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantAllocation {
    pub parent: CapabilityId,
    /// The copy's finite budget, zero where it is unlimited.
    pub usage: Usage,
}

/// T04 assigns issuer-controlled IDs, session, generation source, validity and signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnvelopeSpec {
    pub mode: PermissionMode,
    pub grants: Vec<GrantSpec>,
    pub budget: Budget,
    pub expires_at: DateTime<Utc>,
    /// What a child takes from its parent session's budget (Q14 (b)): its
    /// own budget where the parent's is finite, zero elsewhere. The issuer
    /// holds it, with each grant's `allocated_from`, in the T03 ledger in one
    /// step before the child exists, and settles it when the child closes.
    /// Zero for a root session.
    #[serde(skip_serializing_if = "lends_nothing")]
    pub allocation: Usage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateError {
    NoTemplate,
    TooDeep,
    InvalidParent,
    InvalidModelRoute,
    InvalidRule,
    InvalidExpiry,
    TooManyGrants,
}

impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoTemplate => "no template for this origin and posture",
            Self::TooDeep => "subagent depth exceeds the policy ceiling",
            Self::InvalidParent => "parent session is absent, stale or ineligible",
            Self::InvalidModelRoute => "gateway supplied an invalid model selector",
            Self::InvalidRule => "grant set cannot be issued under this policy",
            Self::InvalidExpiry => "envelope lifetime cannot be represented",
            Self::TooManyGrants => "expanded grant count exceeds the ceiling",
        })
    }
}
impl std::error::Error for TemplateError {}

fn lends_nothing(u: &Usage) -> bool {
    *u == Usage::default()
}

/// `budget` in each dimension where `parent` is finite, zero elsewhere.
fn held(budget: &Budget, parent: &Budget) -> Usage {
    let pick = |child: Option<u64>, parent: Option<u64>| parent.and(child).unwrap_or(0);
    Usage {
        uses: pick(budget.uses, parent.uses),
        requests: pick(budget.requests, parent.requests),
        tokens_in: pick(budget.tokens_in, parent.tokens_in),
        tokens_out: pick(budget.tokens_out, parent.tokens_out),
        cost_usd_micros: pick(budget.cost_usd_micros, parent.cost_usd_micros),
        wall_seconds: pick(budget.wall_seconds, parent.wall_seconds),
        cpu_seconds: pick(budget.cpu_seconds, parent.cpu_seconds),
        egress_bytes: pick(budget.egress_bytes, parent.egress_bytes),
    }
}

fn expiry(now: DateTime<Utc>, seconds: u64) -> Result<DateTime<Utc>, TemplateError> {
    let span = i64::try_from(seconds)
        .ok()
        .and_then(TimeDelta::try_seconds)
        .filter(|d| *d > TimeDelta::zero())
        .ok_or(TemplateError::InvalidExpiry)?;
    now.checked_add_signed(span)
        .ok_or(TemplateError::InvalidExpiry)
}

type ModelRoutes<'a> = BTreeMap<&'a ProviderId, BTreeSet<&'a str>>;

fn routes(input: &[(ProviderId, Vec<String>)]) -> Result<ModelRoutes<'_>, TemplateError> {
    let mut routes = ModelRoutes::new();
    for (provider, models) in input {
        for model in models {
            if !valid_model_pattern(model) {
                return Err(TemplateError::InvalidModelRoute);
            }
            routes.entry(provider).or_default().insert(model.as_str());
        }
    }
    Ok(routes)
}

// Each selector is either one name or one prefix. Their intersection is empty or the narrower one.
fn intersect_model<'a>(left: &'a str, right: &'a str) -> Option<&'a str> {
    if left == right || right.strip_suffix('*').is_some_and(|p| left.starts_with(p)) {
        Some(left)
    } else if left.strip_suffix('*').is_some_and(|p| right.starts_with(p)) {
        Some(right)
    } else {
        None
    }
}

fn restrict_models(
    provider: &ProviderId,
    models: &[String],
    routes: &ModelRoutes<'_>,
) -> Vec<String> {
    let Some(allowed) = routes.get(provider) else {
        return vec![];
    };
    models
        .iter()
        .flat_map(|wanted| allowed.iter().filter_map(|r| intersect_model(wanted, r)))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(str::to_owned)
        .collect()
}

struct Grants<'a> {
    items: Vec<GrantSpec>,
    limit: usize,
    network: NetworkNeed,
    routes: ModelRoutes<'a>,
}
impl Grants<'_> {
    fn push(
        &mut self,
        resource: Resource,
        confirmation: ConfirmationPolicy,
        budget: Option<Budget>,
    ) -> Result<(), TemplateError> {
        if self.items.len() >= self.limit {
            return Err(TemplateError::TooManyGrants);
        }
        self.items.push(GrantSpec {
            resource,
            confirmation,
            budget,
            allocated_from: None,
            continues: None,
        });
        Ok(())
    }

    /// Apply posture ceilings and effective gateway routes to explicit and inherited resources.
    fn scoped(
        &mut self,
        mut r: Resource,
        confirmation: ConfirmationPolicy,
        budget: Option<Budget>,
    ) -> Result<bool, TemplateError> {
        match &mut r {
            Resource::Exec { network, .. } => *network = network.narrower(self.network),
            Resource::Package {
                manager: PackageManager::Other,
                ..
            } => return Err(TemplateError::InvalidRule),
            Resource::Model { provider, models } => {
                *models = restrict_models(provider, models, &self.routes);
                if models.is_empty() {
                    return Ok(false);
                }
            }
            _ => {}
        }
        self.push(r, confirmation, budget)?;
        Ok(true)
    }

    fn expand_template(
        &mut self,
        policy: &Compiled,
        template: &Template,
        origin: &SessionOrigin,
    ) -> Result<(), TemplateError> {
        for key in &template.grants {
            match key.as_str() {
                "@egress" => {
                    for entry in &policy.egress {
                        let confirmation = entry.confirmation.stricter(
                            template
                                .egress_confirmation
                                .unwrap_or(ConfirmationPolicy::Never),
                        );
                        for raw in &entry.hosts {
                            let host = if raw.starts_with('.') {
                                HostPattern::suffix(raw)
                            } else {
                                HostPattern::exact(raw)
                            }
                            .map_err(|_| TemplateError::InvalidRule)?;
                            if let Some(ports) = &entry.ports {
                                for port in ports {
                                    self.push(
                                        Resource::Network {
                                            host: host.clone(),
                                            port: Some(*port),
                                        },
                                        confirmation,
                                        None,
                                    )?;
                                }
                            } else {
                                self.push(
                                    Resource::Network { host, port: None },
                                    confirmation,
                                    None,
                                )?;
                            }
                        }
                    }
                }
                "@packages" => {
                    for entry in &policy.package {
                        self.scoped(
                            Resource::Package {
                                manager: entry.manager,
                                names: entry.names.clone(),
                                operations: entry.operations.clone(),
                            },
                            entry.confirmation,
                            None,
                        )?;
                    }
                }
                "@models" => {
                    if self.routes.len() > self.limit.saturating_sub(self.items.len()) {
                        return Err(TemplateError::TooManyGrants);
                    }
                    self.items
                        .extend(self.routes.iter().map(|(&provider, models)| GrantSpec {
                            resource: Resource::Model {
                                provider: provider.clone(),
                                models: models.iter().map(|m| (*m).to_owned()).collect(),
                            },
                            confirmation: ConfirmationPolicy::Never,
                            budget: None,
                            allocated_from: None,
                            continues: None,
                        }));
                }
                name => {
                    let set = policy
                        .grant_set
                        .get(name)
                        .ok_or(TemplateError::InvalidRule)?;
                    for original in &set.resources {
                        let mut r = original.clone();
                        if let Resource::ExternalService { service, .. } = &mut r
                            && service == "${channel}"
                        {
                            let SessionOrigin::Channel { name } = origin else {
                                return Err(TemplateError::InvalidRule);
                            };
                            name.as_str().clone_into(service);
                        }
                        self.scoped(r, set.confirmation, set.budget.clone())?;
                    }
                }
            }
        }
        Ok(())
    }
}

impl Grants<'_> {
    /// T02 §4.5 "代际工具的授权": one `Exec` grant per exposed command tool,
    /// for exactly its program (`List([path])`), in the workspace, at its
    /// network level (`none`, or `allowlist` with hosts). Only where one of
    /// the template's own `Exec` grants (already narrowed by the posture's
    /// ceiling) has the workspace inside its `cwd_roots`, that network level
    /// or higher, and no budget: a tool grant carries none, so one under a
    /// budgeted template grant would outlast that budget (#386 review). The
    /// template grant's `programs` need not name the tool (T02 owner, #382):
    /// the tool's program was approved with its tool change, and covering
    /// what the template's list lacks is what the tool grant is for. It
    /// takes that grant's confirmation (the strictest, should several
    /// qualify) and goes through [`Grants::scoped`] like any grant (the
    /// ceilings). A tool that needs secrets gets nothing; nothing but `Exec`
    /// is ever added. Past the grant ceiling the remaining tools get no
    /// grant (their calls are judged uncovered) rather than failing the
    /// envelope.
    fn tools(&mut self, policy: &Compiled, tools: &[ToolExec]) -> Result<(), TemplateError> {
        let workspace = &policy.paths.workspace;
        for tool in tools.iter().filter(|t| !t.requires_secrets) {
            let need = tool.network;
            if !matches!(need, NetworkNeed::None | NetworkNeed::Allowlist)
                || !tool.program.is_absolute()
            {
                continue;
            }
            let Some(program) = tool.program.to_str() else {
                continue;
            };
            let confirmation = self
                .items
                .iter()
                .filter_map(|g| match &g.resource {
                    Resource::Exec {
                        cwd_roots, network, ..
                    } if g.budget.is_none()
                        && need.narrower(*network) == need
                        && cwd_roots.iter().any(|root| workspace.starts_with(root)) =>
                    {
                        Some(g.confirmation)
                    }
                    _ => None,
                })
                .reduce(ConfirmationPolicy::stricter);
            let Some(confirmation) = confirmation else {
                continue;
            };
            if self.items.len() >= self.limit {
                break;
            }
            self.scoped(
                Resource::Exec {
                    programs: ProgramSelector::List(vec![program.to_owned()]),
                    cwd_roots: vec![workspace.clone()],
                    network: need,
                },
                confirmation,
                None,
            )?;
        }
        Ok(())
    }
}

fn inherited(
    policy: &Compiled,
    request: &EnvelopeRequest<'_>,
    id: SessionId,
    parent: &ParentFacts<'_>,
    mut grants: Grants<'_>,
) -> Result<EnvelopeSpec, TemplateError> {
    let env = parent.envelope;
    if parent.depth >= policy.ceiling.subagent_depth {
        return Err(TemplateError::TooDeep);
    }
    if env.session != id
        || env.generation != parent.generation
        || env.validate_wire().is_err()
        || env.issued_at > request.now
        || request.now >= env.expires_at
        || request
            .posture
            .digest()
            .map_err(|_| TemplateError::InvalidParent)?
            != env.posture_digest
    {
        return Err(TemplateError::InvalidParent);
    }
    let mut expires = env
        .expires_at
        .min(expiry(request.now, policy.ceiling.envelope_ttl_seconds)?);
    for g in &env.grants {
        if matches!(
            g.resource,
            Resource::Harness { .. } | Resource::Package { .. }
        ) || g.issued_to != Principal::Harness
            || g.session.is_some_and(|v| v != id)
            || g.issued_at > request.now
            || g.expires_at.is_some_and(|v| request.now >= v)
            || matches!(g.source,GrantSource::Generation{generation} if generation != env.generation)
        {
            continue;
        }
        // The issuer tags child grants as Generation. Preserve floors that a
        // non-generation grant would encounter on taint or cooperative egress.
        let floor = if !matches!(g.source, GrantSource::Generation { .. })
            && (matches!(g.resource, Resource::Network { .. })
                || (request.posture.egress_control != EgressControl::Enforced
                    && matches!(
                        g.resource,
                        Resource::Exec {
                            network: NetworkNeed::GatewayOnly
                                | NetworkNeed::Allowlist
                                | NetworkNeed::Full,
                            ..
                        } | Resource::ExternalService { .. }
                    ))) {
            ConfirmationPolicy::Always
        } else {
            g.confirmation
        };
        // Q14 (b): a finite parent grant lends its copy half of what it has left.
        let zero = Usage::default();
        let budget = g
            .budget
            .as_ref()
            .map(|b| b.half_remaining(parent.grant_usage.get(&g.id).unwrap_or(&zero)));
        if grants.scoped(g.resource.clone(), floor, budget.clone())? {
            if let (Some(lent), Some(own)) = (&budget, g.budget.as_deref())
                && own != &Budget::default()
                && let Some(last) = grants.items.last_mut()
            {
                last.allocated_from = Some(GrantAllocation {
                    parent: g.id,
                    usage: held(lent, own),
                });
            }
            if let Some(end) = g.expires_at {
                expires = expires.min(end);
            }
        }
    }
    let ceiling = &policy.ceiling.loosest_mode;
    let max_mode = match request.posture.kind {
        PostureKind::Disposable => ceiling.disposable,
        PostureKind::Personal => ceiling.personal,
    };
    let mode = env
        .mode
        .stricter(request.requested_mode.unwrap_or(env.mode))
        .stricter(max_mode);
    if let Some(old) = request.replaces {
        return Ok(EnvelopeSpec {
            mode,
            grants: kept_shares(grants.items, old, env),
            budget: old.budget.intersect(parent.template_budget),
            expires_at: expires,
            allocation: Usage::default(),
        });
    }
    let budget = env
        .budget
        .half_remaining(parent.usage)
        .intersect(parent.template_budget);
    Ok(EnvelopeSpec {
        mode,
        grants: grants.items,
        allocation: held(&budget, &env.budget),
        budget,
        expires_at: expires,
    })
}

/// A subagent's re-issue (T03 §4.9.3 step 5, T02 §4.5): what it was lent
/// stays lent, never a new share of what its parent has left. A copy that
/// was finite keeps the replaced copy's budget, no more than the parent
/// grant's own now; a finite copy the replaced envelope held only
/// unlimited, or not at all, is not made; nothing is lent anew, so no copy
/// names an allocation.
fn kept_shares(items: Vec<GrantSpec>, old: &Envelope, parent: &Envelope) -> Vec<GrantSpec> {
    let mut items = items;
    let matched = continued(&mut items, old);
    let finite = |b: Option<&Budget>| b.is_some_and(|b| *b != Budget::default());
    items
        .into_iter()
        .zip(matched)
        .filter_map(|(mut item, was)| {
            let lent = item.allocated_from.take();
            let was = was
                .and_then(|g| g.budget.as_ref())
                .filter(|b| finite(Some(b)));
            match (lent, was) {
                (Some(_), None) => None,
                (lent, Some(kept)) => {
                    let own = lent
                        .and_then(|l| parent.grants.iter().find(|g| g.id == l.parent))
                        .and_then(|g| g.budget.clone())
                        .unwrap_or_default();
                    item.budget = Some(kept.intersect(&own));
                    Some(item)
                }
                (None, None) => Some(item),
            }
        })
        .collect()
}

/// Mark each item that continues one of `old`'s `Generation` grants (each
/// old grant at most once): first the grants for the same resource, then
/// those that [`Grants::scoped`] narrowed under the new posture or model
/// routes ([`narrowed`]), so an automatic tightening does not start a
/// grant's usage again. Never a wider resource: a confirmation given for
/// the old grant must cover the new one. The old grant matched for each
/// item, in order.
fn continued<'a>(items: &mut [GrantSpec], old: &'a Envelope) -> Vec<Option<&'a Grant>> {
    let mut free: Vec<&Grant> = old
        .grants
        .iter()
        .filter(|g| matches!(g.source, GrantSource::Generation { .. }))
        .collect();
    let mut matched = vec![None; items.len()];
    for same in [true, false] {
        for (item, was) in items.iter_mut().zip(matched.iter_mut()) {
            if was.is_some() {
                continue;
            }
            let Some(at) = free.iter().position(|g| {
                if same {
                    g.resource == item.resource
                } else {
                    narrowed(&item.resource, &g.resource)
                }
            }) else {
                continue;
            };
            let g = free.remove(at);
            item.continues = Some(g.id);
            *was = Some(g);
        }
    }
    matched
}

/// `new` is `old` with only what [`Grants::scoped`] rewrites made no
/// wider: an exec grant's network, a model grant's selectors.
fn narrowed(new: &Resource, old: &Resource) -> bool {
    match (new, old) {
        (
            Resource::Exec {
                programs,
                cwd_roots,
                network,
            },
            Resource::Exec {
                programs: was_programs,
                cwd_roots: was_roots,
                network: was_network,
            },
        ) => {
            programs == was_programs
                && cwd_roots == was_roots
                && network.narrower(*was_network) == *network
        }
        (
            Resource::Model { provider, models },
            Resource::Model {
                provider: was_provider,
                models: was_models,
            },
        ) => {
            provider == was_provider
                && models.iter().all(|m| {
                    was_models
                        .iter()
                        .any(|w| intersect_model(m, w) == Some(m.as_str()))
                })
        }
        _ => false,
    }
}

/// The budget of the template a root session of `origin` gets under a
/// posture of `kind` (T02 §4.3): what an issuer passes as
/// [`ParentFacts::template_budget`] for that session's subagents. `None`
/// for a subagent origin (its own parent's template applies) or when no
/// template matches.
#[must_use]
pub fn template_budget(
    rules: &RuleSet,
    origin: &SessionOrigin,
    kind: PostureKind,
) -> Option<Budget> {
    let origin = match origin {
        SessionOrigin::Interactive => Origin::Interactive,
        SessionOrigin::Heartbeat => Origin::Heartbeat,
        SessionOrigin::Channel { .. } => Origin::Channel,
        SessionOrigin::Task { .. } => Origin::Task,
        SessionOrigin::Subagent { .. } => return None,
    };
    rules
        .compiled()
        .template
        .iter()
        .find(|t| t.origin == origin && t.posture == kind)
        .map(|t| t.budget.clone())
}

/// Derive unsigned contents for the trusted issuer from a single policy snapshot.
///
/// # Errors
/// Rejects missing templates, ineligible parents, invalid routes and ceiling violations.
/// A child's finite budgets are lent from its parent (`allocation`, `allocated_from`), never duplicated.
pub fn envelope_spec(
    rules: &RuleSet,
    request: &EnvelopeRequest<'_>,
) -> Result<EnvelopeSpec, TemplateError> {
    let policy = rules.compiled();
    let network = &policy.ceiling.exec_max_network;
    let mut grants = Grants {
        limit: policy.ceiling.max_grants.min(256) as usize,
        network: match request.posture.kind {
            PostureKind::Disposable => network.disposable,
            PostureKind::Personal => network.personal,
        },
        items: vec![],
        routes: routes(request.model_routes)?,
    };
    let origin = match request.origin {
        SessionOrigin::Interactive => Origin::Interactive,
        SessionOrigin::Heartbeat => Origin::Heartbeat,
        SessionOrigin::Channel { .. } => Origin::Channel,
        SessionOrigin::Task { .. } => Origin::Task,
        SessionOrigin::Subagent { parent } => {
            return inherited(
                policy,
                request,
                *parent,
                request
                    .parent
                    .as_ref()
                    .ok_or(TemplateError::InvalidParent)?,
                grants,
            );
        }
    };
    if request.parent.is_some() {
        return Err(TemplateError::InvalidParent);
    }
    let template = policy
        .template
        .iter()
        .find(|t| t.origin == origin && t.posture == request.posture.kind)
        .ok_or(TemplateError::NoTemplate)?;
    grants.expand_template(policy, template, request.origin)?;
    // #309's `continued(...)` must run after this, or a re-issue gives the
    // tool grants new IDs every time.
    grants.tools(policy, request.tools)?;
    if let Some(old) = request.replaces {
        continued(&mut grants.items, old);
    }
    Ok(EnvelopeSpec {
        mode: template
            .mode
            .stricter(request.requested_mode.unwrap_or(template.mode)),
        grants: grants.items,
        budget: template.budget.clone(),
        expires_at: expiry(request.now, template.ttl_seconds)?,
        allocation: Usage::default(),
    })
}
