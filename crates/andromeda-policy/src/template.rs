//! Construct unsigned envelope contents from immutable policy and issuer-supplied facts.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use andromeda_core::{
    Budget, ConfirmationPolicy, EgressControl, Envelope, GenerationId, GrantSource, HostPattern,
    NetworkNeed, PackageManager, PermissionMode, Posture, PostureKind, Principal, ProviderId,
    Resource, SessionId, SessionOrigin, Usage, grant::valid_model_pattern,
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
    pub usage: &'a Usage,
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
    pub now: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantSpec {
    pub resource: Resource,
    pub confirmation: ConfirmationPolicy,
    pub budget: Option<Budget>,
}

/// T04 assigns issuer-controlled IDs, session, generation source, validity and signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnvelopeSpec {
    pub mode: PermissionMode,
    pub grants: Vec<GrantSpec>,
    pub budget: Budget,
    pub expires_at: DateTime<Utc>,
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
    DelegationAccountingRequired,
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
            Self::DelegationAccountingRequired => {
                "delegating finite parent allowances requires authoritative accounting"
            }
        })
    }
}
impl std::error::Error for TemplateError {}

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
    if env.budget != Budget::default() {
        return Err(TemplateError::DelegationAccountingRequired);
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
        if grants.scoped(g.resource.clone(), floor, g.budget.clone())? {
            if g.budget.as_ref().is_some_and(|b| b != &Budget::default()) {
                return Err(TemplateError::DelegationAccountingRequired);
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
    Ok(EnvelopeSpec {
        mode: env
            .mode
            .stricter(request.requested_mode.unwrap_or(env.mode))
            .stricter(max_mode),
        grants: grants.items,
        budget: env
            .budget
            .half_remaining(parent.usage)
            .intersect(parent.template_budget),
        expires_at: expires,
    })
}

/// Derive unsigned contents for the trusted issuer from a single policy snapshot.
///
/// # Errors
/// Rejects missing templates, ineligible parents, invalid routes and ceiling violations.
/// A finite parent allowance cannot be duplicated into a new independently charged session.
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
    Ok(EnvelopeSpec {
        mode: template
            .mode
            .stricter(request.requested_mode.unwrap_or(template.mode)),
        grants: grants.items,
        budget: template.budget.clone(),
        expires_at: expiry(request.now, template.ttl_seconds)?,
    })
}
