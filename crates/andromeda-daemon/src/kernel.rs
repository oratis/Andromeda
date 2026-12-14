//! The session service's ports in `andromedad` (T03 §4.7.2; T04-4 part 2):
//! the envelope issuer over T02 `envelope_spec` and the kernel key, the
//! kernel context the session service decides against, and the secret
//! scan over the T05 store. The approval port is the broker
//! ([`crate::approvals::ApprovalBroker`]).
//!
//! The context starts fail-closed and is filled in as startup goes:
//! - **posture**: [`pending_posture`] (the strictest one a kernel could
//!   report, with a `posture_pending` reason) until step 7 puts the
//!   determined posture and its digest in ([`crate::posture`]), and again
//!   whenever it changes;
//! - **isolation**: the executor's attestation predicted from the helper's
//!   handshake by step 7 (`none` without a helper); the harness's stays
//!   `none` until LISA runs (T11);
//! - **brokers**: neither the gateway nor the privileged executor counts as
//!   running yet.
//!
//! [`BootContext::replace`] swaps the snapshot whole, except the rules and
//! the generation: those are [`BootContext::set_generation`]'s (a reload
//! after an activation, T04-11), so a snapshot built from an earlier read
//! (the posture's) cannot put back rules a reload replaced meanwhile.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use andromeda_core::{
    ApprovalId, Budget, CapabilityId, DegradedReason, EgressControl, Envelope, EnvelopeId,
    GenerationId, Grant, Keyring, MachineBoundary, Posture, PostureKind, PrincipalSeparation,
    ProviderId, Resource, SessionId, SigningKey, sign, verify,
};
use andromeda_policy::{
    BrokerFacts, EnvelopeRequest, ParentFacts, RuleSet, TemplateError, ToolExec, envelope_spec,
    template_budget,
};
use andromeda_runtime::sessions::{
    ContextSnapshot, EnvelopeIssuer, GrantLending, IssueError, IssueRequest, Issued, KernelContext,
    SecretScan,
};
use chrono::{DateTime, Utc};
use serde_json::json;

/// The posture until startup step 7 determines one (T07): the strictest a
/// kernel can report, so T02 decides as if nothing were isolated.
#[must_use]
pub fn pending_posture(now: DateTime<Utc>) -> Posture {
    Posture {
        kind: PostureKind::Personal,
        boundary: MachineBoundary::None,
        principal_separation: PrincipalSeparation::Degraded,
        egress_control: EgressControl::None,
        sandbox_backend: "none".into(),
        sandbox_features: std::collections::BTreeSet::new(),
        personal_mounts: Vec::new(),
        cpu_limit_millis: None,
        memory_limit_bytes: None,
        degraded: vec![DegradedReason {
            code: "posture_pending".into(),
            message: "the posture is determined at startup step 7 (T07), not in this build yet"
                .into(),
        }],
        determined_at: now,
    }
}

/// The kernel context: one snapshot, replaced whole when the generation
/// or the posture changes; the emergency-stop flag is read live.
pub struct BootContext {
    base: RwLock<Arc<ContextSnapshot>>,
    stopped: Arc<AtomicBool>,
}

impl std::fmt::Debug for BootContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootContext").finish_non_exhaustive()
    }
}

impl BootContext {
    /// What startup knows: `rules` of the active `generation`, the stop
    /// flag, the gateway's model routes; the rest as the module says.
    ///
    /// # Errors
    /// The pending posture cannot be digested.
    pub fn new(
        rules: Arc<RuleSet>,
        generation: GenerationId,
        stopped: Arc<AtomicBool>,
        model_routes: Vec<(ProviderId, Vec<String>)>,
        now: DateTime<Utc>,
    ) -> Result<Self, String> {
        let posture = pending_posture(now);
        let none = andromeda_executor::attest::none_attestation(posture.boundary);
        let snapshot = ContextSnapshot {
            rules,
            generation,
            posture_digest: posture.digest().map_err(|e| e.to_string())?,
            posture: Arc::new(posture),
            executor: Arc::new(none.clone()),
            harness: Arc::new(none),
            brokers: BrokerFacts {
                gateway: false,
                privileged_executor: false,
            },
            stopped: stopped.load(Ordering::SeqCst),
            model_routes: Arc::new(model_routes),
        };
        Ok(Self {
            base: RwLock::new(Arc::new(snapshot)),
            stopped,
        })
    }

    /// A new snapshot (the posture changed). Its rules and generation are
    /// not taken: those in force stay ([`BootContext::set_generation`]).
    pub fn replace(&self, snapshot: ContextSnapshot) {
        let mut base = self.base.write().unwrap_or_else(PoisonError::into_inner);
        *base = Arc::new(ContextSnapshot {
            rules: Arc::clone(&base.rules),
            generation: base.generation,
            ..snapshot
        });
    }

    /// The model routes a reload installed (T04-11 `reload.gateway`, #383
    /// review): sessions issued from now on are granted the new generation's
    /// models, not the boot-time ones (T02 §4.5 `model_routes`).
    pub fn set_model_routes(&self, model_routes: Vec<(ProviderId, Vec<String>)>) {
        let mut base = self.base.write().unwrap_or_else(PoisonError::into_inner);
        let mut next = (**base).clone();
        next.model_routes = Arc::new(model_routes);
        *base = Arc::new(next);
    }

    /// A generation activated (T04-11, T08 §4.8 step 8): its number, and
    /// its rules when they were reloaded. New sessions and every later
    /// authorization decide with them; envelopes already issued are judged
    /// by them at their next authorization.
    pub fn set_generation(&self, generation: GenerationId, rules: Option<Arc<RuleSet>>) {
        let mut base = self.base.write().unwrap_or_else(PoisonError::into_inner);
        let mut next = (**base).clone();
        next.generation = generation;
        if let Some(rules) = rules {
            next.rules = rules;
        }
        *base = Arc::new(next);
    }
}

impl KernelContext for BootContext {
    fn snapshot(&self) -> Arc<ContextSnapshot> {
        let base = Arc::clone(&self.base.read().unwrap_or_else(PoisonError::into_inner));
        let stopped = self.stopped.load(Ordering::SeqCst);
        if base.stopped == stopped {
            base
        } else {
            Arc::new(ContextSnapshot {
                stopped,
                ..(*base).clone()
            })
        }
    }
}

/// The envelope issuer: T02 `envelope_spec` from the snapshot, envelope
/// and grants signed with the kernel key (T02 §4.6). With the generation's
/// exposed command tools (T02 §4.5, T02-15) when it knows the layout.
pub struct KernelIssuer {
    key: SigningKey,
    ring: Keyring,
    tools: Option<GenerationTools>,
}

/// The exposed command tools of a generation, read from its sealed view
/// (T08 §4.3, `tool_exec::exposed_command_tools`) the first time an
/// envelope is issued for that generation, a session's or T03-8's re-issue
/// after a generation change, and kept for it.
struct GenerationTools {
    paths: andromeda_core::Paths,
    cache: std::sync::Mutex<Option<(GenerationId, Arc<Vec<ToolExec>>)>>,
}

impl GenerationTools {
    /// The tools of `generation`; none when they cannot be read (logged):
    /// a call to a tool is then judged uncovered (fail closed).
    fn of(&self, generation: GenerationId) -> Arc<Vec<ToolExec>> {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((g, tools)) = cache.as_ref()
            && *g == generation
        {
            return Arc::clone(tools);
        }
        let read = andromeda_harness::tool_exec::exposed_command_tools(
            &andromeda_harness::view::Layout::of(&self.paths),
            generation,
        )
        .map_err(|e| e.to_string());
        let tools = match read {
            Ok(found) => Arc::new(
                found
                    .into_iter()
                    .map(|f| ToolExec {
                        name: f.name,
                        program: f.program,
                        network: if f.network.is_empty() {
                            andromeda_core::NetworkNeed::None
                        } else {
                            andromeda_core::NetworkNeed::Allowlist
                        },
                        requires_secrets: f.requires_secrets,
                    })
                    .collect(),
            ),
            Err(error) => {
                tracing::error!(%error, %generation, "the generation's tools cannot be read: no tool grants");
                // Not kept: the next envelope tries again.
                return Arc::new(Vec::new());
            }
        };
        *cache = Some((generation, Arc::clone(&tools)));
        tools
    }
}

impl std::fmt::Debug for KernelIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelIssuer").finish_non_exhaustive()
    }
}

impl KernelIssuer {
    #[must_use]
    pub fn new(key: SigningKey) -> Self {
        let mut ring = Keyring::new();
        ring.insert(key.verifying_key());
        Self {
            key,
            ring,
            tools: None,
        }
    }

    /// Envelopes get the exposed command tools of their generation, read
    /// from the store under `paths` (T02 §4.5).
    #[must_use]
    pub fn with_tools(mut self, paths: andromeda_core::Paths) -> Self {
        self.tools = Some(GenerationTools {
            paths,
            cache: std::sync::Mutex::new(None),
        });
        self
    }

    fn signed<T: andromeda_core::Signable>(
        &self,
        value: &T,
    ) -> Result<andromeda_core::CapabilitySignature, IssueError> {
        sign(&self.key, value).map_err(|e| IssueError::Other(format!("signing: {e}")))
    }
}

impl EnvelopeIssuer for KernelIssuer {
    fn issue(&self, req: &IssueRequest<'_>) -> Result<Issued, IssueError> {
        // A subagent is held to the template its root session came from;
        // a subagent's subagent to its parent's own budget, already held
        // to that template.
        let template = req.parent.map(|p| {
            template_budget(&req.ctx.rules, &p.envelope.origin, req.ctx.posture.kind)
                .unwrap_or_else(|| p.envelope.budget.clone())
        });
        let unlimited = Budget::default();
        let parent = req.parent.map(|p| ParentFacts {
            envelope: p.envelope,
            usage: p.usage,
            grant_usage: p.grant_usage,
            template_budget: template.as_ref().unwrap_or(&unlimited),
            generation: req.ctx.generation,
            depth: p.depth,
        });
        // The tools of the envelope's own generation: a re-issue after a
        // generation change gets the new generation's (T03-8).
        let tools = self
            .tools
            .as_ref()
            .map_or_else(|| Arc::new(Vec::new()), |t| t.of(req.ctx.generation));
        let spec = envelope_spec(
            &req.ctx.rules,
            &EnvelopeRequest {
                origin: req.origin,
                requested_mode: req.requested_mode,
                posture: &req.ctx.posture,
                parent,
                model_routes: &req.ctx.model_routes,
                tools: &tools,
                replaces: req.replaces,
                now: req.now,
            },
        )
        .map_err(|e| match e {
            TemplateError::NoTemplate => IssueError::NoTemplate,
            TemplateError::TooDeep => IssueError::TooDeep,
            TemplateError::InvalidParent => IssueError::InvalidParent,
            e => IssueError::Other(e.to_string()),
        })?;
        let placeholder = json!({"key_id": "pending", "sig": "00".repeat(64)});
        let mut lendings = Vec::new();
        let mut grants = Vec::with_capacity(spec.grants.len() + req.carry_grants.len());
        for g in &spec.grants {
            // A re-issue keeps the ID of the grant this one continues.
            let id = g.continues.unwrap_or_else(CapabilityId::new);
            let mut grant: Grant = serde_json::from_value(json!({
                "id": id, "resource": g.resource, "issued_to": "harness",
                "session": req.session, "issued_at": req.now, "expires_at": null,
                "confirmation": g.confirmation, "budget": g.budget,
                "source": {"from": "generation", "generation": req.ctx.generation},
                "signature": placeholder}))
            .map_err(|e| IssueError::Other(format!("grant: {e}")))?;
            grant.signature = self.signed(&grant)?;
            if let Some(a) = &g.allocated_from {
                lendings.push(GrantLending {
                    child: grant.id,
                    parent: a.parent,
                    usage: a.usage.clone(),
                });
            }
            grants.push(grant);
        }
        // A re-issue keeps the person's and the operator's grants as they
        // were signed; they are this kernel's own, checked here again.
        for g in req.carry_grants {
            if !verify(&self.ring, g, &g.signature).is_verified() {
                return Err(IssueError::Other(format!(
                    "grant {} to carry over is not signed by this kernel",
                    g.id
                )));
            }
            grants.push(g.clone());
        }
        let expires_at = match (spec.expires_at, req.not_after) {
            (e, Some(n)) => e.min(n),
            (e, None) => e,
        };
        let mut envelope: Envelope = serde_json::from_value(json!({
            "id": EnvelopeId::new(), "session": req.session, "issued_to": "harness",
            "generation": req.ctx.generation, "mode": spec.mode, "origin": req.origin,
            "grants": grants, "budget": spec.budget, "posture_digest": req.ctx.posture_digest,
            "issued_at": req.now, "expires_at": expires_at, "signature": placeholder}))
        .map_err(|e| IssueError::Other(format!("envelope: {e}")))?;
        envelope.signature = self.signed(&envelope)?;
        Ok(Issued {
            envelope,
            allocation: spec.allocation,
            lendings,
        })
    }

    fn sign_grants(
        &self,
        session: SessionId,
        approval: ApprovalId,
        resources: &[Resource],
        now: DateTime<Utc>,
    ) -> Result<Vec<Grant>, IssueError> {
        let placeholder = json!({"key_id": "pending", "sig": "00".repeat(64)});
        resources
            .iter()
            .map(|r| {
                let mut grant: Grant = serde_json::from_value(json!({
                    "id": CapabilityId::new(), "resource": r, "issued_to": "harness",
                    "session": session, "issued_at": now, "expires_at": null,
                    "confirmation": "never", "budget": null,
                    "source": {"from": "approval", "approval": approval},
                    "signature": placeholder}))
                .map_err(|e| IssueError::Other(format!("grant: {e}")))?;
                grant.signature = self.signed(&grant)?;
                Ok(grant)
            })
            .collect()
    }

    fn verify_envelope(&self, env: &Envelope) -> bool {
        verify(&self.ring, env, &env.signature).is_verified()
            && env
                .grants
                .iter()
                .all(|g| verify(&self.ring, g, &g.signature).is_verified())
    }
}

/// T03 §4.13's scan for stored secret values in session text, over the
/// T05 store (literal, base64 and hex forms, T05's own matching) and the
/// values the kernel keeps outside it (`lisa_web_token`, T05 §9).
pub struct StoredSecrets {
    pub store: Arc<andromeda_gateway::SecretStore>,
    pub kernel: Arc<crate::gateway::KernelValues>,
}

impl std::fmt::Debug for StoredSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredSecrets").finish_non_exhaustive()
    }
}

impl SecretScan for StoredSecrets {
    fn secrets_in(&self, text: &str) -> Vec<String> {
        let mut names: Vec<String> = self
            .store
            .scan(text.as_bytes())
            .into_iter()
            .map(|n| n.to_string())
            .collect();
        names.extend(self.kernel.names_in(text.as_bytes()));
        names
    }
}
