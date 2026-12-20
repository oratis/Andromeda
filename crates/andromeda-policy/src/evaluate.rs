//! Per-call authorization against a verified session envelope (T02 §4.7).
//!
//! `evaluate` is total: every input yields a verdict, invalid input is denied
//! with `invalid_action`, and nothing panics, reads a file, the clock or a
//! random source. Each action runs the steps independently and every hit is
//! recorded (up to eight per action) so the audit shows all reasons.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use andromeda_core::{
    Action, ApprovalId, Budget, CallRequest, CapabilityId, ChangeClassification, ChangeId,
    ConfirmationPolicy, Effect, EgressControl, Envelope, ExecConstraints, ExecLimits, FileAccess,
    GenerationId, Grant, GrantSource, HostPattern, IsolationAttestation, IsolationLevel,
    ModelPurpose, NetworkNeed, PackageManager, PackageOperations, PermissionMode, Posture,
    PostureKind, Principal, ProgramSelector, ProviderId, Reason, Resource, RiskLevel,
    SessionOrigin, TaintState, Usage, isolation_satisfied,
};
use chrono::{DateTime, Utc};

use crate::confirm::{ApprovalSubject, approval_digest};
use crate::paths::path_starts_with;
use crate::reason::ReasonCode;
use crate::rules::schema::{Access, ActionKind, Confirm, ExecEffect, OnUncovered, Origin};
use crate::rules::{Compiled, RuleSet};
use crate::session_confirm::{ConfirmKey, ConfirmOrigin};

/// Default sandbox profile when neither a tool manifest nor `[exec]` names one (dev README A7).
pub const DEFAULT_PROFILE: &str = "workspace";

/// At most this many reasons are kept per action.
pub const MAX_REASONS_PER_ACTION: usize = 8;

#[derive(Debug, Clone, Copy)]
pub struct IsolationFacts<'a> {
    /// What the executor attested for processes it starts.
    pub executor: &'a IsolationAttestation,
    /// What the harness process itself runs under (T02 §9 question 7).
    pub harness: &'a IsolationAttestation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrokerFacts {
    pub gateway: bool,
    pub privileged_executor: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
    Cancelled,
    Consumed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalFacts {
    pub id: ApprovalId,
    pub digest: String,
    pub status: ApprovalStatus,
}

/// Computed by the capability store (T08); request self-reports are never trusted.
#[derive(Debug, Clone, Copy)]
pub struct ChangeFacts<'a> {
    pub id: ChangeId,
    pub content_digest: &'a str,
    pub base_generation: GenerationId,
    pub classification: &'a ChangeClassification,
    /// Whether the change removes the base generation's default (`chat`)
    /// model route, as T08's V5 found (release item 46). Not part of the
    /// classification, so neither the core type nor the change digest
    /// changes. Anything but [`RouteRemoval::No`] asks (§4.10 row 8).
    pub removes_default_route: RouteRemoval,
}

/// What T08's V5 found about the base generation's default (`chat`) model
/// route ([`ChangeFacts::removes_default_route`]). A generation without one
/// skips `model.route`, so LISA could switch off its own chat with no
/// approval and no rollback: removing it asks (`removes_default_route`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteRemoval {
    /// The change keeps it, leaves the model files alone, or the base has
    /// none.
    No,
    /// The change removes it.
    Yes,
    /// V5 could not tell (the base's model files do not compile): asked
    /// about as if it did, never taken as `No` (ADR 0007).
    Unknown,
}

/// Everything the trust kernel knows about this call, none of it from the harness.
#[derive(Debug, Clone, Copy)]
pub struct EvalContext<'a> {
    pub now: DateTime<Utc>,
    pub principal: Principal,
    pub stopped: bool,
    pub generation: GenerationId,
    pub posture: &'a Posture,
    pub isolation: IsolationFacts<'a>,
    pub brokers: BrokerFacts,
    pub taint: &'a TaintState,
    pub session_usage: &'a Usage,
    pub grant_usage: &'a BTreeMap<CapabilityId, Usage>,
    /// What this session confirmed once (T02 §9 item 12): each key covers
    /// one origin, action kind and target ([`ConfirmKey`]).
    pub confirmed: &'a BTreeSet<ConfirmKey>,
    pub approval: Option<&'a ApprovalFacts>,
    pub change: Option<&'a ChangeFacts<'a>>,
    /// `requires.profile` of the tool manifest in the current generation (T08 §4.3).
    pub tool_profile: Option<&'a str>,
    /// The executor's trusted PATH resolution for bare program names (T06).
    pub resolve_program: Option<ProgramResolver<'a>>,
}

/// A trusted PATH lookup: a bare name to the absolute file it runs.
#[derive(Clone, Copy)]
pub struct ProgramResolver<'a>(pub &'a (dyn Fn(&str) -> Option<PathBuf> + Sync));

impl std::fmt::Debug for ProgramResolver<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProgramResolver")
    }
}

/// Usage to record when the verdict is persisted. `grant = None` is the session budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Charge {
    pub grant: Option<CapabilityId>,
    pub usage: Usage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub effect: Effect,
    /// `None` for unrated denials (ADR 0013).
    pub risk: Option<RiskLevel>,
    pub reasons: Vec<Reason>,
    /// Allow with an `Execute` action only.
    pub constraints: Option<ExecConstraints>,
    /// Ask only: what the human approves and its digest.
    pub approval: Option<(ApprovalSubject, String)>,
    /// Allow only.
    pub charges: Vec<Charge>,
    /// Allow after an approval: keys to add to the session's confirmed set.
    pub newly_confirmed: Vec<ConfirmKey>,
    /// Ask only: the keys approving this call would confirm for the
    /// session (empty when it asks every time), for the approval card.
    pub confirms: Vec<ConfirmKey>,
}

impl Verdict {
    fn unrated(code: ReasonCode, message: impl Into<String>) -> Self {
        Self {
            effect: Effect::Deny,
            risk: None,
            reasons: vec![code.reason(message)],
            constraints: None,
            approval: None,
            charges: vec![],
            newly_confirmed: vec![],
            confirms: vec![],
        }
    }
}

/// `action_class` of T02 §4.7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    Read,
    Model,
    Egress,
    Write,
    Exec,
    Change,
}

pub(crate) fn class(action: &Action) -> Class {
    match action {
        Action::Reason
        | Action::Inspect { .. }
        | Action::ReadFile { .. }
        | Action::ParseUntrustedContent { .. } => Class::Read,
        Action::ModelCall { .. } => Class::Model,
        Action::NetworkRequest { .. } => Class::Egress,
        Action::WriteFile { .. }
        | Action::CreateDirectory { .. }
        | Action::MoveFile { .. }
        | Action::DeleteFile { .. } => Class::Write,
        Action::Execute { .. } => Class::Exec,
        Action::SystemChange { .. }
        | Action::PackageChange { .. }
        | Action::HarnessChange { .. }
        | Action::ExternalCall { .. } => Class::Change,
    }
}

pub(crate) fn kind(action: &Action) -> ActionKind {
    match action {
        Action::Reason => ActionKind::Reason,
        Action::Inspect { .. } => ActionKind::Inspect,
        Action::ReadFile { .. } => ActionKind::ReadFile,
        Action::WriteFile { .. } => ActionKind::WriteFile,
        Action::CreateDirectory { .. } => ActionKind::CreateDirectory,
        Action::MoveFile { .. } => ActionKind::MoveFile,
        Action::DeleteFile { .. } => ActionKind::DeleteFile,
        Action::ParseUntrustedContent { .. } => ActionKind::ParseUntrustedContent,
        Action::Execute { .. } => ActionKind::Execute,
        Action::NetworkRequest { .. } => ActionKind::NetworkRequest,
        Action::ModelCall { .. } => ActionKind::ModelCall,
        Action::SystemChange { .. } => ActionKind::SystemChange,
        Action::PackageChange { .. } => ActionKind::PackageChange,
        Action::HarnessChange { .. } => ActionKind::HarnessChange,
        Action::ExternalCall { .. } => ActionKind::ExternalCall,
    }
}

fn origin_kind(origin: &SessionOrigin) -> Origin {
    match origin {
        SessionOrigin::Interactive => Origin::Interactive,
        SessionOrigin::Channel { .. } => Origin::Channel,
        SessionOrigin::Heartbeat => Origin::Heartbeat,
        SessionOrigin::Task { .. } => Origin::Task,
        SessionOrigin::Subagent { .. } => Origin::Subagent,
    }
}

/// How a path is touched, for deny-root matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Touch {
    Read,
    Write,
    /// Writes the whole subtree: a protected root below it is hit too.
    Subtree,
}

/// Paths of one action with their access, in request order.
fn touched(action: &Action) -> Vec<(&Path, Touch)> {
    match action {
        Action::Inspect { path }
        | Action::ReadFile { path }
        | Action::ParseUntrustedContent { path } => {
            vec![(path, Touch::Read)]
        }
        Action::WriteFile { path } | Action::CreateDirectory { path } => vec![(path, Touch::Write)],
        Action::DeleteFile { path } => vec![(path, Touch::Subtree)],
        Action::MoveFile {
            source,
            destination,
        } => vec![(source, Touch::Subtree), (destination, Touch::Subtree)],
        Action::Execute {
            program,
            cwd,
            write_roots,
            ..
        } => {
            let mut paths = vec![(cwd.as_path(), Touch::Read)];
            if Path::new(program).is_absolute() {
                paths.push((Path::new(program), Touch::Read));
            }
            paths.extend(write_roots.iter().map(|r| (r.as_path(), Touch::Subtree)));
            paths
        }
        _ => vec![],
    }
}

/// Budget dimensions an action consumes; only these are checked for it.
fn relevant(action: &Action, budget: &Budget) -> Budget {
    let mut out = Budget {
        uses: budget.uses,
        ..Budget::default()
    };
    match action {
        Action::ModelCall { .. } => {
            out.requests = budget.requests;
            out.tokens_in = budget.tokens_in;
            out.tokens_out = budget.tokens_out;
            out.cost_usd_micros = budget.cost_usd_micros;
        }
        Action::Execute { network, .. } => {
            out.wall_seconds = budget.wall_seconds;
            out.cpu_seconds = budget.cpu_seconds;
            if matches!(network, NetworkNeed::Allowlist | NetworkNeed::Full) {
                out.egress_bytes = budget.egress_bytes;
            }
        }
        Action::NetworkRequest { .. } => out.egress_bytes = budget.egress_bytes,
        _ => {}
    }
    out
}

fn charge_of(action: &Action) -> Usage {
    Usage {
        uses: 1,
        requests: u64::from(matches!(action, Action::ModelCall { .. })),
        ..Usage::default()
    }
}

/// Not askable: uncovered means denied (T02 §4.7 "可询问").
fn askable(action: &Action, human_only: bool) -> bool {
    !human_only
        && !matches!(
            action,
            Action::ModelCall { .. } | Action::HarnessChange { .. }
        )
}

/// The smallest resource that would cover one uncovered unit.
/// For a bare program name the grant lists the trusted PATH resolution;
/// without a resolver none is offered, since a bare name could never match.
fn offered(unit: &Action, resolve: &dyn Fn(&str) -> Option<PathBuf>) -> Option<Resource> {
    let files = |path: &PathBuf, access| Resource::Files {
        root: path.clone(),
        access,
    };
    Some(match unit {
        Action::Inspect { path }
        | Action::ReadFile { path }
        | Action::ParseUntrustedContent { path } => files(path, FileAccess::Read),
        Action::WriteFile { path }
        | Action::CreateDirectory { path }
        | Action::DeleteFile { path } => files(path, FileAccess::Write),
        Action::Execute {
            program,
            cwd,
            network,
            ..
        } => Resource::Exec {
            programs: ProgramSelector::List(vec![if Path::new(program).is_absolute() {
                program.clone()
            } else {
                resolve(program)?.to_str()?.to_owned()
            }]),
            cwd_roots: vec![cwd.clone()],
            network: *network,
        },
        Action::NetworkRequest { host, port } => Resource::Network {
            host: HostPattern::exact(host).ok()?,
            port: *port,
        },
        Action::SystemChange { key } => Resource::SystemSetting { key: key.clone() },
        // Only an operator grant covers `other`: an approved one never would.
        Action::PackageChange {
            manager: PackageManager::Other,
            ..
        } => return None,
        Action::PackageChange {
            manager,
            operation,
            packages,
        } => Resource::Package {
            manager: *manager,
            names: packages.clone(),
            operations: PackageOperations::try_from(vec![*operation]).ok()?,
        },
        Action::ExternalCall { service, operation } => Resource::ExternalService {
            service: service.clone(),
            operation: operation.clone(),
        },
        _ => return None,
    })
}

/// `no_grant`'s message for LISA's own request to `host` (#492 review M1):
/// the advice that helps in this case, before the host, so the gate's
/// 300-character cut (`gate::denied`) never takes it off a long host name.
fn lisa_off_message(off: crate::egress::LisaOff, host: &str) -> String {
    use crate::egress::LisaOff;
    let advice = match off {
        LisaOff::Personal => {
            "on a personal posture LISA's own connections reach only the hosts the \
             generation's harness manifests declare, so no approval is offered and adding \
             the host to [[egress]] does not help"
        }
        LisaOff::EntryConfirms => {
            "the generation's [[egress]] entry for this host asks for a confirmation, which \
             LISA's own proxied connection cannot get, so no approval is offered: set the \
             entry's confirmation to never with an approved change (andromeda change propose)"
        }
        LisaOff::TemplateConfirms => {
            "a session template of this posture asks to confirm @egress, so the generation's \
             [[egress]] entries are not on LISA's own list and no approval is offered: make \
             that template's egress_confirmation never with an approved change (andromeda \
             change propose)"
        }
        LisaOff::NotListed => {
            "allow the host in the generation's egress with an approved change (andromeda \
             change propose): LISA's own connection reaches only the hosts the generation \
             allows it, so no approval is offered"
        }
    };
    format!("{advice}; host {host}")
}

struct Evaluator<'a> {
    rules: &'a Compiled,
    env: &'a Envelope,
    ctx: &'a EvalContext<'a>,
    on_uncovered: OnUncovered,
    personal: Vec<PathBuf>,
}

/// Per-action result of steps 1–9.
#[derive(Default)]
struct Outcome<'g> {
    deny: bool,
    ask: bool,
    unrated: bool,
    risk: Option<RiskLevel>,
    reasons: Vec<(ReasonCode, String)>,
    chosen: Vec<&'g Grant>,
    offered: Vec<Resource>,
    /// The confirmation requirement this action reached in steps 2–8.
    need: Option<ConfirmationPolicy>,
    /// What made the need `once_per_session` (mode, grants, rules).
    once: Vec<ConfirmOrigin>,
    /// The keys of that need (`once` × the action's targets).
    keys: Vec<ConfirmKey>,
}

impl Outcome<'_> {
    fn hit(&mut self, code: ReasonCode, message: impl Into<String>) {
        match code.effect() {
            Effect::Deny => self.deny = true,
            Effect::Ask => self.ask = true,
            Effect::Allow => {}
        }
        if code.unrated() {
            self.unrated = true;
        }
        self.note(code, message);
    }

    /// Record a reason without changing the effect. Each code is kept once,
    /// with its first (most specific) message; the cap is applied in `finish`.
    fn note(&mut self, code: ReasonCode, message: impl Into<String>) {
        if !self.reasons.iter().any(|(c, _)| *c == code) {
            self.reasons.push((code, message.into()));
        }
    }

    /// Denial reasons first, then the rest, at most [`MAX_REASONS_PER_ACTION`].
    fn finish(mut self) -> Self {
        self.reasons
            .sort_by_key(|(code, _)| u8::from(code.effect() != Effect::Deny));
        self.reasons.truncate(MAX_REASONS_PER_ACTION);
        self
    }
}

/// Usage already planned by earlier actions of the same call.
#[derive(Default)]
struct Planned {
    session: Usage,
    grants: BTreeMap<CapabilityId, Usage>,
}

impl<'a> Evaluator<'a> {
    fn policy_path(&self, path: &Path) -> Option<PathBuf> {
        self.rules.paths.policy_path(path).ok()
    }

    fn deny_path_hit(&self, path: &Path, touch: Touch, principal: Principal) -> Option<&'a str> {
        self.rules.deny_path.iter().find_map(|rule| {
            if rule.access == Access::Write && touch == Touch::Read {
                return None;
            }
            if rule
                .principals
                .as_ref()
                .is_some_and(|ps| !ps.contains(&principal))
            {
                return None;
            }
            rule.roots
                .iter()
                .any(|root| {
                    path_starts_with(path, root)
                        || (touch == Touch::Subtree && path_starts_with(root, path))
                })
                .then_some(rule.id.as_str())
        })
    }

    fn deny_host_hit(&self, host: &str, port: Option<u16>) -> Option<&'a str> {
        deny_host_hit(self.rules, host, port)
    }

    fn exec_rule_hit(&self, program: &str, args: &[String]) -> Option<(&'a str, ExecEffect)> {
        let requested_name = program.rsplit('/').next().unwrap_or(program);
        let absolute = Path::new(program)
            .is_absolute()
            .then(|| self.policy_path(Path::new(program)))
            .flatten();
        let mut worst: Option<(&'a str, ExecEffect)> = None;
        for rule in &self.rules.exec_rule {
            let named = rule.programs.iter().any(|p| {
                if p.contains('/') {
                    // An unresolved bare request may resolve to this path: match by name.
                    absolute.as_deref().map_or_else(
                        || p.rsplit('/').next() == Some(requested_name),
                        |a| a == Path::new(p),
                    )
                } else {
                    same_name(p, requested_name)
                }
            });
            let prefixed = rule
                .args_prefix
                .as_ref()
                .is_none_or(|prefix| args.starts_with(prefix));
            if named && prefixed && worst.is_none_or(|(_, e)| e == ExecEffect::Ask) {
                worst = Some((rule.id.as_str(), rule.effect));
            }
        }
        worst
    }

    fn confirm_hit(&self, action: &Action, rule: &Confirm) -> bool {
        if !rule.actions.contains(&kind(action)) {
            return false;
        }
        if let Some(origins) = &rule.origins
            && !origins.contains(&origin_kind(&self.env.origin))
        {
            return false;
        }
        if let Some(roots) = &rule.path_roots {
            let paths = touched(action);
            if !paths.iter().any(|(p, touch)| {
                self.policy_path(p).is_some_and(|p| {
                    roots.iter().any(|r| {
                        path_starts_with(&p, r)
                            || (*touch == Touch::Subtree && path_starts_with(r, &p))
                    })
                })
            }) {
                return false;
            }
        }
        if let Some(hosts) = &rule.hosts {
            let Action::NetworkRequest { host, port } = action else {
                return false;
            };
            if !hosts.iter().any(|h| {
                let pattern = if h.starts_with('.') {
                    HostPattern::suffix(h)
                } else {
                    HostPattern::exact(h)
                };
                pattern.is_ok_and(|p| p.covers(None, host, *port))
            }) {
                return false;
            }
        }
        if let Some(ops) = &rule.package_ops {
            let Action::PackageChange { operation, .. } = action else {
                return false;
            };
            if !ops.contains(*operation) {
                return false;
            }
        }
        true
    }

    /// The strictest matching `[[confirm]]` rule (its policy and id), and
    /// every matching `once_per_session` rule (each a key's origin).
    fn confirm_policy(
        &self,
        action: &Action,
    ) -> (ConfirmationPolicy, Option<&'a str>, Vec<&'a str>) {
        let mut once = Vec::new();
        let (need, id) = self
            .rules
            .confirm
            .iter()
            .filter(|rule| self.confirm_hit(action, rule))
            .inspect(|rule| {
                if rule.policy == ConfirmationPolicy::OncePerSession {
                    once.push(rule.id.as_str());
                }
            })
            .fold((ConfirmationPolicy::Never, None), |(need, id), rule| {
                let next = need.stricter(rule.policy);
                if next == need {
                    (need, id)
                } else {
                    (next, Some(rule.id.as_str()))
                }
            });
        (need, id, once)
    }

    /// The keys of a `once_per_session` need: each origin with each target.
    fn keys(&self, action: &Action, once: &[ConfirmOrigin]) -> Vec<ConfirmKey> {
        let path = |p: &Path| {
            self.policy_path(p)
                .unwrap_or_else(|| p.to_owned())
                .display()
                .to_string()
        };
        let program = |name: &str| {
            self.ctx
                .resolve_program
                .and_then(|r| (r.0)(name))
                .map_or_else(|| name.to_owned(), |p| p.display().to_string())
        };
        let kind = crate::session_confirm::kind(action);
        let targets = crate::session_confirm::targets(action, &path, &program);
        let mut keys: Vec<ConfirmKey> = once
            .iter()
            .flat_map(|origin| {
                targets.iter().map(|target| ConfirmKey {
                    origin: origin.clone(),
                    kind: kind.clone(),
                    target: target.clone(),
                })
            })
            .collect();
        keys.sort();
        keys.dedup();
        keys
    }

    /// Whether the action reaches a personal mount: a path inside one, or a
    /// subtree write (delete, move, write root) whose path contains one.
    fn in_personal_mount(&self, action: &Action) -> bool {
        !self.personal.is_empty()
            && touched(action).iter().any(|(p, touch)| {
                self.policy_path(p).is_none_or(|p| {
                    self.personal.iter().any(|m| {
                        path_starts_with(&p, m)
                            || (*touch == Touch::Subtree && path_starts_with(m, &p))
                    })
                })
            })
    }

    /// The unit with its paths in policy form, so grants (compiled to the
    /// canonical prefix) also cover alias spellings such as `$ANDROMEDA_HOME/workspace`.
    fn canonical_unit(&self, unit: &Action) -> Action {
        let canon = |p: &PathBuf| self.policy_path(p).unwrap_or_else(|| p.clone());
        let mut unit = unit.clone();
        match &mut unit {
            Action::Inspect { path }
            | Action::ReadFile { path }
            | Action::WriteFile { path }
            | Action::CreateDirectory { path }
            | Action::DeleteFile { path }
            | Action::ParseUntrustedContent { path } => *path = canon(path),
            Action::MoveFile {
                source,
                destination,
            } => {
                *source = canon(source);
                *destination = canon(destination);
            }
            Action::Execute {
                cwd, write_roots, ..
            } => {
                *cwd = canon(cwd);
                for root in write_roots {
                    *root = canon(root);
                }
            }
            _ => {}
        }
        unit
    }

    /// Grants that cover one unit, and whether one only failed on its expiry.
    fn candidates(&self, unit: &Action, personal: bool) -> (Vec<&'a Grant>, bool) {
        let unit = self.canonical_unit(unit);
        let resolve = |name: &str| self.ctx.resolve_program.and_then(|r| (r.0)(name));
        let mut expired = false;
        let found = self
            .env
            .grants
            .iter()
            .filter(|g| {
                g.issued_to == self.ctx.principal
                    && g.session.is_none_or(|s| s == self.env.session)
                    && g.covers_with_program_resolver(&unit, resolve)
                        == andromeda_core::Coverage::Covered
                    && !(personal && matches!(g.source, GrantSource::Generation { .. }))
            })
            .filter(|g| {
                let live =
                    g.issued_at <= self.ctx.now && g.expires_at.is_none_or(|e| self.ctx.now < e);
                expired |= !live;
                live
            })
            .collect();
        (found, expired)
    }

    fn attestation(&self, action: &Action) -> Option<IsolationAttestation> {
        let brokered = |ok: bool| IsolationAttestation {
            level: if ok {
                IsolationLevel::Brokered
            } else {
                IsolationLevel::None
            },
            features: BTreeSet::new(),
            boundary: self.ctx.posture.boundary,
            backend: "broker".into(),
        };
        Some(match action {
            // A change is applied by the capability store; no agent process
            // runs it, so there is no executor isolation to require. (Treating
            // it as brokered refused every L1 change: brokered never meets L1.)
            Action::Reason | Action::HarnessChange { .. } => return None,
            Action::Inspect { .. }
            | Action::ReadFile { .. }
            | Action::WriteFile { .. }
            | Action::CreateDirectory { .. }
            | Action::MoveFile { .. }
            | Action::DeleteFile { .. } => self.ctx.isolation.harness.clone(),
            Action::ParseUntrustedContent { .. } | Action::Execute { .. } => {
                self.ctx.isolation.executor.clone()
            }
            Action::ModelCall { .. } => brokered(self.ctx.brokers.gateway),
            Action::NetworkRequest { .. } => brokered(matches!(
                self.ctx.posture.egress_control,
                EgressControl::Enforced | EgressControl::Cooperative
            )),
            Action::PackageChange { .. } | Action::SystemChange { .. } => {
                brokered(self.ctx.brokers.privileged_executor)
            }
            Action::ExternalCall { .. } => brokered(true),
        })
    }

    /// T02 §4.10 rows 1 and 3–9 for a change ([`change_rows`]), into
    /// `out`: the confirmation it needs, or `None` for row 3, which
    /// overrides the taint floor and the mode too. Row 1 denies here as
    /// well as at the risk floor (step 3).
    fn ring_table(
        &self,
        c: &andromeda_core::ChangeClassification,
        out: &mut Outcome<'_>,
    ) -> Option<ConfirmationPolicy> {
        // A change without the store's facts was denied above
        // (`classification_mismatch`); what it removes is then unknown.
        let removes_default_route = self
            .ctx
            .change
            .map_or(RouteRemoval::Unknown, |f| f.removes_default_route);
        let rows = change_rows(
            c,
            removes_default_route,
            self.ctx.principal,
            self.ctx.posture.principal_separation,
            self.ctx.taint.is_tainted(),
        );
        let need = match rows.rule {
            ChangeRule::Deny => {
                for (code, message) in rows.reasons {
                    out.hit(code, message);
                }
                return Some(ConfirmationPolicy::Always);
            }
            ChangeRule::Allow => {
                // What row 3 overrides no longer explains the decision.
                out.reasons.retain(|(c, _)| {
                    !matches!(c, ReasonCode::ModeAskMutating | ReasonCode::TaintedSession)
                });
                None
            }
            ChangeRule::Confirm(policy) => Some(policy),
        };
        for (code, message) in rows.reasons {
            out.note(code, message);
        }
        need
    }

    #[allow(clippy::too_many_lines)] // one function per T02 §4.7 step block reads worse
    fn action(&self, action: &Action, planned: &mut Planned) -> Outcome<'a> {
        self.steps(action, planned).finish()
    }

    #[allow(clippy::too_many_lines)] // one function per T02 §4.7 step block reads worse
    fn steps(&self, request_action: &Action, planned: &mut Planned) -> Outcome<'a> {
        let mut out = Outcome::default();
        let class = class(request_action);
        let mut need = ConfirmationPolicy::Never;
        // An execution without write roots writes the workspace (§4.7 step 10):
        // that default is checked like any requested root. A harness network
        // request naming no port is evaluated on https's port throughout.
        let defaulted = with_default_write_root(request_action, &self.rules.paths.workspace)
            .or_else(|| with_default_port(request_action, self.ctx.principal));
        let action = defaulted.as_ref().unwrap_or(request_action);

        // 1. Invariants and policy paths.
        if let Err(e) = request_action.validate() {
            out.hit(ReasonCode::InvalidAction, e.to_string());
            return out;
        }
        let paths = touched(action);
        let mut normalized = Vec::with_capacity(paths.len());
        for (path, touch) in &paths {
            let Some(p) = self.policy_path(path) else {
                out.hit(
                    ReasonCode::InvalidAction,
                    format!("{} cannot be normalized", path.display()),
                );
                return out;
            };
            normalized.push((p, *touch));
        }

        // 2. Permission mode.
        let mutating = matches!(class, Class::Write | Class::Exec | Class::Change);
        match self.env.mode {
            PermissionMode::ReadOnly if mutating => {
                out.hit(ReasonCode::ModeReadOnly, "the session is read-only");
            }
            PermissionMode::AskMutating if mutating => {
                need = need.stricter(ConfirmationPolicy::OncePerSession);
                out.once.push(ConfirmOrigin::Rule(
                    crate::session_confirm::MODE_RULE.into(),
                ));
                out.note(
                    ReasonCode::ModeAskMutating,
                    "the session asks before changes",
                );
            }
            _ => {}
        }

        // 3. Risk floor.
        out.risk = request_action.minimum_risk();
        if out.risk.is_none() {
            out.hit(ReasonCode::Ring0Immutable, "Ring 0 cannot be changed");
        }

        // 4. Deny rules come before any grant.
        // Executions and untrusted parsing run in the executor, as the tool.
        let runner = if matches!(
            action,
            Action::Execute { .. } | Action::ParseUntrustedContent { .. }
        ) {
            Principal::Tool
        } else {
            self.ctx.principal
        };
        for (path, touch) in &normalized {
            if let Some(id) = self.deny_path_hit(path, *touch, runner) {
                out.hit(
                    ReasonCode::DenyRule,
                    format!("{} is protected by {id}", path.display()),
                );
            }
        }
        let mut human_only = false;
        // The port as sent, not the https default: a request naming none may
        // still reach a port a deny rule names, and that keeps it denied.
        if let Action::NetworkRequest { host, port } = request_action
            && let Some(id) = self.deny_host_hit(host, *port)
        {
            out.hit(ReasonCode::DenyRule, format!("{host} is denied by {id}"));
        }
        match action {
            Action::Execute { program, args, .. } => match self.exec_rule_hit(program, args) {
                Some((id, ExecEffect::Deny)) => {
                    out.hit(ReasonCode::DenyRule, format!("{program} is denied by {id}"));
                }
                Some((id, ExecEffect::Ask)) => {
                    need = ConfirmationPolicy::Always;
                    out.note(
                        ReasonCode::NeedsConfirmation,
                        format!("{program} asks by {id}"),
                    );
                }
                None => {}
            },
            Action::ExternalCall { operation, .. }
                if self
                    .rules
                    .human_only
                    .iter()
                    .any(|h| h.operations.contains(operation)) =>
            {
                human_only = true;
                out.hit(
                    ReasonCode::HumanOnly,
                    format!("{operation} is only done by a person"),
                );
            }
            _ => {}
        }

        // 5–6. Coverage of every unit, then budgets.
        let session_charge = charge_of(action);
        let personal = self.in_personal_mount(action);
        let resolve = |name: &str| self.ctx.resolve_program.and_then(|r| (r.0)(name));
        let egress_action = matches!(action, Action::NetworkRequest { .. })
            || matches!(
                action,
                Action::Execute {
                    network: NetworkNeed::Allowlist | NetworkNeed::Full,
                    ..
                }
            );
        let source_decides = egress_action
            && ((self.ctx.taint.is_tainted() && matches!(action, Action::NetworkRequest { .. }))
                || self.ctx.posture.egress_control != EgressControl::Enforced);
        if !matches!(action, Action::Reason) {
            for unit in action.coverage_units() {
                let (cands, expired) = self.candidates(&unit, personal);
                if cands.is_empty() {
                    if askable(action, human_only) && self.on_uncovered == OnUncovered::Ask {
                        if let Some(resource) = offered(&self.canonical_unit(&unit), &resolve) {
                            out.offered.push(resource);
                        }
                        out.hit(ReasonCode::GrantRequired, "no grant covers this action");
                    } else if expired {
                        out.hit(ReasonCode::GrantExpired, "every covering grant has expired");
                    } else {
                        out.hit(ReasonCode::NoGrant, "no grant covers this action");
                    }
                    continue;
                }
                let live: Vec<_> = cands
                    .into_iter()
                    .filter(|g| {
                        let used = self
                            .ctx
                            .grant_usage
                            .get(&g.id)
                            .cloned()
                            .unwrap_or_default()
                            .saturating_add(planned.grants.get(&g.id).unwrap_or(&Usage::default()));
                        g.budget
                            .as_ref()
                            .is_none_or(|b| relevant(action, b).exhausted_by(&used).is_none())
                    })
                    .collect();
                // Where a grant's source decides (the taint floor of a network
                // request, egress the kernel does not enforce), a generation
                // grant comes first: one more grant from a person never makes
                // the call stricter (P3, T02 §9 item 15).
                let source =
                    |g: &Grant| u8::from(!matches!(g.source, GrantSource::Generation { .. }));
                let Some(chosen) = live.into_iter().min_by(|a, b| {
                    let (first, then) = if source_decides {
                        (
                            source(a).cmp(&source(b)),
                            rank(a.confirmation).cmp(&rank(b.confirmation)),
                        )
                    } else {
                        (
                            rank(a.confirmation).cmp(&rank(b.confirmation)),
                            source(a).cmp(&source(b)),
                        )
                    };
                    first
                        .then(then)
                        .then(a.issued_at.cmp(&b.issued_at))
                        .then(a.id.to_string().cmp(&b.id.to_string()))
                }) else {
                    out.hit(
                        ReasonCode::BudgetExhausted,
                        "every covering grant's budget is used up",
                    );
                    continue;
                };
                need = need.stricter(chosen.confirmation);
                if chosen.confirmation == ConfirmationPolicy::OncePerSession {
                    out.once.push(ConfirmOrigin::Grant(chosen.id));
                }
                out.chosen.push(chosen);
            }
            // A grant chosen for several units of one action is charged once.
            let mut seen = BTreeSet::new();
            out.chosen.retain(|g| seen.insert(g.id));
        }
        // Every action, `Reason` included, spends the session's uses.
        let used = self.ctx.session_usage.saturating_add(&planned.session);
        if let Some(dimension) = relevant(action, &self.env.budget).exhausted_by(&used) {
            out.hit(
                ReasonCode::BudgetExhausted,
                format!(
                    "the session's {} budget is used up",
                    dimension_name(dimension)
                ),
            );
        }
        planned.session = planned.session.saturating_add(&session_charge);
        for g in &out.chosen {
            let entry = planned.grants.entry(g.id).or_default();
            *entry = entry.saturating_add(&session_charge);
        }

        // 7. Isolation in this posture.
        if let (Some(risk), Some(provided)) = (out.risk, self.attestation(action))
            && !isolation_satisfied(risk.minimum_isolation(), &provided, self.ctx.posture)
        {
            out.hit(
                ReasonCode::PostureViolation,
                "the available isolation does not meet this risk level here",
            );
        }
        let egress = matches!(action, Action::NetworkRequest { .. })
            || matches!(
                action,
                Action::Execute {
                    network: NetworkNeed::Allowlist | NetworkNeed::Full,
                    ..
                }
            );
        // Without any egress control an execution's network cannot be held to
        // the allowlist at all: refuse rather than run it unconfined.
        if matches!(
            action,
            Action::Execute {
                network: NetworkNeed::Allowlist | NetworkNeed::Full,
                ..
            }
        ) && self.ctx.posture.egress_control == EgressControl::None
        {
            out.hit(
                ReasonCode::PostureViolation,
                "this posture has no egress control for an execution's network",
            );
        }
        // Under cooperative egress an execution's allowlist is built from every
        // network grant in the envelope (T06), so a person-issued one would be
        // reachable without its per-use confirmation through an execution.
        let person_network = || {
            self.env.grants.iter().any(|g| {
                matches!(g.resource, Resource::Network { .. })
                    && !matches!(g.source, GrantSource::Generation { .. })
            })
        };
        if egress
            && self.ctx.posture.egress_control != EgressControl::Enforced
            && (out
                .chosen
                .iter()
                .any(|g| !matches!(g.source, GrantSource::Generation { .. }))
                || (matches!(action, Action::Execute { .. }) && person_network()))
        {
            need = ConfirmationPolicy::Always;
            out.note(
                ReasonCode::EgressNotEnforced,
                "egress is not enforced by the kernel here",
            );
        }

        // 8. Taint, then the specific rules. The three-ring table (T02-10) refines changes.
        if self.ctx.taint.is_tainted() && taint_floor(action, &out.chosen) {
            need = ConfirmationPolicy::Always;
            out.note(
                ReasonCode::TaintedSession,
                "the session has read untrusted content",
            );
        }
        if let Action::HarnessChange {
            change,
            content_digest,
            classification,
        } = action
        {
            // The change is the one T08 stored, with T08's classification:
            // never what the request claims (T02 §4.10, §4.12). The risk,
            // grant coverage and taint floor above read the request's
            // classification, so a mismatch must deny.
            match self.ctx.change {
                Some(c)
                    if c.id == *change
                        && c.content_digest == content_digest.as_str()
                        && c.classification == classification =>
                {
                    if c.base_generation != self.ctx.generation {
                        out.hit(
                            ReasonCode::GenerationConflict,
                            "the change was proposed on another generation",
                        );
                    }
                }
                _ => out.hit(
                    ReasonCode::ClassificationMismatch,
                    "the change does not match the stored change and its classification",
                ),
            }
            // Row 3 overrides what came before; rows 4–9 only add to it.
            need = match self.ring_table(classification, &mut out) {
                Some(table) => need.stricter(table),
                None => ConfirmationPolicy::Never,
            };
        }
        let (confirm, rule, once_rules) = self.confirm_policy(action);
        need = need.stricter(confirm);
        out.once.extend(
            once_rules
                .into_iter()
                .map(|r| ConfirmOrigin::Rule(r.into())),
        );
        // A change is never confirmed once for the session (§4.10): whatever
        // asked once (the mode, the harness grant, a rule) asks every time.
        if matches!(action, Action::HarnessChange { .. })
            && need == ConfirmationPolicy::OncePerSession
        {
            need = ConfirmationPolicy::Always;
        }
        if let Some(rule) = rule
            && !matches!(action, Action::ModelCall { .. })
        {
            out.note(
                ReasonCode::NeedsConfirmation,
                format!("confirmation rule {rule}"),
            );
        }

        // 9. Confirmation. A model call never asks: every turn would stop (§4.11).
        if matches!(action, Action::ModelCall { .. }) && need != ConfirmationPolicy::Never {
            out.hit(
                ReasonCode::NoGrant,
                "a model call cannot ask, and its grant or a rule requires confirmation",
            );
        } else if need == ConfirmationPolicy::OncePerSession && {
            out.keys = self.keys(action, &out.once);
            !out.keys.is_empty() && out.keys.iter().all(|k| self.ctx.confirmed.contains(k))
        } {
            out.note(
                ReasonCode::ConfirmedThisSession,
                "confirmed earlier in this session",
            );
        } else if need != ConfirmationPolicy::Never {
            out.hit(
                ReasonCode::NeedsConfirmation,
                "this action needs a person's confirmation",
            );
        }
        // 9b. LISA's own connection (release item 56, ADR 0014): a harness
        // `NetworkRequest` is LISA fetching through its `harness-*` proxy
        // credential, which reaches only the generation's part of its list.
        // To any other host an approval could never let it connect (and a
        // session-wide one would quietly open the host to that session's
        // executions), so none is offered and nothing else lets it through:
        // refused, saying how to allow the host. Only an Ask the list makes
        // meaningful stays an Ask.
        if let Action::NetworkRequest { host, port } = action
            && self.ctx.principal == Principal::Harness
            && !out.deny
            && let Some(off) =
                crate::egress::lisa_off(self.rules, self.ctx.posture.kind, host, *port)
        {
            out.ask = false;
            out.offered.clear();
            out.once.clear();
            out.keys.clear();
            out.reasons
                .retain(|(code, _)| code.effect() == Effect::Deny);
            out.hit(ReasonCode::NoGrant, lisa_off_message(off, host));
        }
        if self.env.mode == PermissionMode::ReadOnly && out.ask && class != Class::Read {
            out.hit(
                ReasonCode::ModeReadOnly,
                "a read-only session cannot ask for this",
            );
        }
        out.need = Some(need);
        out
    }
}

/// T02 §4.7 `taint_floor`: what a tainted session must always confirm.
fn taint_floor(action: &Action, chosen: &[&Grant]) -> bool {
    match action {
        Action::HarnessChange {
            classification: c, ..
        } => {
            c.ring == andromeda_core::Ring::Ring1
                || c.executable
                || !c.adds_egress.is_empty()
                || !c.adds_secret_refs.is_empty()
                || !c.packages.is_empty()
        }
        Action::PackageChange { .. }
        | Action::SystemChange { .. }
        | Action::ExternalCall { .. } => true,
        Action::NetworkRequest { .. } => chosen
            .iter()
            .any(|g| !matches!(g.source, GrantSource::Generation { .. })),
        Action::Execute { network, .. } => *network == NetworkNeed::Full,
        _ => false,
    }
}

fn with_default_write_root(action: &Action, workspace: &Path) -> Option<Action> {
    match action {
        Action::Execute { write_roots, .. } if write_roots.is_empty() => {
            let mut action = action.clone();
            if let Action::Execute { write_roots, .. } = &mut action {
                write_roots.push(workspace.to_owned());
            }
            Some(action)
        }
        _ => None,
    }
}

/// A harness `NetworkRequest` that names no port, on https's port (#492
/// review). The gate fills a URL's scheme port (`default_port`), so a request
/// naming none is an https fetch: the normalisation the egress proxy and
/// `egress::lisa_reaches` use. Coverage, step 9b, the offered grant and the
/// confirm keys all see port 443, so approving such a request adds
/// `github.com:443`, never every port of the host. Two things keep the
/// request as sent: step 4's deny rules (a port-less request may still
/// reach a port a deny rule names) and the approval subject (its digest
/// binds the request).
fn with_default_port(action: &Action, principal: Principal) -> Option<Action> {
    match action {
        Action::NetworkRequest { host, port: None } if principal == Principal::Harness => {
            Some(Action::NetworkRequest {
                host: host.clone(),
                port: andromeda_core::default_port("https"),
            })
        }
        _ => None,
    }
}

/// Order of confirmation strictness for choosing among grants; no security meaning.
const fn rank(policy: ConfirmationPolicy) -> u8 {
    match policy {
        ConfirmationPolicy::Never => 0,
        ConfirmationPolicy::OncePerSession => 1,
        ConfirmationPolicy::Always => 2,
    }
}

fn dimension_name(dimension: andromeda_core::BudgetDimension) -> String {
    serde_json::to_value(dimension)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// ASCII lower case without one trailing dot; IP literals in canonical form.
/// The first `deny_host` rule (Ring 0 or Ring 1) that `host` hits on
/// `port`. A request without an explicit port may reach a listed port.
pub(crate) fn deny_host_hit<'r>(
    rules: &'r Compiled,
    host: &str,
    port: Option<u16>,
) -> Option<&'r str> {
    let host = normalize_host(host);
    let ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    rules.deny_host.iter().find_map(|rule| {
        let port_hit = rule
            .ports
            .as_ref()
            .is_none_or(|ports| port.is_none_or(|p| ports.contains(&p)));
        let host_hit = rule.hosts.iter().any(|h| {
            let listed = normalize_host(h);
            if crate::hosts::host_is_or_is_subdomain_of(&host, &listed) {
                return true;
            }
            let Some(ip) = ip else { return false };
            match listed.parse::<IpAddr>().map(|l| l.to_canonical()) {
                // Every spelling of the same address, and the whole
                // loopback range plus the unspecified address for a
                // listed loopback address (they all reach local listeners).
                Ok(l) => l == ip || (l.is_loopback() && (ip.is_loopback() || ip.is_unspecified())),
                Err(_) => listed == "localhost" && (ip.is_loopback() || ip.is_unspecified()),
            }
        });
        (port_hit && host_hit).then_some(rule.id.as_str())
    })
}

pub(crate) fn normalize_host(host: &str) -> String {
    let bare = host.strip_suffix('.').unwrap_or(host);
    match bare.parse::<IpAddr>() {
        Ok(ip) => ip.to_canonical().to_string(),
        Err(_) => bare.to_ascii_lowercase(),
    }
}

/// Program names compare like the file system that holds them.
fn same_name(a: &str, b: &str) -> bool {
    if cfg!(target_os = "macos") {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn min_opt<T: Ord + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, None) => a,
        (None, b) => b,
    }
}

fn remaining(cap: Option<u64>, used: u64) -> Option<u64> {
    cap.map(|c| c.saturating_sub(used))
}

impl Evaluator<'_> {
    fn constraints(
        &self,
        action: &Action,
        chosen: &[&Grant],
        approved: bool,
    ) -> Option<ExecConstraints> {
        let Action::Execute {
            network,
            write_roots,
            limits,
            ..
        } = action
        else {
            return None;
        };
        let ceiling = &self.rules.ceiling;
        let max = self.rules.exec.as_ref().map_or(&ceiling.exec, |e| &e.max);
        let session = &self.env.budget;
        let used = self.ctx.session_usage;
        let to_u32 = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
        let wall = remaining(session.wall_seconds, used.wall_seconds).map(to_u32);
        let cpu = remaining(session.cpu_seconds, used.cpu_seconds).map(to_u32);
        let granted = chosen
            .iter()
            .find_map(|g| match &g.resource {
                Resource::Exec { network, .. } => Some(*network),
                _ => None,
            })
            // Approved once without an exec grant: the person saw the requested network.
            .unwrap_or(if approved {
                *network
            } else {
                NetworkNeed::None
            });
        let posture_cap = match self.ctx.posture.kind {
            PostureKind::Disposable => ceiling.exec_max_network.disposable,
            PostureKind::Personal => ceiling.exec_max_network.personal,
        };
        Some(ExecConstraints {
            profile: self
                .ctx
                .tool_profile
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .or_else(|| self.rules.exec.as_ref().map(|e| e.default_profile.clone()))
                .unwrap_or_else(|| DEFAULT_PROFILE.to_owned()),
            limits: ExecLimits {
                wall_seconds: min_opt(Some(limits.wall_seconds), wall)
                    .unwrap_or(limits.wall_seconds)
                    .min(max.wall_seconds)
                    .min(ceiling.exec.wall_seconds),
                cpu_seconds: min_opt(limits.cpu_seconds, cpu),
                memory_bytes: Some(
                    limits
                        .memory_bytes
                        .unwrap_or(max.memory_bytes)
                        .min(max.memory_bytes)
                        .min(ceiling.exec.memory_bytes),
                ),
                max_processes: Some(
                    limits
                        .max_processes
                        .unwrap_or(max.max_processes)
                        .min(max.max_processes)
                        .min(ceiling.exec.max_processes),
                ),
                output_bytes: limits
                    .output_bytes
                    .min(max.output_bytes)
                    .min(ceiling.exec.output_bytes),
            },
            network: network.narrower(granted).narrower(posture_cap),
            write_roots: if write_roots.is_empty() {
                vec![self.rules.paths.workspace.clone()]
            } else {
                write_roots.clone()
            },
        })
    }
}

/// Step 0: structure and envelope. A hit denies the whole call unrated.
fn precheck(envelope: &Envelope, request: &CallRequest, ctx: &EvalContext<'_>) -> Option<Verdict> {
    let now = ctx.now;
    // 0. Structure and envelope.
    if ctx.stopped {
        return Some(Verdict::unrated(
            ReasonCode::Stopped,
            "the system is in emergency stop",
        ));
    }
    if envelope.issued_to != ctx.principal {
        return Some(Verdict::unrated(
            ReasonCode::PrincipalMismatch,
            "the envelope was not issued to this caller",
        ));
    }
    if !(envelope.issued_at <= now && now < envelope.expires_at) {
        return Some(Verdict::unrated(
            ReasonCode::EnvelopeExpired,
            "the envelope is not valid now",
        ));
    }
    if envelope.generation != ctx.generation
        || ctx.posture.digest().ok().as_deref() != Some(envelope.posture_digest.as_str())
    {
        return Some(Verdict::unrated(
            ReasonCode::EnvelopeStale,
            "the envelope predates the current generation or posture",
        ));
    }
    if !(1..=16).contains(&request.actions.len())
        || request
            .actions
            .iter()
            .filter(|a| matches!(a, Action::Execute { .. }))
            .count()
            > 1
    {
        return Some(Verdict::unrated(
            ReasonCode::UnsupportedCallShape,
            "a call needs 1 to 16 actions and at most one execute",
        ));
    }
    None
}

/// Decide one call. Total: never panics and never returns an error.
#[must_use]
pub fn evaluate(
    rules: &RuleSet,
    envelope: &Envelope,
    request: &CallRequest,
    ctx: &EvalContext<'_>,
) -> Verdict {
    if let Some(denied) = precheck(envelope, request, ctx) {
        return denied;
    }
    let compiled = rules.compiled();
    let origin = origin_kind(&envelope.origin);
    // Subagents have no template; without the parent's they fail closed.
    let on_uncovered = compiled
        .template
        .iter()
        .find(|t| t.origin == origin && t.posture == ctx.posture.kind)
        .map_or(OnUncovered::Deny, |t| t.on_uncovered);
    let personal = ctx
        .posture
        .personal_mounts
        .iter()
        .filter_map(|m| compiled.paths.policy_path(m).ok())
        .collect();
    let ev = Evaluator {
        rules: compiled,
        env: envelope,
        ctx,
        on_uncovered,
        personal,
    };

    let mut planned = Planned::default();
    let outcomes: Vec<_> = request
        .actions
        .iter()
        .map(|a| ev.action(a, &mut planned))
        .collect();

    compose(&ev, envelope, request, &outcomes)
}

/// Step 10: combine the per-action outcomes.
fn compose(
    ev: &Evaluator<'_>,
    envelope: &Envelope,
    request: &CallRequest,
    outcomes: &[Outcome<'_>],
) -> Verdict {
    let ctx = ev.ctx;
    let effect = if outcomes.iter().any(|o| o.deny) {
        Effect::Deny
    } else if outcomes.iter().any(|o| o.ask) {
        Effect::Ask
    } else {
        Effect::Allow
    };
    let risk = if outcomes.iter().any(|o| o.unrated) {
        None
    } else {
        outcomes.iter().filter_map(|o| o.risk).max()
    };
    let mut reasons: Vec<Reason> = Vec::new();
    for (code, message) in outcomes.iter().flat_map(|o| &o.reasons) {
        let keep = code.effect() == effect
            // A denial also lists what would have needed asking.
            || (effect == Effect::Deny && code.effect() == Effect::Ask);
        if keep
            && !reasons
                .iter()
                .any(|r| r.code == code.as_str() && r.message == *message)
        {
            reasons.push(code.reason(message.clone()));
        }
    }
    let mut verdict = Verdict {
        effect,
        risk,
        reasons,
        constraints: None,
        approval: None,
        charges: vec![],
        newly_confirmed: vec![],
        confirms: vec![],
    };
    match effect {
        Effect::Deny => {}
        Effect::Ask => {
            let mut codes: Vec<String> = verdict.reasons.iter().map(|r| r.code.clone()).collect();
            codes.sort();
            codes.dedup();
            let subject = ApprovalSubject {
                session: envelope.session,
                envelope: envelope.id,
                call: request.call,
                tool: request.tool.clone(),
                actions: request.actions.clone(),
                input_digest: request.input_digest.clone(),
                generation: ctx.generation,
                posture_digest: envelope.posture_digest.clone(),
                // The stored content's digest (T08), never the request's claim.
                change_digest: ctx.change.map(|c| c.content_digest.to_owned()),
                offered_grants: outcomes.iter().flat_map(|o| o.offered.clone()).collect(),
                tainted: ctx.taint.is_tainted(),
                reason_codes: codes,
            };
            let digest = approval_digest(&subject);
            // Step 10: an approval only ever turns this Ask into an Allow, and only
            // for exactly what was approved: the same digest, recomputed now.
            match ctx.approval {
                Some(a) if a.digest == digest => match a.status {
                    ApprovalStatus::Approved => {
                        verdict.effect = Effect::Allow;
                        verdict.reasons =
                            vec![ReasonCode::Approved.reason(format!("approved as {}", a.id))];
                        allow(ev, request, outcomes, true, &mut verdict);
                        return verdict;
                    }
                    ApprovalStatus::Denied => {
                        return deny_by(
                            verdict,
                            ReasonCode::ApprovalDenied,
                            "a person denied this call",
                        );
                    }
                    ApprovalStatus::Expired
                    | ApprovalStatus::Cancelled
                    | ApprovalStatus::Consumed => {
                        return deny_by(
                            verdict,
                            ReasonCode::ApprovalExpired,
                            "the approval expired, was cancelled or was already used",
                        );
                    }
                    ApprovalStatus::Pending => verdict
                        .reasons
                        .push(ReasonCode::ApprovalPending.reason("waiting for a person to decide")),
                },
                Some(_) => verdict.reasons.push(
                    ReasonCode::ApprovalStale.reason("the call changed since it was approved"),
                ),
                None => {}
            }
            verdict.approval = Some((subject, digest));
            verdict.confirms = session_keys(outcomes);
        }
        Effect::Allow => allow(ev, request, outcomes, false, &mut verdict),
    }
    verdict
}

fn deny_by(mut verdict: Verdict, code: ReasonCode, message: &str) -> Verdict {
    verdict.effect = Effect::Deny;
    verdict.reasons = vec![code.reason(message)];
    verdict
}

/// Charges, constraints and, after an approval, the grants now confirmed for this session.
fn allow(
    ev: &Evaluator<'_>,
    request: &CallRequest,
    outcomes: &[Outcome<'_>],
    approved: bool,
    verdict: &mut Verdict,
) {
    if approved {
        verdict.newly_confirmed = session_keys(outcomes);
    }
    for (action, outcome) in request.actions.iter().zip(outcomes) {
        let usage = charge_of(action);
        verdict.charges.push(Charge {
            grant: None,
            usage: usage.clone(),
        });
        for g in &outcome.chosen {
            verdict.charges.push(Charge {
                grant: Some(g.id),
                usage: usage.clone(),
            });
        }
        if verdict.constraints.is_none() {
            verdict.constraints = ev.constraints(action, &outcome.chosen, approved);
        }
    }
}

/// Every key the call's `once_per_session` needs name (deduplicated).
fn session_keys(outcomes: &[Outcome<'_>]) -> Vec<ConfirmKey> {
    let mut keys: Vec<ConfirmKey> = outcomes
        .iter()
        .filter(|o| o.need == Some(ConfirmationPolicy::OncePerSession))
        .flat_map(|o| o.keys.clone())
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// Fixed call ID of the model-call fast path. Model calls never ask, so the
/// verdict does not depend on the call ID, tool or input digest.
const MODEL_CALL_ID: &str = "00000000-0000-4000-8000-000000000000";

/// The gateway's hot path for one model request (T02 §4.11, T05).
///
/// Identical to [`evaluate`] on a call with this single `model_call` action;
/// a test compares the two over a grid of inputs.
///
/// # Panics
/// Never: the fixed call ID is a valid UUID v4, which a test checks.
#[must_use]
pub fn evaluate_model_call(
    rules: &RuleSet,
    envelope: &Envelope,
    provider: &ProviderId,
    model: &str,
    ctx: &EvalContext<'_>,
) -> Verdict {
    let request = CallRequest {
        call: MODEL_CALL_ID.parse().expect("a valid fixed call ID"),
        tool: "model".to_owned(),
        actions: vec![Action::ModelCall {
            provider: provider.clone(),
            model: model.to_owned(),
            purpose: ModelPurpose::Other,
        }],
        summary: String::new(),
        input_digest: "0".repeat(64),
    };
    evaluate(rules, envelope, &request, ctx)
}

/// What T02 §4.10 rows 1 and 3–9 say about one change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeRows {
    pub rule: ChangeRule,
    /// Why, in row order.
    pub reasons: Vec<(ReasonCode, String)>,
}

/// [`ChangeRows::rule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeRule {
    /// Row 1: a Ring 0 change, whoever proposes it (`ring0_immutable`).
    Deny,
    /// Row 3: the operator's own proposal under full principal separation,
    /// which overrides the taint floor and the mode as well.
    Allow,
    /// Rows 4–9: the confirmation the change needs. Every ask is `always`:
    /// a change is never confirmed once for a session.
    Confirm(ConfirmationPolicy),
}

/// T02 §4.10 rows 1 and 3–9 for a change proposed by `principal` (row 2,
/// grant coverage, belongs to `evaluate`'s coverage check), with what V5
/// found about the base's default route (row 8 asks unless it is
/// [`RouteRemoval::No`]). Row 1 comes
/// first, so nothing this returns allows a Ring 0 change (#277 review:
/// row 3 used to come first, and only `evaluate`'s risk floor denied the
/// operator's Ring 0 change). `evaluate` uses it for every
/// `HarnessChange`; T08 uses it for a change no session proposes (the
/// operator's, or the kernel's own drift revert, judged as tainted).
#[must_use]
pub fn change_rows(
    c: &andromeda_core::ChangeClassification,
    removes_default_route: RouteRemoval,
    principal: Principal,
    separation: andromeda_core::PrincipalSeparation,
    tainted: bool,
) -> ChangeRows {
    use andromeda_core::{ChangeDirection, PrincipalSeparation, Ring};
    let mut reasons = Vec::new();
    let mut note = |code: ReasonCode, message: &str| {
        if !reasons
            .iter()
            .any(|(c, _): &(ReasonCode, String)| *c == code)
        {
            reasons.push((code, message.to_owned()));
        }
    };
    let ring1 = match c.ring {
        // Row 1, before row 3: not even the operator.
        Ring::Ring0 => {
            note(ReasonCode::Ring0Immutable, "Ring 0 cannot be changed");
            return ChangeRows {
                rule: ChangeRule::Deny,
                reasons,
            };
        }
        Ring::Ring1 => true,
        Ring::Ring2 => false,
    };
    // Row 3: the operator's own proposal, when principals are separate.
    if principal == Principal::Operator && separation == PrincipalSeparation::Full {
        note(ReasonCode::OperatorProposed, "proposed by the operator");
        return ChangeRows {
            rule: ChangeRule::Allow,
            reasons,
        };
    }
    let tainted_note = "the session has read untrusted content";
    let confirmation = if ring1 && tainted {
        // Row 4: a tainted session's Ring 1 change, whatever its direction.
        note(ReasonCode::TaintedSession, tainted_note);
        ConfirmationPolicy::Always
    } else if ring1 && c.direction == ChangeDirection::Loosen {
        // Row 5.
        note(ReasonCode::Ring1Loosen, "the change loosens Ring 1 rules");
        ConfirmationPolicy::Always
    } else if c.executable {
        // Row 7. Row 6 (tighten or neutral) only for a change that carries
        // none of rows 7–8's content: a "tightening" Ring 1 change with
        // executable content, new egress, secret references or packages
        // asks as Ring 2 would (G-S3).
        note(
            ReasonCode::ExecutableContent,
            "the change adds executable content",
        );
        if tainted {
            note(ReasonCode::TaintedSession, tainted_note);
        }
        ConfirmationPolicy::Always
    } else {
        // Row 8; rows 6 and 9: everything else is allowed.
        let mut ask = false;
        for (on, code, what) in [
            (
                !c.adds_egress.is_empty(),
                ReasonCode::AddsEgress,
                "the change adds egress hosts",
            ),
            (
                !c.adds_secret_refs.is_empty(),
                ReasonCode::AddsSecretRef,
                "the change adds secret references",
            ),
            (
                !c.packages.is_empty(),
                ReasonCode::AddsPackage,
                "the change adds packages",
            ),
            (
                removes_default_route == RouteRemoval::Yes,
                ReasonCode::RemovesDefaultRoute,
                "the change removes the default (chat) model route",
            ),
            (
                removes_default_route == RouteRemoval::Unknown,
                ReasonCode::RemovesDefaultRoute,
                "the change may remove the default (chat) model route: it could not be told",
            ),
        ] {
            if on {
                ask = true;
                note(code, what);
            }
        }
        if ask {
            ConfirmationPolicy::Always
        } else {
            ConfirmationPolicy::Never
        }
    };
    ChangeRows {
        rule: ChangeRule::Confirm(confirmation),
        reasons,
    }
}
