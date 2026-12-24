//! T03-7 (first part): the session service's create, get, taint and close,
//! with subagent budget allocations (Q14 (b)) over a real volume, writer,
//! audit log and ledger, and an issuer over T02 `envelope_spec`.
#![cfg(unix)]
#![allow(clippy::needless_pass_by_value)] // JSON fixtures read better by value

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::{
    Budget, CapabilityId, Envelope, EnvelopeId, Grant, InstallLayout, Keyring, Paths, PathsConfig,
    Posture, Principal, SessionId, SessionOrigin, SigningKey, TaintKind, Usage, sign, verify,
};
use andromeda_policy::{
    ApprovalFacts, ApprovalStatus, BrokerFacts, EnvelopeRequest, ParentFacts, PathVars, RuleSet,
    RuleSource, TemplateError, envelope_spec,
};
use andromeda_runtime::audit::AUDIT_LOG;
use andromeda_runtime::sessions::{
    ApprovalPort, ApprovalRequest, CloseReason, ContextSnapshot, CreateSession, EnvelopeIssuer,
    GrantLending, IssueError, IssueRequest, Issued, KernelContext, NoSecrets, Ports, Requested,
    SecretScan, SessionConfig, SessionDirs, SessionError, SessionService, SessionView, TaintAck,
    TaintInput, log_id,
};
use andromeda_runtime::usage::LEDGER_LOG;
use andromeda_runtime::{
    AllocatedFrom, Allocation, AuditEvent, AuditLog, AuditSettings, Durability, LogId, Reservation,
    Source, UsageStore, Writer, WriterConfig, open_audit, open_ledger,
};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::json;

const POLICY: &str = "../andromeda-policy/builtin";

fn now() -> DateTime<Utc> {
    "2026-12-03T01:00:00Z".parse().unwrap()
}

fn rules() -> RuleSet {
    rules_without(None)
}

/// The factory rules, less the envelope template for `(origin, posture)`.
fn rules_without(template: Option<(&str, &str)>) -> RuleSet {
    rules_edited(|name, text| {
        let Some((origin, posture)) = template else {
            return text;
        };
        let blocks: Vec<&str> = text.split("\n[[template]]").collect();
        let kept: Vec<&str> = blocks
            .iter()
            .filter(|b| {
                !(b.contains(&format!("origin = \"{origin}\""))
                    && b.contains(&format!("posture = \"{posture}\"")))
            })
            .copied()
            .collect();
        if name == "40-templates.toml" {
            assert_eq!(kept.len() + 1, blocks.len(), "one template dropped");
        }
        kept.join("\n[[template]]")
    })
}

/// The factory rules, each file's text passed through `edit(name, text)`:
/// what a new generation changes.
fn rules_edited(edit: impl Fn(&str, String) -> String) -> RuleSet {
    let vars = PathVars {
        andromeda_home: "/vol".into(),
        workspace: "/workspace".into(),
        lisa_home: "/vol/lisa".into(),
        aliases: vec![],
    };
    let read = |name: &str| std::fs::read_to_string(Path::new(POLICY).join(name)).unwrap();
    let texts: Vec<(String, String)> = [
        "10-egress.toml",
        "20-packages.toml",
        "30-exec.toml",
        "40-templates.toml",
        "50-confirm.toml",
    ]
    .iter()
    .map(|n| ((*n).to_owned(), edit(n, read(&format!("defaults/{n}")))))
    .collect();
    let builtin = read("builtin.toml");
    let sources: Vec<RuleSource<'_>> = texts
        .iter()
        .map(|(name, text)| RuleSource { name, text })
        .collect();
    RuleSet::compile(
        RuleSource {
            name: "builtin",
            text: &builtin,
        },
        &sources,
        &vars,
    )
    .unwrap()
}

/// The interactive template under a disposable posture, edited by `f`
/// (the first template in `40-templates.toml`).
fn interactive_disposable(f: impl Fn(&str) -> String) -> RuleSet {
    rules_edited(|name, text| {
        if name != "40-templates.toml" {
            return text;
        }
        let mut blocks: Vec<String> = text.split("\n[[template]]").map(str::to_owned).collect();
        let at = blocks
            .iter()
            .position(|b| {
                b.contains(r#"origin = "interactive""#) && b.contains(r#"posture = "disposable""#)
            })
            .unwrap();
        let edited = f(&blocks[at]);
        assert_ne!(edited, blocks[at], "the edit changes the template");
        blocks[at] = edited;
        blocks.join("\n[[template]]")
    })
}

fn posture(kind: &str) -> Posture {
    serde_json::from_value(json!({"kind":kind,"boundary":"vm","principal_separation":"full",
      "egress_control":"enforced","sandbox_backend":"linux","sandbox_features":[],"personal_mounts":[],
      "cpu_limit_millis":null,"memory_limit_bytes":null,"degraded":[],"determined_at":now()}))
    .unwrap()
}

/// The kernel's context; T04 swaps the snapshot (here: a generation
/// activated, the posture changed, the emergency stop).
struct Context(Mutex<Arc<ContextSnapshot>>);

impl KernelContext for Context {
    fn snapshot(&self) -> Arc<ContextSnapshot> {
        Arc::clone(&self.0.lock().unwrap())
    }
}

impl Context {
    /// T04 swaps the snapshot: a generation activated, the posture changed.
    fn change(&self, f: impl FnOnce(&mut ContextSnapshot)) {
        let mut current = self.0.lock().unwrap();
        let mut next = (**current).clone();
        f(&mut next);
        *current = Arc::new(next);
    }

    fn set_stopped(&self, stopped: bool) {
        let mut snap = self.0.lock().unwrap();
        let mut next = ContextSnapshot::clone(&snap);
        next.stopped = stopped;
        *snap = Arc::new(next);
    }
}

fn context(kind: &str) -> Arc<Context> {
    let posture = posture(kind);
    let attestation: andromeda_core::IsolationAttestation = serde_json::from_value(
        json!({"level":"sandbox","features":[],"boundary":"vm","backend":"linux-landlock"}),
    )
    .unwrap();
    Arc::new(Context(Mutex::new(Arc::new(ContextSnapshot {
        rules: Arc::new(rules()),
        generation: andromeda_core::GenerationId::new(1).unwrap(),
        posture_digest: posture.digest().unwrap(),
        posture: Arc::new(posture),
        executor: Arc::new(attestation.clone()),
        harness: Arc::new(attestation),
        brokers: BrokerFacts {
            gateway: true,
            privileged_executor: false,
        },
        stopped: false,
        model_routes: Arc::new(vec![("local".parse().unwrap(), vec!["small".into()])]),
    }))))
}

/// T04's issuer in miniature: T02 `envelope_spec`, issuer IDs, signatures.
struct Issuer {
    key: SigningKey,
    ring: Keyring,
    /// `sign_grants` fails (a signing failure).
    fail_sign: std::sync::atomic::AtomicBool,
    /// A re-issue is refused (`NoTemplate`).
    refuse_reissue: std::sync::atomic::AtomicBool,
    /// A faulty issuer: `not_after` is ignored, so a re-issue gets the
    /// template's whole lifetime from now.
    ignore_not_after: std::sync::atomic::AtomicBool,
    /// A faulty issuer: `requested_mode` is ignored, so a re-issue gets the
    /// template's mode.
    ignore_requested_mode: std::sync::atomic::AtomicBool,
    /// A resource each new root session also gets from the operator (a
    /// grant a re-issue carries as signed, T03 §4.9.3).
    operator: Option<serde_json::Value>,
}

impl Issuer {
    fn new(seed: u8) -> Arc<Self> {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let mut ring = Keyring::new();
        ring.insert(key.verifying_key());
        Arc::new(Self {
            key,
            ring,
            fail_sign: std::sync::atomic::AtomicBool::new(false),
            refuse_reissue: std::sync::atomic::AtomicBool::new(false),
            ignore_not_after: std::sync::atomic::AtomicBool::new(false),
            ignore_requested_mode: std::sync::atomic::AtomicBool::new(false),
            operator: None,
        })
    }

    fn with_operator_grant(seed: u8, resource: serde_json::Value) -> Arc<Self> {
        let mut issuer = Arc::into_inner(Self::new(seed)).unwrap();
        issuer.operator = Some(resource);
        Arc::new(issuer)
    }
}

impl EnvelopeIssuer for Issuer {
    fn issue(&self, req: &IssueRequest<'_>) -> Result<Issued, IssueError> {
        if req.replaces.is_some()
            && self
                .refuse_reissue
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(IssueError::NoTemplate);
        }
        let unlimited = Budget::default();
        let parent = req.parent.map(|p| ParentFacts {
            envelope: p.envelope,
            usage: p.usage,
            grant_usage: p.grant_usage,
            template_budget: &unlimited,
            generation: req.ctx.generation,
            depth: p.depth,
        });
        let spec = envelope_spec(
            &req.ctx.rules,
            &EnvelopeRequest {
                origin: req.origin,
                requested_mode: req.requested_mode.filter(|_| {
                    !self
                        .ignore_requested_mode
                        .load(std::sync::atomic::Ordering::SeqCst)
                }),
                posture: &req.ctx.posture,
                parent,
                model_routes: &req.ctx.model_routes,
                tools: &[],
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
        let placeholder = json!({"key_id":"pending","sig":"00".repeat(64)});
        let mut lendings = Vec::new();
        let mut grants: Vec<Grant> = spec
            .grants
            .iter()
            .map(|g| {
                let mut grant: Grant = serde_json::from_value(json!({
                    "id": g.continues.unwrap_or_else(CapabilityId::new), "resource": g.resource, "issued_to": "harness",
                    "session": req.session, "issued_at": req.now, "expires_at": null,
                    "confirmation": g.confirmation, "budget": g.budget,
                    "source": {"from":"generation","generation":req.ctx.generation},
                    "signature": placeholder}))
                .unwrap();
                grant.signature = sign(&self.key, &grant).unwrap();
                if let Some(a) = &g.allocated_from {
                    lendings.push(GrantLending {
                        child: grant.id,
                        parent: a.parent,
                        usage: a.usage.clone(),
                    });
                }
                grant
            })
            .collect();
        grants.extend(req.carry_grants.iter().cloned());
        if let Some(resource) = self
            .operator
            .as_ref()
            .filter(|_| req.replaces.is_none() && req.parent.is_none())
        {
            let mut grant: Grant = serde_json::from_value(json!({
                "id": CapabilityId::new(), "resource": resource, "issued_to": "harness",
                "session": req.session, "issued_at": req.now, "expires_at": null,
                "confirmation": "never", "budget": null, "source": {"from":"operator"},
                "signature": placeholder}))
            .unwrap();
            grant.signature = sign(&self.key, &grant).unwrap();
            grants.push(grant);
        }
        let expires_at = req
            .not_after
            .filter(|_| {
                !self
                    .ignore_not_after
                    .load(std::sync::atomic::Ordering::SeqCst)
            })
            .map_or(spec.expires_at, |n| spec.expires_at.min(n));
        let mut envelope: Envelope = serde_json::from_value(json!({
            "id": EnvelopeId::new(), "session": req.session, "issued_to": "harness",
            "generation": req.ctx.generation, "mode": spec.mode, "origin": req.origin,
            "grants": grants, "budget": spec.budget, "posture_digest": req.ctx.posture_digest,
            "issued_at": req.now, "expires_at": expires_at, "signature": placeholder}))
        .unwrap();
        envelope.signature = sign(&self.key, &envelope).unwrap();
        Ok(Issued {
            envelope,
            allocation: spec.allocation,
            lendings,
        })
    }

    fn sign_grants(
        &self,
        session: SessionId,
        approval: andromeda_core::ApprovalId,
        resources: &[andromeda_core::Resource],
        now: DateTime<Utc>,
    ) -> Result<Vec<Grant>, IssueError> {
        if self.fail_sign.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(IssueError::Other("the key is unavailable".into()));
        }
        Ok(resources
            .iter()
            .map(|r| {
                let mut g: Grant = serde_json::from_value(json!({
                    "id": CapabilityId::new(), "resource": r, "issued_to": "harness",
                    "session": session, "issued_at": now, "expires_at": null,
                    "confirmation": "never", "budget": null,
                    "source": {"from": "approval", "approval": approval},
                    "signature": {"key_id":"pending","sig":"00".repeat(64)}}))
                .unwrap();
                g.signature = sign(&self.key, &g).unwrap();
                g
            })
            .collect())
    }

    fn verify_envelope(&self, env: &Envelope) -> bool {
        verify(&self.ring, env, &env.signature).is_verified()
            && env
                .grants
                .iter()
                .all(|g| verify(&self.ring, g, &g.signature).is_verified())
    }
}

/// T04's approval broker in miniature: every request is pending until a
/// test decides it.
#[derive(Default)]
struct Approvals {
    asked: Mutex<Vec<(andromeda_core::ApprovalId, ApprovalRequest)>>,
    status: Mutex<BTreeMap<andromeda_core::ApprovalId, ApprovalStatus>>,
    consumed: Mutex<Vec<andromeda_core::ApprovalId>>,
    /// The broker cannot take new requests (storage): 503.
    refuse: std::sync::atomic::AtomicBool,
    /// The broker refuses to ask (F04 §3.4 cooldown): a Deny.
    cooldown: std::sync::atomic::AtomicBool,
    /// Sessions the service reported closed, in order.
    closed: Mutex<Vec<SessionId>>,
    /// Approved for the rest of the session (`scope = session`).
    session_scoped: Mutex<BTreeSet<andromeda_core::ApprovalId>>,
}

impl Approvals {
    fn decide(&self, id: andromeda_core::ApprovalId, status: ApprovalStatus) {
        self.status.lock().unwrap().insert(id, status);
    }

    fn asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

impl ApprovalPort for Approvals {
    fn session_closed(
        &self,
        session: SessionId,
    ) -> andromeda_runtime::sessions::PortFuture<'_, Result<(), String>> {
        self.closed.lock().unwrap().push(session);
        Box::pin(async { Ok(()) })
    }

    fn request(
        &self,
        req: ApprovalRequest,
    ) -> andromeda_runtime::sessions::PortFuture<'_, Result<Requested, String>> {
        Box::pin(async move {
            if self.refuse.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("the broker is down".into());
            }
            if self.cooldown.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(Requested::Refused {
                    code: andromeda_policy::ReasonCode::ApprovalDenied,
                    message: "denied a moment ago".into(),
                });
            }
            let id = andromeda_core::ApprovalId::new();
            self.asked.lock().unwrap().push((id, req));
            self.decide(id, ApprovalStatus::Pending);
            Ok(Requested::Asked(id))
        })
    }

    fn for_session(&self, id: andromeda_core::ApprovalId) -> bool {
        self.session_scoped.lock().unwrap().contains(&id)
    }

    fn view(&self, id: andromeda_core::ApprovalId) -> Option<ApprovalFacts> {
        let asked = self.asked.lock().unwrap();
        let (_, req) = asked.iter().find(|(a, _)| *a == id)?;
        Some(ApprovalFacts {
            id,
            digest: req.digest.clone(),
            status: self.status.lock().unwrap()[&id],
        })
    }

    fn consume(
        &self,
        id: andromeda_core::ApprovalId,
    ) -> andromeda_runtime::sessions::PortFuture<'_, Result<(), String>> {
        self.consumed.lock().unwrap().push(id);
        self.decide(id, ApprovalStatus::Consumed);
        Box::pin(async { Ok(()) })
    }
}

/// A running kernel over one volume; `stop` and `run` again restart it.
struct Kernel {
    svc: SessionService,
    ctx: Arc<Context>,
    audit: AuditLog,
    approvals: Arc<Approvals>,
    writer: Writer,
    usage: UsageStore,
    dirs: SessionDirs,
}

struct Volume {
    dir: tempfile::TempDir,
    paths: Paths,
    /// The posture's kind: `disposable` unless a test needs another.
    posture: &'static str,
    /// The free space the writer's probe needs to come back (0: any).
    probe_min_free: u64,
    /// `Batched` records wait up to a second for a sync, in groups of up
    /// to 4 096: for a test that writes tens of thousands of calls.
    lazy_sync: bool,
}

impl Volume {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let cfg = PathsConfig {
            home: Some(dir.path().join("home")),
            ..PathsConfig::default()
        };
        let paths = Paths::resolve(&InstallLayout::LinuxFhs, &cfg).unwrap();
        std::fs::create_dir_all(paths.open_sessions()).unwrap();
        std::fs::create_dir_all(paths.closed_sessions()).unwrap();
        Self {
            dir,
            paths,
            posture: "disposable",
            probe_min_free: 0,
            lazy_sync: false,
        }
    }

    fn audit_dir(&self) -> PathBuf {
        self.dir.path().join("audit")
    }

    fn ledger_dir(&self) -> PathBuf {
        self.dir.path().join("ledger")
    }

    async fn run(&self, issuer: Arc<Issuer>, cfg: SessionConfig) -> Kernel {
        self.run_with(issuer, cfg, Arc::new(NoSecrets)).await
    }

    async fn run_with(
        &self,
        issuer: Arc<Issuer>,
        cfg: SessionConfig,
        secrets: Arc<dyn SecretScan>,
    ) -> Kernel {
        let settings = AuditSettings::default();
        std::fs::create_dir_all(self.audit_dir()).unwrap();
        let audit = open_audit(&self.audit_dir(), &settings, now()).unwrap();
        let audit_tail = audit.log.head().seq;
        let (ledger_log, ledger) = open_ledger(&self.ledger_dir(), now()).unwrap().into_parts();
        let mut wcfg = WriterConfig::new(self.dir.path().to_owned());
        wcfg.probe_min_free_bytes = self.probe_min_free;
        wcfg.max_delay = Duration::from_millis(1);
        wcfg.probe_every = Duration::from_millis(20);
        if self.lazy_sync {
            wcfg.max_delay = Duration::from_secs(1);
            wcfg.max_records = 4096;
            wcfg.max_batch_bytes = 16 << 20;
        }
        let writer = Writer::start(
            wcfg,
            vec![
                (LogId::new(AUDIT_LOG), audit.log),
                (LogId::new(LEDGER_LOG), ledger_log),
            ],
        )
        .unwrap();
        let log = AuditLog::new(
            writer.clone(),
            &self.audit_dir(),
            settings,
            audit.active_first_seq,
            audit.active_opened_at,
        );
        let usage = UsageStore::new(writer.clone(), &self.ledger_dir(), ledger);
        usage.recover(now()).await.unwrap();
        let dirs = SessionDirs::new(&self.paths);
        let (index, _) = dirs.recover(audit_tail).unwrap();
        let approvals = Arc::new(Approvals::default());
        let ctx = context(self.posture);
        let audit = log.clone();
        let svc = SessionService::start(
            dirs.clone(),
            writer.clone(),
            log,
            usage.clone(),
            Ports {
                issuer,
                approvals: Arc::clone(&approvals) as Arc<dyn ApprovalPort>,
                ctx: Arc::clone(&ctx) as Arc<dyn KernelContext>,
                secrets,
            },
            cfg,
            index,
            now(),
        )
        .await
        .unwrap();
        Kernel {
            svc,
            ctx,
            audit,
            approvals,
            writer,
            usage,
            dirs,
        }
    }
}

impl Kernel {
    async fn stop(self) {
        self.writer.flush().await.unwrap();
        drop(self.svc);
        self.writer.shutdown().unwrap();
    }

    async fn create(&self, origin: SessionOrigin) -> Result<SessionId, SessionError> {
        self.create_by(Principal::Harness, origin).await
    }

    async fn create_by(
        &self,
        by: Principal,
        origin: SessionOrigin,
    ) -> Result<SessionId, SessionError> {
        let created = self
            .svc
            .create(
                by,
                CreateSession {
                    origin,
                    requested_mode: None,
                    client_ref: None,
                },
                now(),
            )
            .await?;
        assert!(created.new);
        Ok(full(&created.view).id)
    }

    /// `POST /v2/sessions` with a `client_ref`: the id and whether it is new.
    async fn create_ref(
        &self,
        origin: SessionOrigin,
        client_ref: &str,
    ) -> Result<(SessionId, bool), SessionError> {
        create_ref(&self.svc, origin, client_ref).await
    }

    async fn view(&self, id: SessionId) -> andromeda_runtime::sessions::FullView {
        full(&self.svc.get(Principal::Operator, id, 20).await.unwrap())
    }

    /// The child spends `tokens_out` on its own account.
    async fn spend(&self, session: SessionId, tokens_out: u64) {
        self.usage
            .record(
                Reservation {
                    session: Some(session),
                    grant: None,
                    principal: Principal::Harness,
                    source: Source::Model,
                    origin: Some("subagent".into()),
                    provider: Some("local".parse().unwrap()),
                    model: Some("small".into()),
                    usage: tokens(tokens_out),
                    unpriced: false,
                },
                now(),
            )
            .await
            .unwrap();
    }
}

async fn create_ref(
    svc: &SessionService,
    origin: SessionOrigin,
    client_ref: &str,
) -> Result<(SessionId, bool), SessionError> {
    let created = svc
        .create(
            Principal::Harness,
            CreateSession {
                origin,
                requested_mode: None,
                client_ref: Some(client_ref.into()),
            },
            now(),
        )
        .await?;
    Ok((full(&created.view).id, created.new))
}

fn full(view: &SessionView) -> andromeda_runtime::sessions::FullView {
    match view {
        SessionView::Full(v) => (**v).clone(),
        SessionView::Corrupt { id } => panic!("{id} is corrupt"),
    }
}

fn tokens(tokens_out: u64) -> Usage {
    Usage {
        tokens_out,
        ..Usage::default()
    }
}

fn sub(parent: SessionId) -> SessionOrigin {
    SessionOrigin::Subagent { parent }
}

fn half(budget: &Budget) -> Budget {
    budget.half_remaining(&Usage::default())
}

/// G-A2: a factory-configured session spawns a subagent. The child gets
/// half of what the parent has left; the parent cannot spend that share
/// while the child is open; closing the child gives back what it did not use.
#[tokio::test]
async fn a_subagent_borrows_from_its_parent_and_gives_back_the_rest() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let parent = k.create(SessionOrigin::Interactive).await.unwrap();
    let budget = k.view(parent).await.budget;
    assert_ne!(budget, Budget::default(), "the factory template is finite");
    let child = k.create(sub(parent)).await.unwrap();
    let c = k.view(child).await;
    assert_eq!(c.budget, half(&budget));
    assert_eq!(c.parent, Some(parent));
    assert_eq!(k.view(parent).await.children, [child]);
    // The share is held against the parent, as one allocation.
    let held = k.usage.allocations();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].1.child, child);
    assert_eq!(held[0].1.from, AllocatedFrom::Session(parent));
    let share = held[0].1.usage.clone();
    assert_eq!(k.view(parent).await.usage, share);
    assert_eq!(k.usage.day(now().date_naive()).all, Usage::default());
    // A second child gets half of what is left now.
    let second = k.create(sub(parent)).await.unwrap();
    let quarter = half(&half(&budget));
    assert_eq!(k.view(second).await.budget.tokens_out, quarter.tokens_out);
    k.svc
        .close(Principal::Harness, second, None, now())
        .await
        .unwrap();
    // The first child spends a little and closes: the parent pays only that.
    k.spend(child, 100).await;
    let ack = k
        .svc
        .close(Principal::Harness, child, Some("done".into()), now())
        .await
        .unwrap();
    assert_eq!(ack.reason, CloseReason::Harness);
    assert_eq!(k.usage.allocations(), vec![]);
    assert_eq!(k.view(parent).await.usage, tokens(100));
    assert_eq!(k.view(child).await.state, "closed");
    k.stop().await;
}

/// Only an open, harness-created session can have children; a subagent's
/// depth is bounded by the policy ceiling.
#[tokio::test]
async fn only_an_open_harness_session_can_spawn_and_depth_is_bounded() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let unknown = SessionId::new();
    assert!(matches!(
        k.create(sub(unknown)).await,
        Err(SessionError::ParentUnavailable(p)) if p == unknown
    ));
    let heartbeat = k
        .create_by(Principal::Kernel, SessionOrigin::Heartbeat)
        .await
        .unwrap();
    assert!(matches!(
        k.create(sub(heartbeat)).await,
        Err(SessionError::ParentUnavailable(_))
    ));
    let root = k.create(SessionOrigin::Interactive).await.unwrap();
    assert!(matches!(
        k.create_by(Principal::Kernel, sub(root)).await,
        Err(SessionError::ParentUnavailable(_))
    ));
    let mut at = root;
    let mut depth = 0;
    let refused = loop {
        match k.create(sub(at)).await {
            Ok(child) => {
                at = child;
                depth += 1;
                assert!(depth < 64, "the depth ceiling never applied");
            }
            Err(e) => break e,
        }
    };
    assert!(matches!(refused, SessionError::TooDeep), "{refused:?}");
    k.svc
        .close(Principal::Harness, root, None, now())
        .await
        .unwrap();
    assert!(matches!(
        k.create(sub(root)).await,
        Err(SessionError::ParentUnavailable(_))
    ));
    k.stop().await;
}

/// Closing a session closes its open descendants first and gives every
/// share back; closing again repeats the answer without writing.
#[tokio::test]
async fn closing_cascades_to_descendants_and_is_idempotent() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let root = k.create(SessionOrigin::Interactive).await.unwrap();
    let child = k.create(sub(root)).await.unwrap();
    let grandchild = k.create(sub(child)).await.unwrap();
    assert_eq!(k.usage.allocations().len(), 2);
    k.spend(grandchild, 40).await;
    k.spend(child, 2).await;
    let ack = k
        .svc
        .close(Principal::Operator, root, None, now())
        .await
        .unwrap();
    assert_eq!(ack.cascade, [grandchild, child]);
    assert_eq!(ack.reason, CloseReason::Operator);
    assert!(ack.audit_seq.is_some());
    assert_eq!(k.usage.allocations(), vec![]);
    // The grandchild's use stays with the child, and both with the root.
    assert_eq!(k.view(child).await.usage, tokens(42));
    assert_eq!(k.view(root).await.usage, tokens(42));
    for id in [child, grandchild] {
        let v = k.view(id).await;
        assert_eq!(v.closed.unwrap().reason, CloseReason::ParentClosed);
    }
    let again = k
        .svc
        .close(Principal::Operator, root, None, now())
        .await
        .unwrap();
    assert_eq!(again.cascade, ack.cascade);
    assert_eq!(again.audit_seq, None);
    assert!(k.svc.open_sessions().is_empty());
    k.stop().await;
}

/// A subagent's taint reaches every open ancestor; a closed session still
/// takes taint (T03 §4.8) and still passes it up.
#[tokio::test]
async fn taint_propagates_up_and_is_kept_after_close() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let root = k.create(SessionOrigin::Interactive).await.unwrap();
    let child = k.create(sub(root)).await.unwrap();
    let grandchild = k.create(sub(child)).await.unwrap();
    let web = |r: &str| TaintInput {
        kind: TaintKind::Web,
        reference: r.into(),
        call: None,
    };
    let ack = k
        .svc
        .taint(
            Principal::Harness,
            grandchild,
            vec![web("https://a.test/")],
            now(),
        )
        .await
        .unwrap();
    assert!(ack.tainted);
    assert_eq!(ack.propagated_to, [child, root]);
    for id in [root, child, grandchild] {
        assert_eq!(k.view(id).await.taint.sources.len(), 1, "{id}");
    }
    // A child created now inherits the taint.
    let late = k.create(sub(root)).await.unwrap();
    assert_eq!(k.view(late).await.taint.sources.len(), 1);
    k.svc
        .close(Principal::Harness, child, None, now())
        .await
        .unwrap();
    let ack = k
        .svc
        .taint(
            Principal::Harness,
            child,
            vec![web("https://b.test/")],
            now(),
        )
        .await
        .unwrap();
    assert_eq!(ack.sources, 2);
    assert_eq!(ack.propagated_to, [root]);
    assert_eq!(k.view(child).await.taint.sources.len(), 2);
    assert_eq!(k.view(root).await.taint.sources.len(), 2);
    // Inputs are checked.
    assert!(matches!(
        k.svc.taint(Principal::Harness, root, vec![], now()).await,
        Err(SessionError::BadRequest(_))
    ));
    assert!(matches!(
        k.svc
            .taint(Principal::Harness, root, vec![web(&"x".repeat(257))], now())
            .await,
        Err(SessionError::BadRequest(_))
    ));
    k.stop().await;
}

/// After a crash, shares held for children that are no longer open go back:
/// one that never existed at nothing, a closed one at what it used, a
/// corrupt one not at all.
#[tokio::test]
async fn a_restart_gives_back_the_shares_of_children_that_are_gone() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let parent = k.create(SessionOrigin::Interactive).await.unwrap();
    let closed = k.create(sub(parent)).await.unwrap();
    k.spend(closed, 30).await;
    k.svc
        .close(Principal::Harness, closed, None, now())
        .await
        .unwrap();
    let open = k.create(sub(parent)).await.unwrap();
    // Shares written before a crash: for a child that was never created,
    // a closed one whose release was lost, and one set aside as corrupt.
    let never = SessionId::new();
    let corrupt = SessionId::new();
    let corrupt_dir = vol.paths.closed_sessions().join(corrupt.to_string());
    std::fs::create_dir_all(&corrupt_dir).unwrap();
    std::fs::write(corrupt_dir.join("events.corrupt.jsonl"), b"x\n").unwrap();
    let part = |child| Allocation {
        child,
        from: AllocatedFrom::Session(parent),
        usage: tokens(50),
    };
    k.usage
        .allocate_if(
            vec![part(never), part(closed), part(corrupt)],
            now(),
            |_| true,
        )
        .await
        .unwrap()
        .unwrap();
    let before = k.view(parent).await.usage.tokens_out;
    k.stop().await;

    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let left: Vec<SessionId> = k.usage.allocations().iter().map(|(_, a)| a.child).collect();
    assert_eq!(left, [open], "only the open child keeps its share");
    let open_share = k.usage.allocations()[0].1.usage.tokens_out;
    // Never existed: 0; closed: its 30; corrupt: the full 50; and the
    // earlier release of the closed child: another 30.
    assert_eq!(
        k.view(parent).await.usage.tokens_out,
        open_share + 30 + 30 + 50
    );
    assert!(before > open_share + 60);
    k.stop().await;
}

/// The session limit counts sessions being created.
#[tokio::test]
async fn the_session_limit_applies() {
    let vol = Volume::new();
    let k = vol
        .run(
            Issuer::new(7),
            SessionConfig {
                max_sessions: 2,
                ..SessionConfig::default()
            },
        )
        .await;
    k.create(SessionOrigin::Interactive).await.unwrap();
    k.create(SessionOrigin::Interactive).await.unwrap();
    assert!(matches!(
        k.create(SessionOrigin::Interactive).await,
        Err(SessionError::TooManySessions(2))
    ));
    k.stop().await;
}

/// The harness sees and closes only the sessions it created.
#[tokio::test]
async fn the_harness_sees_only_its_own_sessions() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let heartbeat = k
        .create_by(Principal::Kernel, SessionOrigin::Heartbeat)
        .await
        .unwrap();
    for by in [Principal::Harness, Principal::Viewer, Principal::Tool] {
        assert!(
            matches!(
                k.svc.get(by, heartbeat, 5).await,
                Err(SessionError::Forbidden)
            ),
            "{by:?}"
        );
    }
    assert!(matches!(
        k.svc
            .close(Principal::Harness, heartbeat, None, now())
            .await,
        Err(SessionError::Forbidden)
    ));
    assert!(k.svc.get(Principal::Host, heartbeat, 5).await.is_ok());
    assert!(matches!(
        k.svc
            .create(
                Principal::Tool,
                CreateSession {
                    origin: SessionOrigin::Interactive,
                    requested_mode: None,
                    client_ref: None,
                },
                now(),
            )
            .await,
        Err(SessionError::Forbidden)
    ));
    assert!(matches!(
        k.svc
            .create(
                Principal::Harness,
                CreateSession {
                    origin: SessionOrigin::Interactive,
                    requested_mode: None,
                    client_ref: Some("has space".into()),
                },
                now(),
            )
            .await,
        Err(SessionError::BadRequest(_))
    ));
    k.stop().await;
}

/// An envelope this kernel did not sign closes the session as corrupt when
/// it is loaded (T03 §4.3.4).
#[tokio::test]
async fn an_envelope_that_does_not_verify_closes_the_session_as_corrupt() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    k.stop().await;
    let k = vol.run(Issuer::new(8), SessionConfig::default()).await;
    // The load that finds it answers `Corrupt` at once (#182 NOTE), and so
    // does every later read.
    assert_eq!(
        k.svc.get(Principal::Operator, id, 5).await.unwrap(),
        SessionView::Corrupt { id }
    );
    assert_eq!(
        k.svc.get(Principal::Operator, id, 5).await.unwrap(),
        SessionView::Corrupt { id }
    );
    assert!(k.dirs.is_corrupt(id));
    k.stop().await;
}

/// Startup checks a closed log only from its close checkpoint (T03
/// §4.9.1), so a record changed before it is found when the log is read.
/// That read handles it as a corrupt open log is handled (§4.3.4): the log
/// is set aside in place, `session.closed{reason:"corrupt"}` is audited
/// once, the Web session's link gets an `unknown` source naming it, and
/// every read answers the `Corrupt` view (never a storage error); a call,
/// a close and a late taint find no session, as for a log set aside at
/// startup.
#[tokio::test]
async fn a_closed_log_that_fails_its_chain_when_read_is_set_aside() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (web, _) = create_ref_at(&k, "web:conv_9", now()).await.unwrap();
    k.svc
        .close(Principal::Harness, web, None, now())
        .await
        .unwrap();
    let log = k.dirs.closed_dir(web).join("events.jsonl");
    k.stop().await;
    // One digit of the first record's `prev`: still a record, not the
    // chain's start.
    let text = fs_read(&log);
    std::fs::write(&log, text.replacen(r#""prev":"0"#, r#""prev":"1"#, 1)).unwrap();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    assert!(!k.dirs.is_corrupt(web), "the start did not walk it");
    for _ in 0..2 {
        assert_eq!(
            k.svc.get(Principal::Operator, web, 5).await.unwrap(),
            SessionView::Corrupt { id: web }
        );
    }
    assert!(k.dirs.is_corrupt(web));
    k.writer.flush().await.unwrap();
    let corrupt: Vec<serde_json::Value> = audit_records(&vol)
        .into_iter()
        .filter(|r| r["kind"] == "session.closed" && r["data"]["reason"] == "corrupt")
        .collect();
    assert_eq!(corrupt.len(), 1, "{corrupt:?}");
    assert_eq!(corrupt[0]["session"], json!(web));
    let call = request(CallId::new(), json!([execute(&["test"], "none")]));
    assert!(matches!(
        k.svc.authorize(Principal::Harness, web, call, now()).await,
        Err(SessionError::NotFound(_))
    ));
    assert!(matches!(
        k.svc.close(Principal::Harness, web, None, now()).await,
        Err(SessionError::NotFound(_))
    ));
    assert!(matches!(
        k.svc
            .taint(
                Principal::Harness,
                web,
                vec![web_taint("https://late.test/")],
                now()
            )
            .await,
        Err(SessionError::NotFound(_))
    ));
    let (next, new) = create_ref_at(&k, "web:conv_9", now()).await.unwrap();
    assert!(new);
    let n = k.view(next).await;
    assert_eq!(n.predecessor, Some(web));
    assert!(
        n.taint
            .sources
            .iter()
            .any(|s| s.kind == TaintKind::Unknown && s.reference.contains(&web.to_string())),
        "{:?}",
        n.taint
    );
    k.stop().await;
}

/// #364 review: three more reads of a closed log changed before its close
/// checkpoint (so found only when read) find it corrupt, never a wrong
/// answer: an outcome for one of its calls and the executor's lookup of
/// its allowed `Execute` find no session, and the start's reconciliation of
/// a share a closed child still held charges the whole share, not what the
/// changed log says it used. Each read sets its log aside itself.
#[tokio::test]
async fn other_reads_of_a_changed_closed_log_find_it_corrupt() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let mut closed = Vec::new();
    for _ in 0..2 {
        let id = k.create(SessionOrigin::Interactive).await.unwrap();
        let call = CallId::new();
        let d = k
            .svc
            .authorize(
                Principal::Harness,
                id,
                request(call, json!([execute(&["test"], "none")])),
                now(),
            )
            .await
            .unwrap();
        assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
        k.svc
            .close(Principal::Harness, id, None, now())
            .await
            .unwrap();
        closed.push((id, call));
    }
    let parent = k.create(SessionOrigin::Interactive).await.unwrap();
    let child = k.create(sub(parent)).await.unwrap();
    k.spend(child, 30).await;
    k.svc
        .close(Principal::Harness, child, None, now())
        .await
        .unwrap();
    // A share the child held whose release a crash lost.
    k.usage
        .allocate_if(
            vec![Allocation {
                child,
                from: AllocatedFrom::Session(parent),
                usage: tokens(50),
            }],
            now(),
            |_| true,
        )
        .await
        .unwrap()
        .unwrap();
    let before = k.view(parent).await.usage.tokens_out;
    let logs: Vec<PathBuf> = [closed[0].0, closed[1].0, child]
        .iter()
        .map(|id| k.dirs.closed_dir(*id).join("events.jsonl"))
        .collect();
    k.stop().await;
    for log in &logs {
        let text = fs_read(log);
        std::fs::write(log, text.replacen(r#""prev":"0"#, r#""prev":"1"#, 1)).unwrap();
    }

    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    // The start's reconciliation read the child's log: the whole share.
    assert!(k.dirs.is_corrupt(child));
    assert_eq!(k.usage.allocations(), vec![]);
    assert_eq!(k.view(parent).await.usage.tokens_out, before);
    // An outcome for a call of the first.
    let (first, call) = closed[0];
    assert!(!k.dirs.is_corrupt(first));
    assert!(matches!(
        k.svc
            .record_outcome(
                Principal::Harness,
                first,
                report(call, OutcomeStatus::Succeeded),
                now()
            )
            .await,
        Err(SessionError::NotFound(_))
    ));
    assert!(k.dirs.is_corrupt(first));
    // The executor's lookup of the second's `Execute`.
    let (second, call) = closed[1];
    assert!(!k.dirs.is_corrupt(second));
    assert_eq!(
        k.svc.authorized_execute(second, call, now()).await.unwrap(),
        ExecLookup::NotFound
    );
    assert!(k.dirs.is_corrupt(second));
    k.stop().await;
}

/// Each session record carries the sequence of the audit record written
/// with it, and a restart rebuilds the same state.
#[tokio::test]
async fn records_carry_their_audit_sequence_and_survive_a_restart() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let before = k.view(id).await;
    k.stop().await;
    let audit: Vec<serde_json::Value> = std::fs::read_dir(vol.audit_dir())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".jsonl"))
        .flat_map(|e| {
            std::fs::read_to_string(e.path())
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect::<Vec<_>>()
        })
        .collect();
    let created = audit
        .iter()
        .find(|r| r["kind"] == "session.created")
        .unwrap();
    assert_eq!(created["session"], json!(id.to_string()));
    let log = std::fs::read_to_string(
        vol.paths
            .open_sessions()
            .join(id.to_string())
            .join("events.jsonl"),
    )
    .unwrap();
    let opened: serde_json::Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
    assert_eq!(opened["rec"]["audit_seq"], created["seq"]);
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let after = k.view(id).await;
    assert_eq!(after, before);
    assert!(
        after.expires_at > now() && after.expires_at <= now() + TimeDelta::days(1),
        "{}",
        after.expires_at
    );
    k.stop().await;
}

// The second part of T03-7: authorize, outcomes, reservations and the
// executor's lookups.

use andromeda_core::{CallId, CallRequest, Effect, OutcomeStatus};
use andromeda_runtime::SettledBy;
use andromeda_runtime::sessions::{ExecLookup, ModelCallGrant, OutcomeCall, OutcomeReport};

fn request(call: CallId, actions: serde_json::Value) -> CallRequest {
    serde_json::from_value(
        json!({"call": call, "tool": "bash", "summary": "run the tests",
        "input_digest": "e".repeat(64), "actions": actions}),
    )
    .unwrap()
}

fn execute(args: &[&str], network: &str) -> serde_json::Value {
    json!({"kind":"execute","program":"cargo","args":args,"cwd":"/workspace","env":{"mode":"minimal"},
      "network":network,"write_roots":[],"limits":{"wall_seconds":60,"cpu_seconds":null,
      "memory_bytes":null,"max_processes":null,"output_bytes":1024}})
}

fn network(host: &str) -> serde_json::Value {
    json!({"kind":"network_request","host":host,"port":443})
}

/// A write outside the workspace that no template grant covers: it asks
/// (`on_uncovered = "ask"`), and approved for the session it offers and
/// adds `files <path> write`, which covers that path and not another. A
/// harness `network_request` to a host off LISA's list is refused
/// `no_grant` instead (release item 56 (c)), so it no longer asks.
fn uncovered_write(path: &str) -> serde_json::Value {
    json!({"kind":"write_file","path":path})
}

/// A read of `path`.
fn read_file(path: &str) -> serde_json::Value {
    json!({"kind":"read_file","path":path})
}

/// The factory rules with one more grant in the interactive template
/// under a personal posture: reads under `/srv`, confirmed once per
/// session (`[grant_set.srv_read]`). It stands for the personal
/// template's egress grants (`egress_confirmation = "once_per_session"`),
/// whose hosts a harness `network_request` can no longer reach (release
/// item 56 (c)): a grant's own `once_per_session` confirmation, keyed by
/// its ID, on an action that is not mutating, so the mode adds no key of
/// its own.
fn personal_with_confirmed_srv_reads() -> RuleSet {
    rules_edited(|name, text| {
        if name != "40-templates.toml" {
            return text;
        }
        let mut blocks: Vec<String> = text.split("\n[[template]]").map(str::to_owned).collect();
        blocks[0].push_str(
            "\n[grant_set.srv_read]\nresources = [{type=\"files\", root=\"/srv\", access=\"read\"}]\n\
             confirmation = \"once_per_session\"\n",
        );
        let mut edited = 0;
        for block in blocks.iter_mut().skip(1) {
            if block.contains("origin = \"interactive\"")
                && block.contains("posture = \"personal\"")
            {
                *block = block.replacen("grants = [", "grants = [\"srv_read\", ", 1);
                edited += 1;
            }
        }
        assert_eq!(edited, 1, "one template edited");
        blocks.join("\n[[template]]")
    })
}

fn codes(d: &andromeda_core::Decision) -> Vec<String> {
    d.reasons.iter().map(|r| r.code.clone()).collect()
}

fn report(call: CallId, status: OutcomeStatus) -> OutcomeReport {
    OutcomeReport {
        call: OutcomeCall::Id(call),
        status,
        started_at: Some(now()),
        finished_at: Some(now()),
        exec: None,
        exit_code: Some(0),
        output_bytes: Some(12),
        output_digest: None,
        evidence: vec![],
        error: None,
    }
}

/// T03 §4.8 `claim` (T11 §4.5.4): a call allowed at `t` is claimable
/// until `t + 120 s` (not at it), with its allowed action; a call the
/// executor already started is not; only the harness claims.
#[tokio::test]
async fn a_claim_takes_only_calls_allowed_within_its_window() {
    use andromeda_runtime::sessions::{CLAIM_WINDOW_SECONDS, ClaimMatch, ClaimRequest};
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let shim = || ClaimRequest {
        matched: ClaimMatch::Exec {
            argv: vec!["cargo".into(), "test".into()],
            cwd: "/workspace".into(),
        },
        session: Some(id),
        lisa_session_hint: None,
    };
    let (started, early, late) = (CallId::new(), CallId::new(), CallId::new());
    for c in [started, early, late] {
        let d = k
            .svc
            .authorize(
                Principal::Harness,
                id,
                request(c, json!([execute(&["test"], "none")])),
                now(),
            )
            .await
            .unwrap();
        assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
    }
    assert!(
        k.svc
            .consume_execute(id, started, "exec-1".into(), now())
            .await
            .unwrap()
    );
    let window = TimeDelta::seconds(CLAIM_WINDOW_SECONDS);
    let claimed = k
        .svc
        .claim(
            Principal::Harness,
            shim(),
            now() + window - TimeDelta::seconds(1),
        )
        .await
        .unwrap();
    assert_eq!(claimed.call, Some(early), "the started call is skipped");
    assert!(
        matches!(&claimed.action, Some(andromeda_core::Action::Execute { args, .. }) if args == &["test"]),
        "{claimed:?}"
    );
    assert!(matches!(
        k.svc
            .claim(Principal::Harness, shim(), now() + window)
            .await,
        Err(SessionError::NoMatch)
    ));
    assert!(matches!(
        k.svc.claim(Principal::Operator, shim(), now()).await,
        Err(SessionError::Forbidden)
    ));
    k.stop().await;
}

/// An allowed call asked again with the same content gets the stored
/// decision without a second record or charge; changed content under the
/// same call ID is a conflict.
#[tokio::test]
async fn an_allowed_call_replays_without_writing_and_conflicts_when_changed() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let call = CallId::new();
    let req = request(call, json!([execute(&["test"], "none")]));
    let first = k
        .svc
        .authorize(Principal::Harness, id, req.clone(), now())
        .await
        .unwrap();
    assert_eq!(first.effect, Effect::Allow, "{:?}", first.reasons);
    let first_view = k.view(id).await;
    assert_eq!(first_view.calls_total, 1);
    let again = k
        .svc
        .authorize(Principal::Harness, id, req.clone(), now())
        .await
        .unwrap();
    assert_eq!(again, first);
    let after = k.view(id).await;
    assert_eq!((after.calls_total, after.usage), (1, first_view.usage));
    let changed = request(call, json!([execute(&["build"], "none")]));
    assert!(matches!(
        k.svc.authorize(Principal::Harness, id, changed, now()).await,
        Err(SessionError::CallConflict(c)) if c == call
    ));
    // Only the harness authorizes; the request is checked.
    assert!(matches!(
        k.svc
            .authorize(Principal::Operator, id, req.clone(), now())
            .await,
        Err(SessionError::Forbidden)
    ));
    let mut bad = req;
    bad.input_digest = "E".repeat(64);
    assert!(matches!(
        k.svc.authorize(Principal::Harness, id, bad, now()).await,
        Err(SessionError::BadRequest(_))
    ));
    k.stop().await;
}

/// T02 §9 item 12: in `ask_mutating` mode the approval request names, in
/// a person's words, what approving confirms for the session; afterwards
/// that write passes without asking (the session records the key) and any
/// other write still asks.
#[tokio::test]
async fn a_session_confirmation_covers_the_confirmed_write_only() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = full(
        &k.svc
            .create(
                Principal::Harness,
                CreateSession {
                    origin: SessionOrigin::Interactive,
                    requested_mode: Some(andromeda_core::PermissionMode::AskMutating),
                    client_ref: None,
                },
                now(),
            )
            .await
            .unwrap()
            .view,
    )
    .id;
    let write = |path: &str| json!([{"kind":"write_file","path":path}]);
    let ask = |r: CallRequest| k.svc.authorize(Principal::Harness, id, r, now());
    let call = CallId::new();
    let first = ask(request(call, write("/workspace/a"))).await.unwrap();
    assert_eq!(first.effect, Effect::Ask, "{:?}", first.reasons);
    let asked = k.approvals.asked.lock().unwrap().last().unwrap().1.clone();
    assert_eq!(
        asked.confirms,
        ["write file /workspace/a (rule mode_ask_mutating)"]
    );
    k.approvals
        .decide(first.approval.unwrap(), ApprovalStatus::Approved);
    assert_eq!(
        ask(request(call, write("/workspace/a")))
            .await
            .unwrap()
            .effect,
        Effect::Allow
    );
    let again = ask(request(CallId::new(), write("/workspace/a")))
        .await
        .unwrap();
    assert_eq!(
        (again.effect, codes(&again)),
        (Effect::Allow, vec!["confirmed_this_session".to_owned()])
    );
    let elsewhere = ask(request(CallId::new(), write("/workspace/b")))
        .await
        .unwrap();
    assert_eq!(elsewhere.effect, Effect::Ask);
    // The key survives a restart: it is in the session log.
    k.stop().await;
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let again = k
        .svc
        .authorize(
            Principal::Harness,
            id,
            request(CallId::new(), write("/workspace/a")),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(again.effect, Effect::Allow, "{:?}", again.reasons);
    k.stop().await;
}

/// An `Ask` keeps its pending approval while the call is unchanged; once a
/// person approves, the same call is allowed and the approval is used up.
/// A changed call needs a new approval; a denied one is refused.
#[tokio::test]
async fn an_ask_waits_for_its_approval_and_then_runs_once() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let call = CallId::new();
    let req = request(call, json!([uncovered_write("/srv/api")]));
    let ask = |r: CallRequest| k.svc.authorize(Principal::Harness, id, r, now());
    let first = ask(req.clone()).await.unwrap();
    assert_eq!(first.effect, Effect::Ask, "{:?}", first.reasons);
    let approval = first.approval.unwrap();
    assert_eq!(k.approvals.asked(), 1);
    let pending = ask(req.clone()).await.unwrap();
    assert_eq!(
        (pending.effect, pending.approval),
        (Effect::Ask, Some(approval))
    );
    assert_eq!(k.approvals.asked(), 1, "a pending approval is reused");
    k.approvals.decide(approval, ApprovalStatus::Approved);
    let allowed = ask(req.clone()).await.unwrap();
    assert_eq!(allowed.effect, Effect::Allow, "{:?}", allowed.reasons);
    assert_eq!(codes(&allowed), ["approved"]);
    assert_eq!(allowed.approval, None, "T01: only an ask names an approval");
    assert_eq!(*k.approvals.consumed.lock().unwrap(), [approval]);
    assert_eq!(
        ask(req).await.unwrap(),
        allowed,
        "replayed, not re-approved"
    );

    // Approved, then changed before use: the approval does not carry over.
    let other = CallId::new();
    let asked = ask(request(other, json!([uncovered_write("/srv/one")])))
        .await
        .unwrap();
    k.approvals
        .decide(asked.approval.unwrap(), ApprovalStatus::Approved);
    let changed = ask(request(other, json!([uncovered_write("/srv/two")])))
        .await
        .unwrap();
    assert_eq!(changed.effect, Effect::Ask);
    assert!(
        codes(&changed).contains(&"approval_stale".to_owned()),
        "{:?}",
        codes(&changed)
    );
    assert_ne!(changed.approval, asked.approval);
    assert_eq!(k.approvals.asked(), 3);

    let refused = CallId::new();
    let asked = ask(request(refused, json!([uncovered_write("/srv/three")])))
        .await
        .unwrap();
    k.approvals
        .decide(asked.approval.unwrap(), ApprovalStatus::Denied);
    let denied = ask(request(refused, json!([uncovered_write("/srv/three")])))
        .await
        .unwrap();
    assert_eq!(
        (denied.effect, codes(&denied)),
        (Effect::Deny, vec!["approval_denied".to_owned()])
    );
    k.stop().await;
}

/// A call on a closed session is refused, and audited; an unknown session
/// is not found.
#[tokio::test]
async fn a_closed_session_refuses_calls() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    k.svc
        .close(Principal::Harness, id, None, now())
        .await
        .unwrap();
    let req = request(CallId::new(), json!([execute(&["test"], "none")]));
    let d = k
        .svc
        .authorize(Principal::Harness, id, req.clone(), now())
        .await
        .unwrap();
    assert_eq!(
        (d.effect, codes(&d)),
        (Effect::Deny, vec!["envelope_expired".to_owned()])
    );
    assert!(d.audit_seq > 0);
    assert!(matches!(
        k.svc
            .authorize(Principal::Harness, SessionId::new(), req, now())
            .await,
        Err(SessionError::NotFound(_))
    ));
    k.stop().await;
}

/// One outcome per call: the same report again gets the same answer, a
/// different one a conflict. An outcome for a call that was not allowed is
/// kept as evidence, and a closed session still takes a late outcome.
#[tokio::test]
async fn outcomes_are_recorded_once_and_kept_for_calls_that_were_not_allowed() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let allowed = CallId::new();
    let asked = CallId::new();
    let late = CallId::new();
    for (call, action) in [
        (allowed, execute(&["test"], "none")),
        (asked, network("api.example.com")),
        (late, execute(&["build"], "none")),
    ] {
        k.svc
            .authorize(
                Principal::Harness,
                id,
                request(call, json!([action])),
                now(),
            )
            .await
            .unwrap();
    }
    let outcome = |r: OutcomeReport| k.svc.record_outcome(Principal::Harness, id, r, now());
    let ack = outcome(report(allowed, OutcomeStatus::Succeeded))
        .await
        .unwrap();
    assert!(ack.recorded && ack.authorized);
    assert_eq!(
        outcome(report(allowed, OutcomeStatus::Succeeded))
            .await
            .unwrap(),
        ack
    );
    assert!(matches!(
        outcome(report(allowed, OutcomeStatus::Failed)).await,
        Err(SessionError::OutcomeConflict(c)) if c == allowed
    ));
    let ran_anyway = outcome(report(asked, OutcomeStatus::Succeeded))
        .await
        .unwrap();
    assert!(!ran_anyway.authorized);
    assert!(matches!(
        outcome(report(CallId::new(), OutcomeStatus::Succeeded)).await,
        Err(SessionError::CallNotFound(_))
    ));
    let mut too_much = report(late, OutcomeStatus::Succeeded);
    too_much.evidence = vec![
        andromeda_core::Evidence {
            kind: "test_report".into(),
            summary: "ok".into(),
            attributes: BTreeMap::new(),
        };
        17
    ];
    assert!(matches!(
        outcome(too_much).await,
        Err(SessionError::BadRequest(_))
    ));
    k.svc
        .close(Principal::Harness, id, None, now())
        .await
        .unwrap();
    let mut long = report(late, OutcomeStatus::Failed);
    long.error = Some("x".repeat(2000));
    assert!(outcome(long).await.unwrap().authorized);
    let view = k.view(id).await;
    let kept = view.recent_calls.iter().find(|c| c.call == late).unwrap();
    assert_eq!(kept.outcome, Some(OutcomeStatus::Failed));
    k.stop().await;
}

/// The executor finds the allowed `Execute` as it was decided, with the
/// egress snapshot for an `allowlist` run, and can start it only once,
/// also after a restart.
#[tokio::test]
async fn an_authorized_execute_runs_once_even_across_a_restart() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let run = CallId::new();
    let read = CallId::new();
    let asked = CallId::new();
    let action = execute(&["fetch"], "allowlist");
    for (call, a) in [
        (run, action.clone()),
        (read, json!({"kind":"read_file","path":"/workspace/README"})),
        (asked, network("api.example.com")),
    ] {
        k.svc
            .authorize(Principal::Harness, id, request(call, json!([a])), now())
            .await
            .unwrap();
    }
    let lookup = |k: &Kernel, call| {
        let svc = k.svc.clone();
        async move { svc.authorized_execute(id, call, now()).await.unwrap() }
    };
    let ExecLookup::Found(found) = lookup(&k, run).await else {
        panic!("the call is not runnable");
    };
    assert_eq!(serde_json::to_value(&found.action).unwrap(), action);
    assert_eq!(
        found.constraints.network,
        andromeda_core::NetworkNeed::Allowlist
    );
    assert!(found.envelope_valid);
    assert_eq!(found.consumed_by, None);
    assert!(
        found.egress_hosts.iter().any(|h| h == "github.com:443"),
        "{:?}",
        found.egress_hosts
    );
    assert_eq!(lookup(&k, read).await, ExecLookup::NoExecute);
    assert_eq!(lookup(&k, asked).await, ExecLookup::NotAllowed);
    assert_eq!(lookup(&k, CallId::new()).await, ExecLookup::NotFound);
    assert!(
        k.svc
            .consume_execute(id, run, "exec-1".into(), now())
            .await
            .unwrap()
    );
    assert!(
        !k.svc
            .consume_execute(id, run, "exec-2".into(), now())
            .await
            .unwrap()
    );
    assert!(
        !k.svc
            .consume_execute(id, read, "exec-3".into(), now())
            .await
            .unwrap()
    );
    k.stop().await;

    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    assert!(
        !k.svc
            .consume_execute(id, run, "exec-4".into(), now())
            .await
            .unwrap()
    );
    let ExecLookup::Found(found) = lookup(&k, run).await else {
        panic!("the call is gone");
    };
    assert_eq!(found.consumed_by.as_deref(), Some("exec-1"));
    k.svc
        .close(Principal::Harness, id, None, now())
        .await
        .unwrap();
    let ExecLookup::Found(found) = lookup(&k, run).await else {
        panic!("the closed session lost the call");
    };
    assert!(!found.envelope_valid);
    k.stop().await;
}

/// A model request on a route the envelope grants holds its upper bound in
/// the ledger before it goes out; an execution holds its bound when it starts.
#[tokio::test]
async fn model_calls_and_executions_reserve_before_they_run() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let bound = Usage {
        requests: 1,
        tokens_out: 4096,
        ..Usage::default()
    };
    let local = "local".parse().unwrap();
    let ModelCallGrant::Allowed { ticket, .. } = k
        .svc
        .model_call(id, &local, "small", bound.clone(), now())
        .await
        .unwrap()
    else {
        panic!("the routed model was refused");
    };
    assert_eq!(k.view(id).await.usage, bound);
    ticket
        .settle(tokens(10), SettledBy::Gateway, now())
        .await
        .unwrap();
    assert_eq!(k.view(id).await.usage, tokens(10));
    assert!(matches!(
        k.svc
            .model_call(id, &local, "unrouted", bound, now())
            .await
            .unwrap(),
        ModelCallGrant::Denied(_)
    ));
    let call = CallId::new();
    k.svc
        .authorize(
            Principal::Harness,
            id,
            request(call, json!([execute(&["test"], "none")])),
            now(),
        )
        .await
        .unwrap();
    let wall = Usage {
        wall_seconds: 60,
        ..Usage::default()
    };
    let ticket = k
        .svc
        .exec_started(id, call, wall.clone(), now())
        .await
        .unwrap();
    assert_eq!(k.view(id).await.usage.wall_seconds, 60);
    ticket
        .settle(Usage::default(), SettledBy::Executor, now())
        .await
        .unwrap();
    assert!(matches!(
        k.svc.exec_started(id, CallId::new(), wall, now()).await,
        Err(SessionError::CallNotFound(_))
    ));
    k.stop().await;
}

fn web(reference: &str) -> TaintInput {
    TaintInput {
        kind: TaintKind::Web,
        reference: reference.into(),
        call: None,
    }
}

/// Review blocker 2 (#182): a parent with (almost) nothing left gets 429
/// `parent_budget` instead of a zero-budget child, and nothing is lent.
#[tokio::test]
async fn a_parent_with_nothing_left_to_lend_is_refused() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let poor = k.create(SessionOrigin::Interactive).await.unwrap();
    let cap = k.view(poor).await.budget.tokens_out.unwrap();
    k.spend(poor, cap - 1).await;
    assert!(matches!(
        k.create(sub(poor)).await,
        Err(SessionError::ParentBudget(p)) if p == poor
    ));
    assert_eq!(k.usage.allocations(), vec![]);
    assert_eq!(k.view(poor).await.children, vec![]);
    // Two left: the child gets one.
    let other = k.create(SessionOrigin::Interactive).await.unwrap();
    k.spend(other, cap - 2).await;
    let child = k.create(sub(other)).await.unwrap();
    assert_eq!(k.view(child).await.budget.tokens_out, Some(1));
    k.stop().await;
}

/// Review blocker 1 (#182): children created while an ancestor closes
/// never outlive it, and every share is settled at what was used, so the
/// root is not charged for a grandchild's share.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn children_created_during_a_close_never_outlive_it() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    for _ in 0..5 {
        let root = k.create(SessionOrigin::Interactive).await.unwrap();
        let child = k.create(sub(root)).await.unwrap();
        let mut racers = tokio::task::JoinSet::new();
        for _ in 0..6 {
            let svc = k.svc.clone();
            racers.spawn(async move {
                let req = CreateSession {
                    origin: sub(child),
                    requested_mode: None,
                    client_ref: None,
                };
                svc.create(Principal::Harness, req, now()).await.map(|_| ())
            });
        }
        let svc = k.svc.clone();
        racers.spawn(async move {
            svc.close(Principal::Harness, root, None, now())
                .await
                .map(|_| ())
        });
        while let Some(r) = racers.join_next().await {
            match r.unwrap() {
                Ok(()) | Err(SessionError::ParentUnavailable(_)) => {}
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(k.svc.open_sessions(), std::collections::BTreeSet::new());
        assert_eq!(k.usage.allocations(), vec![]);
        assert_eq!(k.view(root).await.usage, Usage::default());
        assert_eq!(k.view(root).await.state, "closed");
    }
    k.stop().await;
}

/// Review blocker 3 and minor 3 (#182): two closes at once give the same
/// answer; late taints on a closed session, also at once, are all kept and
/// its log still loads; a late taint skips a closed parent and still
/// reaches the open root.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_closes_and_late_taints_agree() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let root = k.create(SessionOrigin::Interactive).await.unwrap();
    let mid = k.create(sub(root)).await.unwrap();
    let leaf = k.create(sub(mid)).await.unwrap();
    let (a, b) = tokio::join!(
        k.svc.close(Principal::Harness, mid, None, now()),
        k.svc.close(Principal::Operator, mid, None, now()),
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!((a.closed_at, a.reason), (b.closed_at, b.reason));
    assert_eq!(a.cascade, [leaf]);
    let mut racers = tokio::task::JoinSet::new();
    for n in 0..8 {
        let svc = k.svc.clone();
        racers.spawn(async move {
            svc.taint(
                Principal::Harness,
                leaf,
                vec![web(&format!("https://{n}.test/"))],
                now(),
            )
            .await
        });
    }
    while let Some(r) = racers.join_next().await {
        let ack = r.unwrap().unwrap();
        assert_eq!(ack.propagated_to, [root]);
    }
    assert_eq!(k.view(leaf).await.taint.sources.len(), 8);
    assert_eq!(k.view(root).await.taint.sources.len(), 8);
    // Control characters are stripped before anything is stored.
    k.svc
        .taint(
            Principal::Harness,
            root,
            vec![web("https://x.test/\u{1b}[31m")],
            now(),
        )
        .await
        .unwrap();
    let sources = k.view(root).await.taint.sources;
    assert!(sources.iter().any(|s| s.reference == "https://x.test/[31m"));
    k.stop().await;
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    assert_eq!(k.view(leaf).await.taint.sources.len(), 8);
    assert_eq!(k.view(mid).await.state, "closed");
    k.stop().await;
}

/// Review blocker (#186): a close that fails after its `closed` record is
/// written leaves the session in memory; calls on it are refused like on
/// any closed session and nothing is written after `closed`, so the log
/// still folds and the close can be finished.
#[tokio::test]
async fn a_session_closed_in_memory_refuses_calls() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let parent = k.create(SessionOrigin::Interactive).await.unwrap();
    let child = k.create(sub(parent)).await.unwrap();
    // Records 1 and 2 are `closed` and its audit record (synced); the
    // third, the release of the child's share, fails.
    k.writer
        .faults()
        .fail_write_in
        .store(3, std::sync::atomic::Ordering::SeqCst);
    assert!(
        k.svc
            .close(Principal::Harness, child, None, now())
            .await
            .is_err()
    );
    assert!(k.svc.open_sessions().contains(&child));
    let call = CallId::new();
    let mut tries = 0;
    let decision = loop {
        match k
            .svc
            .authorize(
                Principal::Harness,
                child,
                request(call, json!([execute(&["test"], "none")])),
                now(),
            )
            .await
        {
            Ok(d) => break d,
            // The writer recovers at its next probe.
            Err(SessionError::Store(_)) if tries < 250 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("the writer did not recover: {e}"),
        }
    };
    assert_eq!(decision.effect, Effect::Deny);
    assert_eq!(codes(&decision), ["envelope_expired"]);
    let local = "local".parse().unwrap();
    assert!(matches!(
        k.svc
            .model_call(child, &local, "small", tokens(1), now())
            .await,
        Err(SessionError::NotFound(_))
    ));
    assert!(matches!(
        k.svc.exec_started(child, call, tokens(1), now()).await,
        Err(SessionError::NotFound(_))
    ));
    // Nothing followed `closed`: closing again finishes the close.
    k.svc
        .close(Principal::Harness, child, None, now())
        .await
        .unwrap();
    assert_eq!(k.view(child).await.state, "closed");
    assert_eq!(k.usage.allocations(), vec![]);
    k.stop().await;
}

/// Review minor (#186): a call that already reported an outcome is never
/// decided again, so a second approval cannot turn it into an approved,
/// successful call.
#[tokio::test]
async fn a_call_with_an_outcome_is_not_decided_again() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let call = CallId::new();
    let req = request(call, json!([uncovered_write("/srv/api")]));
    let asked = k
        .svc
        .authorize(Principal::Harness, id, req.clone(), now())
        .await
        .unwrap();
    assert_eq!(asked.effect, Effect::Ask);
    // The harness ran it anyway and reports.
    let ack = k
        .svc
        .record_outcome(
            Principal::Harness,
            id,
            report(call, OutcomeStatus::Succeeded),
            now(),
        )
        .await
        .unwrap();
    assert!(!ack.authorized);
    k.approvals
        .decide(asked.approval.unwrap(), ApprovalStatus::Approved);
    assert!(matches!(
        k.svc.authorize(Principal::Harness, id, req, now()).await,
        Err(SessionError::CallConflict(c)) if c == call
    ));
    k.stop().await;
}

/// Review minor (#186): reservations are checked against what is left;
/// one that does not fit is refused and nothing is held. Outcome fields
/// are bounded and control characters stripped.
#[tokio::test]
async fn reservations_must_fit_and_outcomes_are_bounded() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let cap = k.view(id).await.budget.tokens_out.unwrap();
    let local = "local".parse().unwrap();
    assert!(matches!(
        k.svc
            .model_call(id, &local, "small", tokens(cap + 1), now())
            .await,
        Err(SessionError::OverBudget(s)) if s == id
    ));
    assert_eq!(k.view(id).await.usage, Usage::default());
    let ModelCallGrant::Allowed { ticket, .. } = k
        .svc
        .model_call(id, &local, "small", tokens(cap), now())
        .await
        .unwrap()
    else {
        panic!("a bound that fits is allowed");
    };
    // The whole budget is held: not even one more token (the policy sees
    // the budget used up, or the ledger refuses the reservation).
    assert!(matches!(
        k.svc
            .model_call(id, &local, "small", tokens(1), now())
            .await,
        Ok(ModelCallGrant::Denied(_)) | Err(SessionError::OverBudget(_))
    ));
    ticket
        .settle(tokens(10), SettledBy::Gateway, now())
        .await
        .unwrap();

    let call = CallId::new();
    k.svc
        .authorize(
            Principal::Harness,
            id,
            request(call, json!([execute(&["test"], "none")])),
            now(),
        )
        .await
        .unwrap();
    let mut long = report(call, OutcomeStatus::Failed);
    long.exec = Some("x".repeat(129));
    assert!(matches!(
        k.svc
            .record_outcome(Principal::Harness, id, long, now())
            .await,
        Err(SessionError::BadRequest(_))
    ));
    let mut dirty = report(call, OutcomeStatus::Failed);
    dirty.error = Some("bad\u{7}\u{1b}[0m".into());
    k.svc
        .record_outcome(Principal::Harness, id, dirty, now())
        .await
        .unwrap();
    k.writer.flush().await.unwrap();
    let stored = fs_read(&k.dirs.open_dir(id).join("events.jsonl"));
    let outcome = stored
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|l| l["rec"]["type"] == "outcome")
        .unwrap();
    assert_eq!(outcome["rec"]["error"], "bad[0m");
    // Two keys that differ only in control characters would merge after
    // cleaning: refused rather than silently dropping one value.
    let other = CallId::new();
    k.svc
        .authorize(
            Principal::Harness,
            id,
            request(other, json!([execute(&["test"], "none")])),
            now(),
        )
        .await
        .unwrap();
    let mut keys = report(other, OutcomeStatus::Failed);
    keys.evidence = vec![andromeda_core::Evidence {
        kind: "test".into(),
        summary: "s".into(),
        attributes: [("k".into(), "1".into()), ("k\u{7}".into(), "2".into())]
            .into_iter()
            .collect(),
    }];
    assert!(matches!(
        k.svc
            .record_outcome(Principal::Harness, id, keys, now())
            .await,
        Err(SessionError::BadRequest(_))
    ));
    k.stop().await;
}

/// Re-review (#182): after a writer failure the next request reloads the
/// session from its log (the writer epoch changed), so a record the
/// failure cut is not in memory either.
#[tokio::test]
async fn a_writer_failure_reloads_the_session_from_its_log() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    k.writer
        .faults()
        .fail_write_in
        .store(1, std::sync::atomic::Ordering::SeqCst);
    assert!(
        k.svc
            .taint(
                Principal::Harness,
                id,
                vec![web("https://lost.test/")],
                now()
            )
            .await
            .is_err()
    );
    let mut tries = 0;
    let ack = loop {
        match k
            .svc
            .taint(
                Principal::Harness,
                id,
                vec![web("https://kept.test/")],
                now(),
            )
            .await
        {
            Ok(ack) => break ack,
            Err(SessionError::Store(_)) if tries < 250 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("the writer did not recover: {e}"),
        }
    };
    assert_eq!(ack.sources, 1);
    let sources = k.view(id).await.taint.sources;
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].reference, "https://kept.test/");
    k.stop().await;
}

fn fs_read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

/// Re-review (#186): an approval broker that refuses a request is a 503
/// (`SessionError::Approval`) and no decision is written, so the call is
/// decided again once the broker takes requests.
#[tokio::test]
async fn a_refused_approval_request_writes_no_decision() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let call = CallId::new();
    let req = request(call, json!([uncovered_write("/srv/api")]));
    k.approvals
        .refuse
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        k.svc
            .authorize(Principal::Harness, id, req.clone(), now())
            .await,
        Err(SessionError::Approval(_))
    ));
    assert_eq!(k.view(id).await.calls_total, 0);
    k.approvals
        .refuse
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let asked = k
        .svc
        .authorize(Principal::Harness, id, req, now())
        .await
        .unwrap();
    assert_eq!(asked.effect, Effect::Ask);
    k.stop().await;
}

/// Re-review (#186): the executor's lookups are per session: session B
/// cannot find or start a call that session A authorized; an outcome for
/// a call that was not allowed is audited as such.
#[tokio::test]
async fn lookups_do_not_cross_sessions_and_unallowed_outcomes_are_audited() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let a = k.create(SessionOrigin::Interactive).await.unwrap();
    let b = k.create(SessionOrigin::Interactive).await.unwrap();
    let call = CallId::new();
    let allowed = k
        .svc
        .authorize(
            Principal::Harness,
            a,
            request(call, json!([execute(&["test"], "none")])),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(allowed.effect, Effect::Allow, "{:?}", allowed.reasons);
    assert!(matches!(
        k.svc.authorized_execute(b, call, now()).await.unwrap(),
        ExecLookup::NotFound
    ));
    assert!(
        !k.svc
            .consume_execute(b, call, "exec-1".into(), now())
            .await
            .unwrap()
    );
    assert!(matches!(
        k.svc.authorized_execute(a, call, now()).await.unwrap(),
        ExecLookup::Found(_)
    ));
    // An outcome for a call that was asked about, not allowed.
    let asked = CallId::new();
    k.svc
        .authorize(
            Principal::Harness,
            a,
            request(asked, json!([network("api.example.com")])),
            now(),
        )
        .await
        .unwrap();
    let ack = k
        .svc
        .record_outcome(
            Principal::Harness,
            a,
            report(asked, OutcomeStatus::Succeeded),
            now(),
        )
        .await
        .unwrap();
    assert!(!ack.authorized);
    k.writer.flush().await.unwrap();
    let audit = std::fs::read_dir(vol.audit_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl") && !p.ends_with("anchors.jsonl"))
        .flat_map(|p| {
            fs_read(&p)
                .lines()
                .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
                .collect::<Vec<_>>()
        })
        .find(|r| r["kind"] == "call.outcome" && r["seq"] == ack.audit_seq)
        .unwrap();
    assert_eq!(audit["data"]["authorized"], false);
    k.stop().await;
}

fn minutes(m: i64) -> DateTime<Utc> {
    now() + TimeDelta::minutes(m)
}

fn web_taint(reference: &str) -> TaintInput {
    TaintInput {
        kind: TaintKind::Web,
        reference: reference.into(),
        call: None,
    }
}

/// `POST /v2/sessions` is idempotent by `client_ref` while its session is
/// open, also across a restart; a closed session's reference names a new
/// session; another origin under an open reference is refused (T03 §4.8).
#[tokio::test]
async fn a_client_ref_names_one_open_session_until_it_closes() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (web, new) = k
        .create_ref(SessionOrigin::Interactive, "lisa:sess_1")
        .await
        .unwrap();
    assert!(new);
    assert_eq!(
        k.create_ref(SessionOrigin::Interactive, "lisa:sess_1")
            .await
            .unwrap(),
        (web, false)
    );
    assert_eq!(k.svc.open_sessions().len(), 1);
    assert!(matches!(
        k.create_ref(SessionOrigin::Heartbeat, "lisa:sess_1").await,
        Err(SessionError::ClientRefInUse(r)) if r == "lisa:sess_1"
    ));
    // The reference survives a restart with its session.
    k.stop().await;
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    assert_eq!(
        k.create_ref(SessionOrigin::Interactive, "lisa:sess_1")
            .await
            .unwrap(),
        (web, false)
    );
    // Closed, it is free again.
    k.svc
        .close(Principal::Harness, web, None, now())
        .await
        .unwrap();
    let (again, new) = k
        .create_ref(SessionOrigin::Interactive, "lisa:sess_1")
        .await
        .unwrap();
    assert!(new);
    assert_ne!(again, web);
    k.stop().await;
}

/// Track C's fallback child: shim processes that open the same subagent
/// reference at once get one child and the parent lends one share (Q14 (b)).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_creates_for_one_client_ref_make_one_child_and_one_allocation() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (parent, _) = k
        .create_ref(SessionOrigin::Interactive, "lisa:sess_2")
        .await
        .unwrap();
    let mut racers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let svc = k.svc.clone();
        racers.spawn(async move { create_ref(&svc, sub(parent), "lisa:sess_2:subagent").await });
    }
    let mut ids = Vec::new();
    while let Some(r) = racers.join_next().await {
        ids.push(r.unwrap().unwrap());
    }
    let child = ids[0].0;
    assert!(ids.iter().all(|(id, _)| *id == child));
    assert_eq!(ids.iter().filter(|(_, new)| *new).count(), 1);
    let held = k.usage.allocations();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].1.child, child);
    assert_eq!(k.view(parent).await.children, [child]);
    k.stop().await;
}

/// A subagent with no record for `subagent_idle_close_seconds` is closed
/// and gives back what it did not use; one that is still active, or has an
/// open child, is kept. Its reference then names a new child with a new
/// share (Track C's fallback cycle, T03 §4.5).
#[tokio::test]
async fn an_idle_subagent_is_closed_and_gives_back_its_share() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let parent = k.create(SessionOrigin::Interactive).await.unwrap();
    let (idle, _) = k
        .create_ref(sub(parent), "lisa:sess_3:subagent")
        .await
        .unwrap();
    let busy = k.create(sub(parent)).await.unwrap();
    let middle = k.create(sub(parent)).await.unwrap();
    let leaf = k.create(sub(middle)).await.unwrap();
    k.spend(idle, 100).await;
    for id in [busy, leaf] {
        k.svc
            .taint(
                Principal::Harness,
                id,
                vec![web_taint("https://a.test/")],
                minutes(10),
            )
            .await
            .unwrap();
    }
    assert_eq!(k.svc.close_idle(minutes(14)).await.unwrap(), vec![]);
    // Fifteen minutes after its last record only `idle` qualifies: `busy`
    // and `leaf` wrote at minute 10, and `middle` still has `leaf`.
    let closed = k.svc.close_idle(minutes(16)).await.unwrap();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].session, idle);
    assert_eq!(closed[0].reason, CloseReason::Idle);
    assert_eq!(closed[0].closed_by, Principal::Kernel);
    assert!(k.svc.open_sessions().contains(&middle));
    // Its share went back at what it used; the others still hold theirs.
    assert!(k.usage.allocations().iter().all(|(_, a)| a.child != idle));
    assert_eq!(k.usage.allocations().len(), 3);
    // The parent is not a subagent and is never closed for idleness.
    assert!(k.svc.open_sessions().contains(&parent));
    // The shim's next command gets a new child with a new share.
    let (fresh, new) = k
        .create_ref(sub(parent), "lisa:sess_3:subagent")
        .await
        .unwrap();
    assert!(new);
    assert_ne!(fresh, idle);
    // Activity is read back from the logs after a restart.
    k.stop().await;
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let closed: BTreeSet<SessionId> = k
        .svc
        .close_idle(minutes(26))
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.session)
        .collect();
    assert_eq!(closed, BTreeSet::from([busy, leaf, middle, fresh]));
    assert_eq!(k.usage.allocations(), vec![]);
    assert_eq!(k.svc.open_sessions(), BTreeSet::from([parent]));
    // Zero turns it off.
    let off = SessionConfig {
        subagent_idle_close_seconds: 0,
        ..SessionConfig::default()
    };
    k.stop().await;
    let k = vol.run(Issuer::new(7), off).await;
    let child = k.create(sub(parent)).await.unwrap();
    assert_eq!(k.svc.close_idle(minutes(10_000)).await.unwrap(), vec![]);
    assert!(k.svc.open_sessions().contains(&child));
    k.stop().await;
}

/// Closing a parent closes its children with it and settles their shares
/// (Track C requirement 4).
#[tokio::test]
async fn closing_a_parent_closes_its_children_and_settles_their_shares() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let parent = k.create(SessionOrigin::Interactive).await.unwrap();
    let (child, _) = k
        .create_ref(sub(parent), "lisa:sess_4:subagent")
        .await
        .unwrap();
    k.spend(child, 40).await;
    let ack = k
        .svc
        .close(Principal::Harness, parent, None, now())
        .await
        .unwrap();
    assert_eq!(ack.cascade, [child]);
    assert_eq!(k.usage.allocations(), vec![]);
    let c = k.view(child).await;
    let p = k.view(parent).await;
    assert_eq!(c.closed.unwrap().reason, CloseReason::ParentClosed);
    assert_eq!(p.state, "closed");
    assert_eq!(p.usage, tokens(40));
    k.stop().await;
}

/// Review blocker 1 (#190): a reference whose session closed but stayed in
/// memory (its close failed after `closed` was written) is freed; the next
/// request gets a new session instead of looping forever.
#[tokio::test]
async fn a_reference_to_a_closed_session_still_in_memory_is_freed() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let parent = k.create(SessionOrigin::Interactive).await.unwrap();
    let (child, _) = k.create_ref(sub(parent), "lisa:p:subagent").await.unwrap();
    k.writer
        .faults()
        .fail_write_in
        .store(3, std::sync::atomic::Ordering::SeqCst);
    assert!(
        k.svc
            .close(Principal::Harness, child, None, now())
            .await
            .is_err()
    );
    assert!(k.svc.open_sessions().contains(&child));
    let again = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match k.create_ref(sub(parent), "lisa:p:subagent").await {
                Ok(found) => break found,
                // The writer recovers at its next probe.
                Err(SessionError::Store(_)) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(e) => panic!("{e}"),
            }
        }
    })
    .await
    .expect("the reference must not loop");
    assert!(again.1);
    assert_ne!(again.0, child);
    k.stop().await;
}

/// Review blocker 2 (#190): a lookup racing the idle close of its session
/// gets either that session or a new one, never a storage error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lookup_racing_an_idle_close_gets_a_session() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let parent = k.create(SessionOrigin::Interactive).await.unwrap();
    for round in 0..5 {
        let r = format!("lisa:race{round}:subagent");
        let (child, _) = k.create_ref(sub(parent), &r).await.unwrap();
        let svc = k.svc.clone();
        let closing = tokio::spawn(async move { svc.close_idle(minutes(16)).await });
        let (id, new) = k.create_ref(sub(parent), &r).await.unwrap();
        closing.await.unwrap().unwrap();
        assert!(id == child || new, "{round}");
    }
    k.stop().await;
}

/// Review minors (#190): a reference held with another mode is a
/// conflict; an idle subagent with work in flight is kept, and once the
/// work settles it closes and the parent pays exactly what it used.
#[tokio::test]
async fn idle_close_waits_for_work_in_flight() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let parent = k.create(SessionOrigin::Interactive).await.unwrap();
    let (child, _) = k.create_ref(sub(parent), "lisa:w:subagent").await.unwrap();
    let other_mode = k
        .svc
        .create(
            Principal::Harness,
            CreateSession {
                origin: sub(parent),
                requested_mode: Some(andromeda_core::PermissionMode::ReadOnly),
                client_ref: Some("lisa:w:subagent".into()),
            },
            now(),
        )
        .await;
    assert!(matches!(other_mode, Err(SessionError::ClientRefInUse(_))));
    k.spend(child, 100).await;
    let local = "local".parse().unwrap();
    let ModelCallGrant::Allowed { ticket, .. } = k
        .svc
        .model_call(child, &local, "small", tokens(50), now())
        .await
        .unwrap()
    else {
        panic!("the routed model was refused");
    };
    // A model request in flight: kept.
    assert_eq!(k.svc.close_idle(minutes(30)).await.unwrap(), vec![]);
    ticket
        .settle(tokens(20), SettledBy::Gateway, now())
        .await
        .unwrap();
    let closed = k.svc.close_idle(minutes(30)).await.unwrap();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].session, child);
    assert_eq!(k.usage.allocations(), vec![]);
    assert_eq!(k.view(parent).await.usage, tokens(120));
    k.stop().await;
}

/// Re-review (#190): an execution that started but never reported keeps a
/// subagent busy only until its own wall-time limit plus the grace period;
/// then the idle close takes it and releases its share.
#[tokio::test]
async fn a_lost_outcome_holds_a_subagent_only_for_its_time_limit() {
    let vol = Volume::new();
    let cfg = SessionConfig {
        subagent_idle_close_seconds: 30,
        ..SessionConfig::default()
    };
    let k = vol.run(Issuer::new(7), cfg).await;
    let parent = k.create(SessionOrigin::Interactive).await.unwrap();
    let child = k.create(sub(parent)).await.unwrap();
    let call = CallId::new();
    k.svc
        .authorize(
            Principal::Harness,
            child,
            request(call, json!([execute(&["test"], "none")])),
            now(),
        )
        .await
        .unwrap();
    let ExecLookup::Found(found) = k.svc.authorized_execute(child, call, now()).await.unwrap()
    else {
        panic!("the execution was not allowed");
    };
    assert!(
        k.svc
            .consume_execute(child, call, "exec-1".into(), now())
            .await
            .unwrap()
    );
    let limit = i64::from(found.constraints.limits.wall_seconds)
        + andromeda_runtime::sessions::EXEC_OUTCOME_GRACE_SECONDS;
    // Idle for longer than 30 seconds, but the execution may still run.
    let during = now() + TimeDelta::seconds(limit - 1);
    assert_eq!(k.svc.close_idle(during).await.unwrap(), vec![]);
    // Its limit has passed and nothing reported: closed and settled.
    let after = now() + TimeDelta::seconds(limit + 1);
    let closed = k.svc.close_idle(after).await.unwrap();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].session, child);
    assert_eq!(k.usage.allocations(), vec![]);
    k.stop().await;
}

const NONE: [SessionId; 0] = [];
const NO_SOURCES: [&str; 0] = [];

fn hours(h: i64) -> DateTime<Utc> {
    now() + TimeDelta::hours(h)
}

fn sources(view: &andromeda_runtime::sessions::FullView) -> Vec<String> {
    view.taint
        .sources
        .iter()
        .map(|s| s.reference.clone())
        .collect()
}

async fn create_ref_at(
    k: &Kernel,
    client_ref: &str,
    at: DateTime<Utc>,
) -> Result<(SessionId, bool), SessionError> {
    let created = k
        .svc
        .create(
            Principal::Harness,
            CreateSession {
                origin: SessionOrigin::Interactive,
                requested_mode: None,
                client_ref: Some(client_ref.into()),
            },
            at,
        )
        .await?;
    Ok((full(&created.view).id, created.new))
}

async fn taint_at(k: &Kernel, id: SessionId, reference: &str, at: DateTime<Utc>) -> TaintAck {
    k.svc
        .taint(Principal::Harness, id, vec![web_taint(reference)], at)
        .await
        .unwrap()
}

fn audit_records(vol: &Volume) -> Vec<serde_json::Value> {
    std::fs::read_dir(vol.audit_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl") && !p.ends_with("anchors.jsonl"))
        .flat_map(|p| {
            fs_read(&p)
                .lines()
                .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
}

fn links_dir(vol: &Volume) -> PathBuf {
    vol.paths.open_sessions().parent().unwrap().join("links")
}

/// Option B (T03 §4.8, §4.9.4 step 1): an expired Web session (a
/// `client_ref`, no parent) is closed by the kernel with its subagents
/// first; the next `POST /v2/sessions` under the same reference creates a
/// successor that starts with all of its taint, names it, and inherits no
/// budget, grants or children. Both sides are in the audit.
#[tokio::test]
async fn an_expired_web_session_is_continued_with_all_its_taint() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (web, _) = create_ref_at(&k, "web:conv_1", now()).await.unwrap();
    let child = k.create(sub(web)).await.unwrap();
    taint_at(&k, web, "https://a.test/", now()).await;
    taint_at(&k, web, "https://b.test/", now()).await;
    // Reaches `web` through upward propagation.
    taint_at(&k, child, "https://c.test/", now()).await;
    let report = k.svc.maintain(minutes(5)).await.unwrap();
    assert_eq!(report.expired, NONE);
    // Interactive envelopes last 12 hours.
    let report = k.svc.maintain(hours(13)).await.unwrap();
    assert!(report.expired.contains(&web), "{report:?}");
    assert_eq!(k.svc.open_sessions(), BTreeSet::new());
    assert_eq!(k.view(child).await.state, "closed");
    assert_eq!(
        k.view(web).await.closed.unwrap().reason,
        CloseReason::Expired
    );
    let (next, new) = create_ref_at(&k, "web:conv_1", hours(13)).await.unwrap();
    assert!(new);
    assert_ne!(next, web);
    let (fresh, _) = create_ref_at(&k, "web:other", hours(13)).await.unwrap();
    let n = k.view(next).await;
    let f = k.view(fresh).await;
    assert_eq!(
        sources(&n),
        ["https://a.test/", "https://b.test/", "https://c.test/"]
    );
    assert_eq!(n.predecessor, Some(web));
    assert_eq!(n.children, NONE);
    // A new conversation's budget and grants, nothing carried over.
    assert_eq!(n.budget, f.budget);
    assert_eq!(n.envelope.grants.len(), f.envelope.grants.len());
    assert_eq!((n.usage.clone(), n.calls_total), (Usage::default(), 0));
    assert_eq!(f.predecessor, None);
    assert_eq!(sources(&f), NO_SOURCES);
    assert_eq!(k.view(web).await.successor, Some(next));
    // The reference names the successor now.
    assert_eq!(
        create_ref_at(&k, "web:conv_1", hours(13)).await.unwrap(),
        (next, false)
    );
    k.stop().await;
    let audit = audit_records(&vol);
    let created = audit
        .iter()
        .find(|r| r["kind"] == "session.created" && r["session"] == json!(next))
        .unwrap();
    assert_eq!(created["data"]["predecessor"], json!(web));
    assert_eq!(created["data"]["inherited_taint"], 3);
    let closed = audit
        .iter()
        .find(|r| r["kind"] == "session.closed" && r["session"] == json!(web))
        .unwrap();
    assert_eq!(closed["data"]["reason"], "expired");
    assert_eq!(closed["data"]["client_ref"], "web:conv_1");
    // Everything is read back from the logs after a restart.
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let n = k.view(next).await;
    assert_eq!(n.predecessor, Some(web));
    assert_eq!(sources(&n).len(), 3);
    k.stop().await;
}

/// The link is written before the predecessor's `closed` record and
/// outlives its log: a restart, and the retention that deletes the closed
/// session, change nothing; the successor still starts tainted.
#[tokio::test]
async fn the_link_is_written_first_and_outlives_the_closed_log() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (web, _) = create_ref_at(&k, "web:conv_2", now()).await.unwrap();
    taint_at(&k, web, "https://a.test/", now()).await;
    // The `closed` write fails: the link is already there, the session
    // is still open (and still holds its reference).
    k.writer
        .faults()
        .fail_write_in
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let report = k.svc.maintain(hours(13)).await.unwrap();
    assert!(
        report
            .failed
            .iter()
            .any(|f| f.step == "expire" && f.session == Some(web)),
        "{report:?}"
    );
    let link = k.dirs.read_link("web:conv_2").unwrap().unwrap();
    assert_eq!(link.predecessor, Some(web));
    assert!(k.svc.open_sessions().contains(&web));
    let report = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let r = k.svc.maintain(hours(13)).await.unwrap();
            if r.failed.is_empty() {
                break r;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the writer recovers");
    assert_eq!(report.expired, [web]);
    k.stop().await;
    // Eight days later the closed session is gone; its link is not.
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let later = hours(13) + TimeDelta::days(8);
    assert_eq!(k.svc.maintain(later).await.unwrap().deleted_closed, [web]);
    let (next, new) = create_ref_at(&k, "web:conv_2", later).await.unwrap();
    assert!(new);
    let n = k.view(next).await;
    assert_eq!(sources(&n), ["https://a.test/"]);
    assert_eq!(n.predecessor, Some(web));
    k.stop().await;
}

/// Fail closed: a link that cannot be read (garbage, or no permission)
/// refuses the successor with a storage error (503) and creates nothing;
/// a reference with no link at all is a new conversation and starts clean.
#[tokio::test]
async fn a_link_that_cannot_be_read_refuses_the_successor() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (web, _) = create_ref_at(&k, "web:conv_3", now()).await.unwrap();
    taint_at(&k, web, "https://a.test/", now()).await;
    k.svc.maintain(hours(13)).await.unwrap();
    let link = std::fs::read_dir(links_dir(&vol))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "json"))
        .unwrap();
    let good = std::fs::read(&link).unwrap();
    std::fs::write(&link, b"{\"v\":1,").unwrap();
    assert!(matches!(
        create_ref_at(&k, "web:conv_3", hours(13)).await,
        Err(SessionError::Store(_))
    ));
    assert_eq!(k.svc.open_sessions(), BTreeSet::new());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(&link, &good).unwrap();
        std::fs::set_permissions(&link, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads it anyway; everyone else gets an I/O error.
        if std::fs::read(&link).is_err() {
            assert!(matches!(
                create_ref_at(&k, "web:conv_3", hours(13)).await,
                Err(SessionError::Store(_))
            ));
            assert_eq!(k.svc.open_sessions(), BTreeSet::new());
        }
        std::fs::set_permissions(&link, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::write(&link, &good).unwrap();
    let (next, _) = create_ref_at(&k, "web:conv_3", hours(13)).await.unwrap();
    assert_eq!(sources(&k.view(next).await), ["https://a.test/"]);
    let (other, _) = create_ref_at(&k, "web:conv_4", hours(13)).await.unwrap();
    let o = k.view(other).await;
    assert_eq!(sources(&o), NO_SOURCES);
    assert_eq!(o.predecessor, None);
    k.stop().await;
}

/// Every Web reference has a link from its first session's creation on,
/// so a missing one was deleted by an operator, which restarts the
/// conversation clean (T03 §4.8): late taint of the closed session stays
/// in its own log, passes nothing on and makes no link; the next session
/// under the reference starts clean.
#[tokio::test]
async fn a_deleted_link_restarts_the_conversation_clean() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (web, _) = create_ref_at(&k, "web:conv_16", now()).await.unwrap();
    taint_at(&k, web, "https://a.test/", now()).await;
    k.svc
        .close(Principal::Harness, web, None, now())
        .await
        .unwrap();
    assert!(k.dirs.read_link("web:conv_16").unwrap().is_some());
    for link in std::fs::read_dir(links_dir(&vol)).unwrap() {
        std::fs::remove_file(link.unwrap().path()).unwrap();
    }
    let late = taint_at(&k, web, "https://late.test/", now()).await;
    assert_eq!(late.propagated_to, NONE);
    assert_eq!(k.dirs.read_link("web:conv_16").unwrap(), None);
    assert_eq!(
        sources(&k.view(web).await),
        ["https://a.test/", "https://late.test/"]
    );
    let (next, new) = create_ref_at(&k, "web:conv_16", now()).await.unwrap();
    assert!(new);
    let n = k.view(next).await;
    assert_eq!(sources(&n), NO_SOURCES);
    assert_eq!(n.predecessor, None);
    // It is the reference's first session again: the link is its marker.
    let marker = k.dirs.read_link("web:conv_16").unwrap().unwrap();
    assert_eq!((marker.predecessor, marker.successor), (None, Some(next)));
    k.stop().await;
}

/// Late taint of an expired session is never dropped: before a successor
/// exists the link takes it, after that the successor gets it too
/// (`via_predecessor`); when the successor expires in turn, the next one
/// starts with everything.
#[tokio::test]
async fn late_taint_of_an_expired_session_reaches_its_successors() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (web, _) = create_ref_at(&k, "web:conv_5", now()).await.unwrap();
    taint_at(&k, web, "https://a.test/", now()).await;
    k.svc.maintain(hours(13)).await.unwrap();
    taint_at(&k, web, "https://late1.test/", hours(13)).await;
    let (next, _) = create_ref_at(&k, "web:conv_5", hours(13)).await.unwrap();
    assert_eq!(
        sources(&k.view(next).await),
        ["https://a.test/", "https://late1.test/"]
    );
    let ack = taint_at(&k, web, "https://late2.test/", hours(14)).await;
    assert_eq!(ack.propagated_to, [next]);
    assert_eq!(
        sources(&k.view(next).await),
        [
            "https://a.test/",
            "https://late1.test/",
            "https://late2.test/"
        ]
    );
    let log = fs_read(&k.dirs.open_dir(next).join("events.jsonl"));
    assert!(
        log.contains(&format!("\"via_predecessor\":\"{web}\"")),
        "{log}"
    );
    // The successor expires too; its own successor gets the whole chain.
    let report = k.svc.maintain(hours(26)).await.unwrap();
    assert_eq!(report.expired, [next]);
    taint_at(&k, web, "https://late3.test/", hours(26)).await;
    let (third, _) = create_ref_at(&k, "web:conv_5", hours(26)).await.unwrap();
    let t = k.view(third).await;
    assert_eq!(t.predecessor, Some(next));
    assert_eq!(
        sources(&t),
        [
            "https://a.test/",
            "https://late1.test/",
            "https://late2.test/",
            "https://late3.test/"
        ]
    );
    k.stop().await;
}

/// Coordinator (review of option B): a `client_ref` names one
/// conversation, so whatever closed its session (the harness, the
/// operator, expiry), the next session under it inherits all of the
/// taint. Only a new reference starts clean.
#[tokio::test]
async fn any_close_hands_the_taint_on() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (first, _) = create_ref_at(&k, "web:conv_6", now()).await.unwrap();
    taint_at(&k, first, "https://a.test/", now()).await;
    k.svc
        .close(Principal::Harness, first, None, now())
        .await
        .unwrap();
    let (second, new) = create_ref_at(&k, "web:conv_6", now()).await.unwrap();
    assert!(new);
    let s2 = k.view(second).await;
    assert_eq!(s2.predecessor, Some(first));
    assert_eq!(sources(&s2), ["https://a.test/"]);
    taint_at(&k, second, "https://b.test/", now()).await;
    k.svc
        .close(Principal::Operator, second, None, now())
        .await
        .unwrap();
    // Late taint after a harness close still reaches the conversation.
    taint_at(&k, first, "https://late.test/", now()).await;
    let (third, _) = create_ref_at(&k, "web:conv_6", now()).await.unwrap();
    let s3 = k.view(third).await;
    assert_eq!(s3.predecessor, Some(second));
    assert_eq!(
        sources(&s3),
        ["https://a.test/", "https://b.test/", "https://late.test/"]
    );
    assert_eq!(
        k.view(first).await.closed.unwrap().reason,
        CloseReason::Harness
    );
    let (other, _) = create_ref_at(&k, "web:conv_6b", now()).await.unwrap();
    assert_eq!(sources(&k.view(other).await), NO_SOURCES);
    k.stop().await;
}

/// Fail closed: a Web session whose log fails a check cannot hand on its
/// taint, so the next session under its reference starts with an
/// `unknown` source naming it, never clean.
#[tokio::test]
async fn a_corrupt_web_session_leaves_its_reference_tainted() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (web, _) = create_ref_at(&k, "web:conv_7", now()).await.unwrap();
    k.stop().await;
    // Another key: the envelope no longer verifies, the session is corrupt.
    let k = vol.run(Issuer::new(8), SessionConfig::default()).await;
    let (next, new) = create_ref_at(&k, "web:conv_7", now()).await.unwrap();
    assert!(new);
    assert!(matches!(
        k.svc.get(Principal::Operator, web, 20).await.unwrap(),
        SessionView::Corrupt { .. }
    ));
    let n = k.view(next).await;
    assert_eq!(n.predecessor, Some(web));
    assert_eq!(n.taint.sources.len(), 1);
    assert_eq!(n.taint.sources[0].kind, TaintKind::Unknown);
    assert!(n.taint.sources[0].reference.contains(&web.to_string()));
    k.stop().await;
}

/// A create under the reference of an expired session never gets that
/// session back: it closes it (with its link) and creates the successor.
/// Creates racing each other and `maintain` make exactly one successor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creates_racing_an_expiry_make_one_successor() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    for round in 0..4 {
        let r = format!("web:race{round}");
        let (web, _) = create_ref_at(&k, &r, now()).await.unwrap();
        let child = k.create(sub(web)).await.unwrap();
        taint_at(&k, child, "https://a.test/", now()).await;
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let svc = k.svc.clone();
            let r = r.clone();
            tasks.push(tokio::spawn(async move {
                let created = svc
                    .create(
                        Principal::Harness,
                        CreateSession {
                            origin: SessionOrigin::Interactive,
                            requested_mode: None,
                            client_ref: Some(r),
                        },
                        hours(13),
                    )
                    .await
                    .unwrap();
                (full(&created.view).id, created.new)
            }));
        }
        if round % 2 == 0 {
            k.svc.maintain(hours(13)).await.unwrap();
        }
        let mut got = Vec::new();
        for t in tasks {
            got.push(t.await.unwrap());
        }
        let ids: BTreeSet<SessionId> = got.iter().map(|g| g.0).collect();
        assert_eq!(ids.len(), 1, "round {round}: {got:?}");
        let next = *ids.first().unwrap();
        assert_ne!(next, web);
        assert_eq!(got.iter().filter(|g| g.1).count(), 1, "round {round}");
        assert_eq!(
            k.view(web).await.closed.unwrap().reason,
            CloseReason::Expired
        );
        assert_eq!(k.view(child).await.state, "closed");
        assert_eq!(sources(&k.view(next).await), ["https://a.test/"]);
        assert!(!k.svc.open_sessions().contains(&web));
    }
    k.stop().await;
}

/// T03 §10 item 4, #468 review: `GET /v2/sessions` lists the open sessions
/// from the index in memory, oldest first: an evicted session is listed
/// (with taint added before it left) and stays evicted; after a restart,
/// before any session is loaded, the list is the same; a closed session is
/// not listed; only the operator and the host may list (as the endpoint
/// table says), not the harness, the kernel or the viewer.
#[tokio::test]
async fn the_list_reads_the_index_and_loads_nothing() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let quiet = k.create(SessionOrigin::Interactive).await.unwrap();
    k.svc
        .taint(
            Principal::Harness,
            quiet,
            vec![web_taint("https://a.test/")],
            now(),
        )
        .await
        .unwrap();
    let active = full(
        &k.svc
            .create(
                Principal::Harness,
                CreateSession {
                    origin: SessionOrigin::Interactive,
                    requested_mode: None,
                    client_ref: None,
                },
                minutes(8),
            )
            .await
            .unwrap()
            .view,
    )
    .id;
    assert_eq!(k.svc.maintain(minutes(11)).await.unwrap().evicted, [quiet]);
    assert!(k.svc.state_in_memory(quiet).await.is_none(), "evicted");
    let listed = |k: &Kernel| {
        k.svc
            .list(Principal::Operator)
            .unwrap()
            .into_iter()
            .map(|s| (s.id, s.tainted, s.parent, s.generation.get()))
            .collect::<Vec<_>>()
    };
    let want = vec![(quiet, true, None, 1), (active, false, None, 1)];
    assert_eq!(listed(&k), want);
    assert_eq!(k.svc.list(Principal::Host).unwrap().len(), 2);
    assert!(
        k.svc.state_in_memory(quiet).await.is_none(),
        "listing loaded nothing"
    );
    for by in [Principal::Harness, Principal::Kernel, Principal::Viewer] {
        assert!(
            matches!(k.svc.list(by), Err(SessionError::Forbidden)),
            "{by:?}"
        );
    }
    k.stop().await;
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    assert!(
        k.svc.state_in_memory(quiet).await.is_none(),
        "not loaded at start"
    );
    assert_eq!(listed(&k), want, "from startup recovery's index");
    k.svc
        .close(Principal::Harness, quiet, None, minutes(12))
        .await
        .unwrap();
    assert_eq!(listed(&k), vec![(active, false, None, 1)]);
    k.stop().await;
}

/// T03 §4.9.4 step 5: a session without a record for
/// `idle_evict_seconds` leaves memory with a checkpoint at its head and
/// loads again on its next request with nothing lost.
#[tokio::test]
async fn maintain_evicts_idle_sessions_and_loads_them_again() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let quiet = k.create(SessionOrigin::Interactive).await.unwrap();
    let active = k.create(SessionOrigin::Interactive).await.unwrap();
    for (id, at, host) in [(quiet, now(), "a"), (active, minutes(8), "b")] {
        k.svc
            .taint(
                Principal::Harness,
                id,
                vec![web_taint(&format!("https://{host}.test/"))],
                at,
            )
            .await
            .unwrap();
    }
    assert_eq!(k.svc.maintain(minutes(9)).await.unwrap().evicted, NONE);
    assert_eq!(k.svc.maintain(minutes(11)).await.unwrap().evicted, [quiet]);
    assert_eq!(k.svc.maintain(minutes(12)).await.unwrap().evicted, NONE);
    // The writer let go of the log, and the checkpoint is at its head.
    let loaded = k.dirs.load(quiet).unwrap();
    assert!(loaded.from_checkpoint);
    assert_eq!(loaded.replayed, 0);
    drop(loaded);
    // Still open; the next request loads it and writes on the same chain.
    assert!(k.svc.open_sessions().contains(&quiet));
    k.svc
        .taint(
            Principal::Harness,
            quiet,
            vec![web_taint("https://c.test/")],
            minutes(13),
        )
        .await
        .unwrap();
    assert_eq!(
        sources(&k.view(quiet).await),
        ["https://a.test/", "https://c.test/"]
    );
    k.stop().await;
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    assert_eq!(
        sources(&k.view(quiet).await),
        ["https://a.test/", "https://c.test/"]
    );
    k.stop().await;
}

/// T03 §4.9.4 step 3 runs every minute: a closed session's checkpoint (its
/// whole state) is read for its closing time once, and again only when the
/// file changed. Seen by damaging it without changing its time or size:
/// without a checkpoint the directory's time counts, set here to one that
/// is not due.
#[tokio::test]
async fn maintain_reads_a_closed_checkpoint_once() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let mut ids = Vec::new();
    for _ in 0..2 {
        let id = k.create(SessionOrigin::Interactive).await.unwrap();
        k.svc
            .close(Principal::Harness, id, None, now())
            .await
            .unwrap();
        ids.push(id);
    }
    assert_eq!(
        k.svc.maintain(minutes(1)).await.unwrap().deleted_closed,
        NONE
    );
    let set_time = |path: &Path, at: std::time::SystemTime| {
        std::fs::File::open(path).unwrap().set_modified(at).unwrap();
    };
    for (id, touched) in ids.iter().zip([false, true]) {
        let dir = k.dirs.closed_dir(*id);
        let checkpoint = dir.join("checkpoint.json");
        let meta = std::fs::metadata(&checkpoint).unwrap();
        let size = usize::try_from(meta.len()).unwrap();
        std::fs::write(&checkpoint, vec![b'x'; size]).unwrap();
        let mut at = meta.modified().unwrap();
        if touched {
            at += std::time::Duration::from_secs(1);
        }
        set_time(&checkpoint, at);
        set_time(&dir, (now() + TimeDelta::days(30)).into());
    }
    let later = now() + TimeDelta::days(7) + TimeDelta::seconds(90);
    let report = k.svc.maintain(later).await.unwrap();
    assert_eq!(report.deleted_closed, [ids[0]]);
    assert!(k.dirs.closed_dir(ids[1]).exists());
    k.stop().await;
}

/// Deleting a closed session is slow on a slow disk: `maintain` does it on
/// the blocking pool, and other requests go on meanwhile (here on the only
/// async thread there is).
#[tokio::test]
async fn maintain_deletes_without_holding_an_async_thread() {
    use std::sync::mpsc;
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    k.svc
        .close(Principal::Harness, id, None, now())
        .await
        .unwrap();
    let (entered, mut deleting) = tokio::sync::mpsc::unbounded_channel();
    let (go_on, wait) = mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let went_on = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&went_on);
    let name = id.to_string();
    andromeda_runtime::sessions::on_delete_closed_between(Some(Box::new(move |doomed| {
        // Other tests of this binary delete too.
        if doomed.to_string_lossy().ends_with(&name) {
            let _ = entered.send(());
            let answered = wait
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(10));
            *seen.lock().unwrap() = Some(answered.is_ok());
        }
    })));
    let later = now() + TimeDelta::days(8);
    let (report, ()) = tokio::join!(k.svc.maintain(later), async {
        deleting.recv().await;
        k.create(SessionOrigin::Interactive).await.unwrap();
        let _ = go_on.send(());
    });
    andromeda_runtime::sessions::on_delete_closed_between(None);
    assert_eq!(report.unwrap().deleted_closed, [id]);
    assert_eq!(*went_on.lock().unwrap(), Some(true));
    k.stop().await;
}

/// T03 §4.9.4 step 3: closed sessions older than `retain_closed_days` are
/// deleted, and the oldest while `closed/` is over
/// `retain_closed_max_bytes`.
#[tokio::test]
async fn maintain_deletes_closed_sessions_past_retention() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let mut ids = Vec::new();
    for m in 0..3 {
        let id = k.create(SessionOrigin::Interactive).await.unwrap();
        k.svc
            .close(Principal::Harness, id, None, minutes(m))
            .await
            .unwrap();
        ids.push(id);
    }
    let inventory = k.dirs.closed_inventory().unwrap();
    assert_eq!(inventory.iter().map(|e| e.id).collect::<Vec<_>>(), ids);
    assert_eq!(inventory[0].at, now());
    assert!(inventory.iter().all(|e| e.bytes > 0));
    assert_eq!(
        k.svc.maintain(minutes(3)).await.unwrap().deleted_closed,
        NONE
    );
    let cap = inventory[1].bytes + inventory[2].bytes;
    k.stop().await;
    let capped = SessionConfig {
        retain_closed_max_bytes: cap,
        ..SessionConfig::default()
    };
    let k = vol.run(Issuer::new(7), capped).await;
    let report = k.svc.maintain(minutes(4)).await.unwrap();
    assert_eq!(report.deleted_closed, [ids[0]]);
    assert!(matches!(
        k.svc.get(Principal::Operator, ids[0], 20).await,
        Err(SessionError::NotFound(_))
    ));
    assert_eq!(k.view(ids[1]).await.state, "closed");
    // Seven days after its close a session goes, whatever the size.
    let later = now() + TimeDelta::days(7) + TimeDelta::seconds(90);
    let report = k.svc.maintain(later).await.unwrap();
    assert_eq!(report.deleted_closed, [ids[1]]);
    assert_eq!(k.view(ids[2]).await.state, "closed");
    k.stop().await;
}

/// Directories made read-only for a while, so what writes in them fails as
/// on a read-only or faulty volume. Not for root, which writes anyway.
struct ReadOnly(Vec<PathBuf>);

impl ReadOnly {
    /// `None` for root.
    fn new(dirs: &[PathBuf]) -> Option<Self> {
        if rustix::process::geteuid().is_root() {
            return None;
        }
        Self::set(dirs, 0o500);
        Some(Self(dirs.to_vec()))
    }

    fn set(dirs: &[PathBuf], mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        for dir in dirs {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    }
}

impl Drop for ReadOnly {
    fn drop(&mut self) {
        Self::set(&self.0, 0o700);
    }
}

/// A close that fails once the writer has let go of the log (its
/// checkpoint cannot be written, or its directory not moved) can be
/// finished: by the same close again, by a creation under the session's
/// `client_ref`, by its parent's close, and by `maintain`. The writer no
/// longer has the log then, so what was in memory must not be used again
/// (every retry failed with `UnknownLog` until a restart).
#[tokio::test]
async fn a_close_that_could_not_file_the_session_is_finished_by_a_retry() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    // A checkpoint is written in the session's own directory; the move
    // needs `closed/`.
    let places = |id: SessionId| {
        [
            ("checkpoint", k.dirs.open_dir(id)),
            ("move", vol.paths.closed_sessions()),
        ]
    };
    let refused = async |id: SessionId, by: Principal, dir: &Path| {
        let read_only = ReadOnly::new(&[dir.to_owned()])?;
        let err = k.svc.close(by, id, None, now()).await.unwrap_err();
        assert!(matches!(err, SessionError::Store(_)), "{err:?}");
        drop(read_only);
        // Its `closed` record is on disk; the session is still in `open/`.
        assert!(k.dirs.open_dir(id).exists());
        assert!(!k.dirs.closed_dir(id).exists());
        Some(())
    };
    for n in 0..2 {
        // Again.
        let id = k.create(SessionOrigin::Interactive).await.unwrap();
        let (what, dir) = places(id)[n].clone();
        if refused(id, Principal::Harness, &dir).await.is_none() {
            return; // root
        }
        let ack = k
            .svc
            .close(Principal::Harness, id, None, minutes(1))
            .await
            .unwrap_or_else(|e| panic!("{what}: {e:?}"));
        assert_eq!((ack.session, ack.closed_at), (id, now()), "{what}");
        assert_eq!(k.view(id).await.state, "closed", "{what}");
        assert!(!k.svc.is_open(id), "{what}");

        // By reference: closed, then a new session.
        let key = format!("web:{what}");
        let (old, _) = k
            .create_ref(SessionOrigin::Interactive, &key)
            .await
            .unwrap();
        let (_, dir) = places(old)[n].clone();
        refused(old, Principal::Harness, &dir).await.unwrap();
        let (next, new) = k
            .create_ref(SessionOrigin::Interactive, &key)
            .await
            .unwrap_or_else(|e| panic!("{what}: {e:?}"));
        assert!(new && next != old, "{what}");
        assert_eq!(k.view(old).await.state, "closed", "{what}");

        // Its parent's close.
        let parent = k.create(SessionOrigin::Interactive).await.unwrap();
        let child = k.create(sub(parent)).await.unwrap();
        let (_, dir) = places(child)[n].clone();
        refused(child, Principal::Harness, &dir).await.unwrap();
        let ack = k
            .svc
            .close(Principal::Harness, parent, None, now())
            .await
            .unwrap_or_else(|e| panic!("{what}: {e:?}"));
        assert_eq!(ack.cascade, [child], "{what}");
        assert_eq!(k.view(child).await.state, "closed", "{what}");

        // `maintain`, though the session is no longer in memory.
        let id = k.create(SessionOrigin::Interactive).await.unwrap();
        let (_, dir) = places(id)[n].clone();
        refused(id, Principal::Harness, &dir).await.unwrap();
        assert!(k.svc.state_in_memory(id).await.is_none(), "{what}");
        let report = k.svc.maintain(now()).await.unwrap();
        assert!(report.failed.is_empty(), "{what}: {report:?}");
        assert_eq!(report.finished, [id], "{what}");
        assert_eq!(k.view(id).await.state, "closed", "{what}");
    }
    k.stop().await;
}

/// T03 §4.9.4 step 2: a close that failed after its `closed` record is
/// finished by `maintain` (share released, directory moved); one whose
/// `closed` never reached the disk is not: the session stays open.
#[tokio::test]
async fn maintain_finishes_only_closes_that_reached_the_disk() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let parent = k.create(SessionOrigin::Interactive).await.unwrap();
    let child = k.create(sub(parent)).await.unwrap();
    let retry = async || {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let r = k.svc.maintain(now()).await.unwrap();
                if r.failed.is_empty() {
                    break r;
                }
                // The writer recovers at its next probe.
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the writer recovers")
    };
    // The first write of the close fails: nothing of it is on disk.
    k.writer
        .faults()
        .fail_write_in
        .store(1, std::sync::atomic::Ordering::SeqCst);
    assert!(
        k.svc
            .close(Principal::Harness, child, None, now())
            .await
            .is_err()
    );
    // Once the writer is back the session is read from its log: open.
    tokio::time::timeout(Duration::from_secs(10), async {
        while k
            .svc
            .taint(
                Principal::Harness,
                parent,
                vec![web_taint("https://a.test/")],
                now(),
            )
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the writer recovers");
    let report = retry().await;
    assert!(report.finished.is_empty(), "{report:?}");
    assert_eq!(k.view(child).await.state, "open");
    // Now `closed` and its audit record are written; the release fails.
    k.writer
        .faults()
        .fail_write_in
        .store(3, std::sync::atomic::Ordering::SeqCst);
    assert!(
        k.svc
            .close(Principal::Harness, child, None, now())
            .await
            .is_err()
    );
    assert!(k.svc.open_sessions().contains(&child));
    let report = retry().await;
    assert_eq!(report.finished, [child], "{report:?}");
    assert_eq!(report.expired, NONE);
    let c = k.view(child).await;
    assert_eq!(c.closed.unwrap().reason, CloseReason::Harness);
    assert_eq!(k.usage.allocations(), vec![]);
    assert_eq!(k.svc.open_sessions(), BTreeSet::from([parent]));
    k.stop().await;
}

/// Review (#205): every maintenance step runs on its own. With the writer
/// failed, the expiry close fails and is reported, and retention (which
/// needs no writer) still deletes what is due.
#[tokio::test]
async fn a_failing_step_does_not_stop_the_others() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let old = k.create(SessionOrigin::Interactive).await.unwrap();
    k.svc
        .close(Principal::Harness, old, None, now())
        .await
        .unwrap();
    let open = k.create(SessionOrigin::Interactive).await.unwrap();
    k.writer
        .faults()
        .fail_write_in
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let later = now() + TimeDelta::days(8);
    let report = k.svc.maintain(later).await.unwrap();
    assert!(
        report
            .failed
            .iter()
            .any(|f| f.step == "expire" && f.session == Some(open)),
        "{report:?}"
    );
    assert_eq!(report.deleted_closed, [old]);
    // The writer recovers at its next probe; stopping before that would
    // end it in the failed state.
    tokio::time::timeout(Duration::from_secs(10), async {
        while k.writer.failure().is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the writer recovers");
    k.stop().await;
}

/// Review (#205): retention never deletes a closed session whose log the
/// writer still holds (a late append whose release failed).
#[tokio::test]
async fn retention_skips_a_log_the_writer_still_holds() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    k.svc
        .close(Principal::Harness, id, None, now())
        .await
        .unwrap();
    k.writer
        .add_log(log_id(id), k.dirs.reopen_closed(id).unwrap())
        .await
        .unwrap();
    let later = now() + TimeDelta::days(8);
    assert_eq!(k.svc.maintain(later).await.unwrap().deleted_closed, NONE);
    assert!(k.dirs.closed_dir(id).exists());
    k.writer.remove_log(log_id(id)).await.unwrap();
    assert_eq!(k.svc.maintain(later).await.unwrap().deleted_closed, [id]);
    assert!(!k.dirs.closed_dir(id).exists());
    k.stop().await;
}

/// T04-10: a broker that will not ask (F04 §3.4: the cooldown after a
/// person refused the same actions, or the caps) makes the call a Deny
/// with its reason, not a 503, and no approval is named.
#[tokio::test]
async fn a_refused_approval_request_denies_the_call() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    k.approvals
        .cooldown
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let decision = k
        .svc
        .authorize(
            Principal::Harness,
            id,
            request(CallId::new(), json!([execute(&["test"], "full")])),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(decision.effect, Effect::Deny);
    assert!(
        codes(&decision).contains(&"approval_denied".to_owned()),
        "{decision:?}"
    );
    assert_eq!(decision.approval, None);
    assert_eq!(decision.constraints, None);
    k.stop().await;
}

fn taint_refs(view: &andromeda_runtime::sessions::FullView) -> Vec<String> {
    view.taint
        .sources
        .iter()
        .map(|s| s.reference.clone())
        .collect()
}

/// Pretends one secret is stored: `openai_api_key`.
struct OneSecret;

const LEAKED: &str = "sk-live-0123456789abcdef";

impl SecretScan for OneSecret {
    fn secrets_in(&self, text: &str) -> Vec<String> {
        if text.contains(LEAKED) {
            vec!["openai_api_key".into()]
        } else {
            vec![]
        }
    }
}

/// T04-5, T03 §4.13: harness text that contains a stored secret (taint
/// reference, call summary, outcome error and evidence, close message) is
/// replaced by `[REDACTED:<name>]` before it reaches a session log, the
/// audit chain or an approval request; the value is nowhere on disk.
#[tokio::test]
async fn stored_secrets_never_reach_the_logs_or_the_audit() {
    let vol = Volume::new();
    let k = vol
        .run_with(
            Issuer::new(7),
            SessionConfig::default(),
            Arc::new(OneSecret),
        )
        .await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    k.svc
        .taint(
            Principal::Harness,
            id,
            vec![web_taint(&format!("https://x.test/?key={LEAKED}"))],
            now(),
        )
        .await
        .unwrap();
    assert_eq!(taint_refs(&k.view(id).await), ["[REDACTED:openai_api_key]"]);
    let call = CallId::new();
    let mut req = request(call, json!([execute(&["test"], "full")]));
    req.summary = format!("export KEY={LEAKED}");
    k.svc
        .authorize(Principal::Harness, id, req, now())
        .await
        .unwrap();
    let asked = k.approvals.asked.lock().unwrap().clone();
    assert!(asked.iter().all(|(_, a)| !a.summary.contains(LEAKED)));
    let mut out = report(call, OutcomeStatus::Failed);
    out.error = Some(format!("401 for key {LEAKED}"));
    out.evidence = vec![andromeda_core::Evidence {
        kind: "log".into(),
        summary: format!("token={LEAKED}"),
        attributes: BTreeMap::from([("header".into(), format!("Bearer {LEAKED}"))]),
    }];
    k.svc
        .record_outcome(Principal::Harness, id, out, now())
        .await
        .unwrap();
    k.svc
        .close(
            Principal::Harness,
            id,
            Some(format!("leaked {LEAKED}")),
            now(),
        )
        .await
        .unwrap();
    let v = k.view(id).await;
    assert_eq!(
        v.closed.unwrap().message.as_deref(),
        Some("[REDACTED:openai_api_key]")
    );
    k.stop().await;
    let mut seen = 0;
    for entry in walk(vol.dir.path()) {
        let text = String::from_utf8_lossy(&std::fs::read(&entry).unwrap()).into_owned();
        assert!(
            !text.contains(LEAKED),
            "{} holds the secret",
            entry.display()
        );
        seen += text.matches("[REDACTED:openai_api_key]").count();
    }
    assert!(seen >= 6, "{seen}");
}

/// Review (#218): input stored as it is (a call's actions and tool, a
/// `client_ref`, an origin's name, an outcome's execution ID) is refused
/// with 400 when it carries a stored secret, before anything is written;
/// the value is nowhere on disk afterwards.
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "each refused field in turn")]
async fn stored_secrets_in_actions_and_identifiers_are_refused() {
    let vol = Volume::new();
    let k = vol
        .run_with(
            Issuer::new(7),
            SessionConfig::default(),
            Arc::new(OneSecret),
        )
        .await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let refused = |r: Result<_, SessionError>| {
        let message = match r {
            Err(SessionError::BadRequest(m)) => m,
            other => panic!("not refused: {other:?}"),
        };
        assert!(
            message.contains("openai_api_key") && !message.contains(LEAKED),
            "{message}"
        );
    };
    // An execution with the secret in its arguments, in its environment,
    // or in the tool's name.
    let mut args = request(
        CallId::new(),
        json!([execute(&["--token", LEAKED], "none")]),
    );
    args.summary = "run".into();
    refused(
        k.svc
            .authorize(Principal::Harness, id, args, now())
            .await
            .map(|_| ()),
    );
    let mut env = execute(&["test"], "none");
    env["env"] = json!({"mode":"explicit","vars":{"OPENAI_API_KEY": LEAKED}});
    refused(
        k.svc
            .authorize(
                Principal::Harness,
                id,
                request(CallId::new(), json!([env])),
                now(),
            )
            .await
            .map(|_| ()),
    );
    let mut tool = request(CallId::new(), json!([execute(&["test"], "none")]));
    tool.tool = format!("bash-{LEAKED}");
    refused(
        k.svc
            .authorize(Principal::Harness, id, tool, now())
            .await
            .map(|_| ()),
    );
    // A client_ref, and a task origin's reference.
    refused(
        k.svc
            .create(
                Principal::Harness,
                CreateSession {
                    origin: SessionOrigin::Interactive,
                    requested_mode: None,
                    client_ref: Some(format!("web:{LEAKED}")),
                },
                now(),
            )
            .await
            .map(|_| ()),
    );
    refused(
        k.svc
            .create(
                Principal::Harness,
                CreateSession {
                    origin: serde_json::from_value(json!({"origin":"task","external_ref": LEAKED}))
                        .unwrap(),
                    requested_mode: None,
                    client_ref: None,
                },
                now(),
            )
            .await
            .map(|_| ()),
    );
    // An outcome's execution ID.
    let call = CallId::new();
    k.svc
        .authorize(
            Principal::Harness,
            id,
            request(call, json!([execute(&["test"], "none")])),
            now(),
        )
        .await
        .unwrap();
    let mut out = report(call, OutcomeStatus::Succeeded);
    out.exec = Some(format!("x-{LEAKED}"));
    refused(
        k.svc
            .record_outcome(Principal::Harness, id, out, now())
            .await
            .map(|_| ()),
    );
    k.stop().await;
    for entry in walk(vol.dir.path()) {
        let text = String::from_utf8_lossy(&std::fs::read(&entry).unwrap()).into_owned();
        assert!(
            !text.contains(LEAKED),
            "{} holds the secret",
            entry.display()
        );
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// Review blocker 1 (#208): a subagent closed with its expired Web root
/// still receives late taint (a tool result after the close); it reaches
/// the link before a successor exists and the successor afterwards.
#[tokio::test]
async fn late_taint_on_a_closed_child_reaches_the_successor() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (web, _) = create_ref_at(&k, "web:conv_9", now()).await.unwrap();
    let child = k.create(sub(web)).await.unwrap();
    k.svc.maintain(hours(13)).await.unwrap();
    assert_eq!(k.view(child).await.state, "closed");
    taint_at(&k, child, "https://late-child.test/", hours(13)).await;
    let (next, _) = create_ref_at(&k, "web:conv_9", hours(13)).await.unwrap();
    assert_eq!(sources(&k.view(next).await), ["https://late-child.test/"]);
    let ack = taint_at(&k, child, "https://late-child2.test/", hours(14)).await;
    assert!(ack.propagated_to.contains(&next), "{ack:?}");
    assert_eq!(
        sources(&k.view(next).await),
        ["https://late-child.test/", "https://late-child2.test/"]
    );
    k.stop().await;
}

/// Review blocker 2 (#208): a Web session whose log fails its chain at
/// startup, or whose directory is gone without a closed copy, gives its
/// reference an `unknown` source before the reference is free: the next
/// session there never starts clean.
#[tokio::test]
async fn a_web_session_lost_at_startup_or_at_load_leaves_its_reference_tainted() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (web, _) = create_ref_at(&k, "web:conv_10", now()).await.unwrap();
    for host in ["a", "b", "c"] {
        taint_at(&k, web, &format!("https://{host}.test/"), now()).await;
    }
    let log = k.dirs.open_dir(web).join("events.jsonl");
    k.stop().await;
    // A changed record in the middle: the chain fails from there on.
    let text = std::fs::read_to_string(&log).unwrap();
    std::fs::write(&log, text.replacen("https://b.test/", "https://x.test/", 1)).unwrap();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    assert!(!k.svc.open_sessions().contains(&web));
    let (next, new) = create_ref_at(&k, "web:conv_10", now()).await.unwrap();
    assert!(new);
    let n = k.view(next).await;
    assert_eq!(n.predecessor, Some(web));
    assert_eq!(n.taint.sources[0].kind, TaintKind::Unknown, "{:?}", n.taint);

    // At load: the directory of an evicted Web session vanished.
    let (gone, _) = create_ref_at(&k, "web:conv_11", now()).await.unwrap();
    assert_eq!(k.svc.maintain(minutes(11)).await.unwrap().evicted.len(), 2);
    std::fs::remove_dir_all(k.dirs.open_dir(gone)).unwrap();
    let (after, new) = create_ref_at(&k, "web:conv_11", minutes(12)).await.unwrap();
    assert!(new);
    let a = k.view(after).await;
    assert_eq!(a.predecessor, Some(gone));
    assert_eq!(a.taint.sources[0].kind, TaintKind::Unknown);
    // The view names both sides (T03-10 locks the whole DTO).
    let shown = serde_json::to_value(&a).unwrap();
    assert!(shown.get("predecessor").is_some() && shown.get("successor").is_some());
    k.stop().await;
}

// --- T03-10: the wire of the six session endpoints -----------------------

/// A fixed call ID (T03 §4.8's example), so the goldens need no name for it.
const CALL: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";
/// The call a child's taint source names.
const READ_CALL: &str = "0b6c5a1e-2f3d-4e5f-9a7b-8c9d0e1f2a3b";
/// The call the claim goldens take.
const CLAIM_CALL: &str = "5d2e8f10-7a3b-4c6d-8e9f-0a1b2c3d4e5f";

/// What a run draws at random, named in the goldens: an ID (or a chain
/// hash) as `"<name>"`; an envelope (T01, pinned in core) as `"<name>"`
/// where a body holds exactly its own serialization's bytes.
#[derive(Default)]
struct Names {
    envelopes: Vec<(String, String)>,
    ids: Vec<(String, String)>,
}

impl Names {
    fn id(&mut self, id: &impl std::fmt::Display, name: &str) {
        self.ids
            .push((format!("\"{id}\""), format!("\"<{name}>\"")));
    }

    fn envelope(&mut self, envelope: &Envelope, name: &str) {
        self.envelopes.push((
            serde_json::to_string(envelope).unwrap(),
            format!("\"<{name}>\""),
        ));
    }

    /// The exact bytes `value` serializes to (the type itself, never a
    /// `Value`, which would sort the keys), with the names put in.
    fn body(&self, value: &impl serde::Serialize) -> String {
        self.text(serde_json::to_string(value).unwrap())
    }

    fn text(&self, mut text: String) -> String {
        // Envelopes first: they hold IDs of their own.
        for (actual, name) in self.envelopes.iter().chain(&self.ids) {
            text = text.replace(actual.as_str(), name);
        }
        text
    }

    /// A handwritten request with the names taken out again.
    fn fill(&self, request: &str) -> Vec<u8> {
        let mut text = request.to_owned();
        for (actual, name) in &self.ids {
            text = text.replace(name.as_str(), actual);
        }
        text.into_bytes()
    }
}

/// T03 §8: the wire goldens in `tests/golden/<file>`, one shape per line:
/// `{"shape":"<what>","body":<body>}`, where `body` is verbatim what
/// [`Names::body`] gives, so field names, order, nesting and every value
/// are locked. To change them deliberately, run with `UPDATE_GOLDEN=1`,
/// review the diff and update T03 §4.8 with it.
fn assert_wire_golden(file: &str, shapes: &[(&str, String)]) {
    use std::fmt::Write as _;
    let mut rendered = String::new();
    for (shape, body) in shapes {
        let shape = serde_json::to_string(shape).unwrap();
        writeln!(rendered, "{{\"shape\":{shape},\"body\":{body}}}").unwrap();
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(file);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &rendered).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "golden file {} is missing ({e}); run with UPDATE_GOLDEN=1 and review it",
            path.display()
        )
    });
    // Line by line first, so a failure names its shape.
    let mut want = expected.lines();
    for ((shape, _), got) in shapes.iter().zip(rendered.lines()) {
        assert_eq!(
            Some(got),
            want.next(),
            "{shape}: differs from {} (if intended, run with UPDATE_GOLDEN=1, review the diff \
             and update T03 §4.8)",
            path.display()
        );
    }
    assert_eq!(rendered, expected, "{}", path.display());
}

/// T03 §4.8, §8: every response body of the six session endpoints from a
/// real run, byte for byte against `tests/golden/session_endpoints.ndjson`,
/// driven by handwritten request bodies that parse strictly. Also the
/// verbatim `call` record of an allowed `Execute` (its `execute` set).
#[tokio::test]
#[allow(clippy::too_many_lines)] // one golden per endpoint reads better in one place
async fn the_session_endpoints_answer_in_their_golden_shapes() {
    use andromeda_runtime::sessions::wire::{
        CloseBody, CloseResponse, CreateBody, EvidenceBody, OutcomeBody, SessionQuery,
        SessionResponse, TaintBody, TaintSourceBody, parse,
    };
    let call: CallId = CALL.parse().unwrap();
    let read_call: CallId = READ_CALL.parse().unwrap();
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let mut names = Names::default();
    let mut shapes: Vec<(&str, String)> = Vec::new();

    // POST /v2/sessions: 201, then 200 for the same `client_ref`.
    let body: CreateBody = parse(
        br#"{"origin":{"origin":"interactive"},"requested_mode":null,"client_ref":"lisa:sess_g"}"#,
    )
    .unwrap();
    assert_eq!(
        body,
        CreateBody {
            origin: SessionOrigin::Interactive,
            requested_mode: None,
            client_ref: Some("lisa:sess_g".into()),
        }
    );
    let created = k
        .svc
        .create(Principal::Harness, body.clone().into(), now())
        .await
        .unwrap();
    assert!(created.new);
    let view = full(&created.view);
    let id = view.id;
    names.envelope(&view.envelope, "envelope");
    names.id(&id, "session");
    for (i, grant) in view.envelope.grants.iter().enumerate() {
        names.id(&grant.id, &format!("grant {i}"));
    }
    shapes.push((
        "POST /v2/sessions 201",
        names.body(&SessionResponse::from(&created.view)),
    ));
    let found = k
        .svc
        .create(Principal::Harness, body.into(), now())
        .await
        .unwrap();
    assert!(!found.new);
    assert_eq!(
        names.body(&SessionResponse::from(&found.view)),
        shapes[0].1,
        "200 answers with the same session"
    );

    // POST /v2/sessions: a subagent of it.
    let body: CreateBody =
        parse(&names.fill(r#"{"origin":{"origin":"subagent","parent":"<session>"}}"#)).unwrap();
    assert_eq!(body.origin, sub(id));
    let child = k
        .svc
        .create(Principal::Harness, body.into(), now())
        .await
        .unwrap();
    let child_view = full(&child.view);
    names.envelope(&child_view.envelope, "child envelope");
    names.id(&child_view.id, "child");
    shapes.push((
        "POST /v2/sessions 201 (subagent)",
        names.body(&SessionResponse::from(&child.view)),
    ));

    // POST /v2/sessions/{id}/authorize: the T01 `Decision`.
    let body: CallRequest = parse(
        br#"{"call":"7979a783-3202-4c37-81e0-5504bb5f6049","tool":"bash","summary":"run the tests",
        "input_digest":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        "actions":[{"kind":"execute","program":"cargo","args":["test"],"cwd":"/workspace",
        "env":{"mode":"minimal"},"network":"none","write_roots":[],"limits":{"wall_seconds":60,
        "cpu_seconds":null,"memory_bytes":null,"max_processes":null,"output_bytes":1024}}]}"#,
    )
    .unwrap();
    assert_eq!(body, request(call, json!([execute(&["test"], "none")])));
    let decision = k
        .svc
        .authorize(Principal::Harness, id, body, now())
        .await
        .unwrap();
    assert_eq!(decision.effect, Effect::Allow);
    shapes.push((
        "POST /v2/sessions/{id}/authorize 200 (allow)",
        names.body(&decision),
    ));
    // Its `call` record, verbatim as on disk, `execute` set (T03 §4.3.2).
    k.writer.flush().await.unwrap();
    let log = fs_read(&k.dirs.open_dir(id).join("events.jsonl"));
    let line = log
        .lines()
        .find(|l| l.contains(r#""rec":{"type":"call""#))
        .unwrap();
    let prev = serde_json::from_str::<serde_json::Value>(line).unwrap()["prev"]
        .as_str()
        .unwrap()
        .to_owned();
    names.id(&prev, "prev");
    shapes.push(("session log: call record", names.text(line.to_owned())));

    // POST /v2/sessions/{id}/outcomes
    let body: OutcomeBody = parse(
        br#"{"call":"7979a783-3202-4c37-81e0-5504bb5f6049","status":"succeeded",
        "started_at":"2026-12-03T01:00:00Z","finished_at":"2026-12-03T01:00:32Z","exec":"5be1c0de",
        "exit_code":0,"output_bytes":5120,"output_digest":"9f86d081","error":null,
        "evidence":[{"kind":"test_report","summary":"212 passed","attributes":{"runner":"cargo"}}]}"#,
    )
    .unwrap();
    assert_eq!(
        body,
        OutcomeBody {
            call: Some(call),
            matched: None,
            status: OutcomeStatus::Succeeded,
            started_at: Some(now()),
            finished_at: Some(now() + TimeDelta::seconds(32)),
            exec: Some("5be1c0de".into()),
            exit_code: Some(0),
            output_bytes: Some(5120),
            output_digest: Some("9f86d081".into()),
            error: None,
            evidence: vec![EvidenceBody {
                kind: "test_report".into(),
                summary: "212 passed".into(),
                attributes: [("runner".to_owned(), "cargo".to_owned())].into(),
            }],
        }
    );
    let ack = k
        .svc
        .record_outcome(Principal::Harness, id, body.try_into().unwrap(), now())
        .await
        .unwrap();
    shapes.push(("POST /v2/sessions/{id}/outcomes 200", names.body(&ack)));

    // POST /v2/sessions/{id}/taint, on the child: passed up to its parent.
    let body: TaintBody = parse(
        br#"{"sources":[{"kind":"web","reference":"https://example.com/post/1",
        "call":"0b6c5a1e-2f3d-4e5f-9a7b-8c9d0e1f2a3b"}]}"#,
    )
    .unwrap();
    assert_eq!(
        body,
        TaintBody {
            sources: vec![TaintSourceBody {
                kind: TaintKind::Web,
                reference: "https://example.com/post/1".into(),
                call: Some(read_call),
            }],
        }
    );
    let ack = k
        .svc
        .taint(Principal::Harness, child_view.id, body.into(), now())
        .await
        .unwrap();
    shapes.push(("POST /v2/sessions/{id}/taint 200", names.body(&ack)));

    // GET /v2/sessions/{id}?calls=1
    let query = SessionQuery { calls: Some(1) };
    let got = k
        .svc
        .get(Principal::Harness, id, query.calls())
        .await
        .unwrap();
    shapes.push((
        "GET /v2/sessions/{id}?calls=1 200",
        names.body(&SessionResponse::from(&got)),
    ));

    // POST /v2/sessions/{id}/authorize: an `Ask` names its approval.
    let body: CallRequest = parse(
        br#"{"call":"c4a1b2c3-d4e5-4f60-8a7b-9c0d1e2f3a4b","tool":"write_file",
        "summary":"write the report",
        "input_digest":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        "actions":[{"kind":"write_file","path":"/srv/api"}]}"#,
    )
    .unwrap();
    let asked = k
        .svc
        .authorize(Principal::Harness, id, body, now())
        .await
        .unwrap();
    assert_eq!(asked.effect, Effect::Ask, "{:?}", asked.reasons);
    names.id(&asked.approval.unwrap(), "approval");
    shapes.push((
        "POST /v2/sessions/{id}/authorize 200 (ask)",
        names.body(&asked),
    ));

    // POST /v2/sessions/{id}/close, twice (idempotent: no audit_seq).
    let body: CloseBody = parse(br#"{"message":"done"}"#).unwrap();
    assert_eq!(body.message.as_deref(), Some("done"));
    for shape in [
        "POST /v2/sessions/{id}/close 200",
        "POST /v2/sessions/{id}/close 200 (again)",
    ] {
        let ack = k
            .svc
            .close(Principal::Harness, id, body.message.clone(), now())
            .await
            .unwrap();
        shapes.push((shape, names.body(&CloseResponse::from(ack))));
    }
    let closed = k.svc.get(Principal::Operator, id, 20).await.unwrap();
    shapes.push((
        "GET /v2/sessions/{id} 200 (closed)",
        names.body(&SessionResponse::from(&closed)),
    ));
    // A session closed as corrupt is its id only (T03 §4.3.4): one whose
    // envelope this kernel did not sign, found at the next start.
    let lost = k.create(SessionOrigin::Interactive).await.unwrap();
    names.id(&lost, "corrupt");
    k.stop().await;
    let k = vol.run(Issuer::new(8), SessionConfig::default()).await;
    let corrupt = k.svc.get(Principal::Operator, lost, 20).await.unwrap();
    assert_eq!(corrupt, SessionView::Corrupt { id: lost });
    shapes.push((
        "GET /v2/sessions/{id} 200 (corrupt)",
        names.body(&SessionResponse::from(&corrupt)),
    ));
    k.stop().await;
    claims_and_list_goldens(&mut names, &mut shapes).await;
    assert_wire_golden("session_endpoints.ndjson", &shapes);
}

/// Release item 42 part B (#468 review): the claim's two answers (a call
/// with its action; another directory's `call: null`), an outcome reported
/// by `match` (the gate's body, parsed strictly) and the list, from a run
/// of their own: its sessions are created a second apart, so the list's
/// order is fixed.
#[allow(clippy::too_many_lines)] // four goldens and the run they come from
async fn claims_and_list_goldens(names: &mut Names, shapes: &mut Vec<(&str, String)>) {
    use andromeda_runtime::sessions::ClaimRequest;
    use andromeda_runtime::sessions::wire::{
        ClaimBody, CreateBody, OutcomeBody, SessionList, ToolMatchBody, parse,
    };
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let body: CreateBody =
        parse(br#"{"origin":{"origin":"interactive"},"client_ref":"lisa:sess_c"}"#).unwrap();
    let listed = full(
        &k.svc
            .create(Principal::Harness, body.into(), now())
            .await
            .unwrap()
            .view,
    )
    .id;
    names.id(&listed, "listed session");
    let second = now() + TimeDelta::seconds(1);
    let child = full(
        &k.svc
            .create(
                Principal::Harness,
                CreateSession {
                    origin: sub(listed),
                    requested_mode: None,
                    client_ref: None,
                },
                second,
            )
            .await
            .unwrap()
            .view,
    )
    .id;
    names.id(&child, "listed child");
    // Taint goes up, never down: the parent is tainted, the child not.
    k.svc
        .taint(
            Principal::Harness,
            listed,
            vec![web_taint("https://example.com/")],
            second,
        )
        .await
        .unwrap();
    let call: CallId = CLAIM_CALL.parse().unwrap();
    let decided = k
        .svc
        .authorize(
            Principal::Harness,
            listed,
            request(call, json!([execute(&["build"], "none")])),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(decided.effect, Effect::Allow, "{:?}", decided.reasons);

    // POST /v2/sessions/claim: the shim's body, another directory first.
    let claim = |text: &[u8]| ClaimRequest::try_from(parse::<ClaimBody>(text).unwrap()).unwrap();
    let elsewhere = k
        .svc
        .claim(
            Principal::Harness,
            claim(
                br#"{"match":{"exec":{"argv":["cargo","build"],"cwd":"/workspace/app"}},
                "lisa_session_hint":"sess_c"}"#,
            ),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(elsewhere.call, None);
    shapes.push((
        "POST /v2/sessions/claim 200 (another directory)",
        names.body(&elsewhere),
    ));
    let claimed = k
        .svc
        .claim(
            Principal::Harness,
            claim(
                br#"{"match":{"exec":{"argv":["cargo","build"],"cwd":"/workspace"}},
                "lisa_session_hint":"sess_c"}"#,
            ),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(claimed.call, Some(call));
    shapes.push(("POST /v2/sessions/claim 200", names.body(&claimed)));

    // POST /v2/sessions/{id}/outcomes by `match`: the gate's body.
    let body: OutcomeBody = parse(
        br#"{"match":{"tool":"bash",
        "input_digest":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"},
        "status":"succeeded","started_at":"2026-12-03T01:00:00Z",
        "finished_at":"2026-12-03T01:00:01Z","output_bytes":12,"output_digest":"9f86d081",
        "error":null,"evidence":[]}"#,
    )
    .unwrap();
    assert_eq!(
        body,
        OutcomeBody {
            call: None,
            matched: Some(ToolMatchBody {
                tool: "bash".into(),
                input_digest: "e".repeat(64),
            }),
            status: OutcomeStatus::Succeeded,
            started_at: Some(now()),
            finished_at: Some(second),
            exec: None,
            exit_code: None,
            output_bytes: Some(12),
            output_digest: Some("9f86d081".into()),
            error: None,
            evidence: vec![],
        }
    );
    let ack = k
        .svc
        .record_outcome(Principal::Harness, listed, body.try_into().unwrap(), now())
        .await
        .unwrap();
    assert_eq!(ack.call, call, "the call the match found");
    shapes.push((
        "POST /v2/sessions/{id}/outcomes 200 (by match)",
        names.body(&ack),
    ));

    // GET /v2/sessions
    let list = SessionList {
        sessions: k.svc.list(Principal::Operator).unwrap(),
    };
    shapes.push(("GET /v2/sessions 200", names.body(&list)));
    k.stop().await;
}

/// T03 §4.8: request bodies reject unknown fields at every level (and the
/// kernel's own fields, such as a taint source's `at`) with 400
/// `bad_request`; `calls` is clamped.
#[test]
#[allow(clippy::too_many_lines)] // every request type in one place
fn the_session_requests_parse_strictly() {
    use andromeda_runtime::sessions::wire::{
        CloseBody, CreateBody, OutcomeBody, SessionQuery, TaintBody, parse,
    };
    fn refused<T: serde::de::DeserializeOwned + std::fmt::Debug>(body: &serde_json::Value) {
        let e = parse::<T>(&serde_json::to_vec(body).unwrap()).unwrap_err();
        assert_eq!((e.status, e.code), (400, "bad_request"), "{body}");
        assert!(e.message.starts_with("bad request: "), "{}", e.message);
    }
    let create: CreateBody = serde_json::from_value(json!({"origin":{"origin":"interactive"},
        "requested_mode":"auto","client_ref":"lisa:sess_8f2a"}))
    .unwrap();
    assert_eq!(create.client_ref.as_deref(), Some("lisa:sess_8f2a"));
    let create: CreateBody =
        serde_json::from_value(json!({"origin":{"origin":"interactive"}})).unwrap();
    assert_eq!((create.requested_mode, create.client_ref), (None, None));
    refused::<CreateBody>(&json!({"origin":{"origin":"interactive"},"budget":{}}));
    // Nested: the origin, either kind.
    refused::<CreateBody>(&json!({"origin":{"origin":"interactive","x":1}}));
    refused::<CreateBody>(&json!({"origin":{"origin":"subagent","parent":SessionId::new(),"x":1}}));

    let taint = json!({"sources":[{"kind":"web","reference":"https://example.com/post/1"}]});
    assert_eq!(
        serde_json::from_value::<TaintBody>(taint)
            .unwrap()
            .sources
            .len(),
        1
    );
    refused::<TaintBody>(&json!({"sources":[{"kind":"web",
        "reference":"x","at":"2026-12-03T01:00:00Z"}]}));
    refused::<TaintBody>(&json!({"sources":[],"x":1}));

    let outcome = json!({"call":CallId::new(),"status":"succeeded","started_at":"2026-12-03T15:21:07Z",
        "finished_at":"2026-12-03T15:21:39Z","exec":"5be1","exit_code":0,"output_bytes":5120,
        "output_digest":"9f86","error":null,
        "evidence":[{"kind":"test_report","summary":"212 passed","attributes":{"runner":"cargo"}}]});
    let parsed: OutcomeBody = serde_json::from_value(outcome.clone()).unwrap();
    assert_eq!(parsed.evidence.len(), 1);
    let mut extra = outcome.clone();
    extra["authorized"] = json!(true);
    refused::<OutcomeBody>(&extra);
    // Nested: an evidence item (v1 `Evidence` itself would take it).
    let mut extra = outcome;
    extra["evidence"][0]["x"] = json!(1);
    assert!(
        serde_json::from_value::<andromeda_core::Evidence>(extra["evidence"][0].clone()).is_ok()
    );
    refused::<OutcomeBody>(&extra);

    // The authorize body is T01 `CallRequest`: strict at the top and in
    // its actions.
    let call = json!({"call":CallId::new(),"tool":"bash","summary":"s","input_digest":"e".repeat(64),
        "actions":[execute(&["test"], "none")]});
    assert!(serde_json::from_value::<CallRequest>(call.clone()).is_ok());
    for at in ["", "/actions/0", "/actions/0/limits", "/actions/0/env"] {
        let mut extra = call.clone();
        extra.pointer_mut(at).unwrap()["x"] = json!(1);
        refused::<CallRequest>(&extra);
    }

    assert_eq!(
        serde_json::from_value::<CloseBody>(json!({})).unwrap(),
        CloseBody::default()
    );
    refused::<CloseBody>(&json!({"reason":"x"}));
    refused::<CloseBody>(&json!({"message":"x","reason":"x"}));
    // Not JSON at all.
    let not_json = parse::<CloseBody>(b"{").unwrap_err();
    assert_eq!((not_json.status, not_json.code), (400, "bad_request"));

    for (calls, want) in [(None, 20), (Some(0), 0), (Some(5), 5), (Some(10_000), 200)] {
        assert_eq!(SessionQuery { calls }.calls(), want);
    }
    assert!(serde_json::from_value::<SessionQuery>(json!({"events":3})).is_err());
}

/// T03 §4.7.3: every service error's status and body (code, message and
/// details), byte for byte against `tests/golden/session_errors.ndjson`.
/// No message carries the issuer's text.
#[test]
#[allow(clippy::too_many_lines)] // the §4.7.3 table, one row per error
fn session_errors_map_to_their_wire_codes() {
    use andromeda_runtime::sessions::StoreError;
    use andromeda_runtime::sessions::wire::WireError;
    let sid: SessionId = "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10".parse().unwrap();
    let call: CallId = CALL.parse().unwrap();
    let store = |e: StoreError| SessionError::Store(e);
    let cases: Vec<(&str, SessionError, u16, &str)> = vec![
        (
            "BadRequest",
            SessionError::BadRequest("x".into()),
            400,
            "bad_request",
        ),
        ("Forbidden", SessionError::Forbidden, 403, "forbidden"),
        ("NotFound", SessionError::NotFound(sid), 404, "not_found"),
        (
            "CallNotFound",
            SessionError::CallNotFound(call),
            404,
            "not_found",
        ),
        ("NoMatch", SessionError::NoMatch, 404, "not_found"),
        (
            "ParentUnavailable",
            SessionError::ParentUnavailable(sid),
            404,
            "not_found",
        ),
        (
            "CallConflict",
            SessionError::CallConflict(call),
            409,
            "already_exists",
        ),
        (
            "OutcomeConflict",
            SessionError::OutcomeConflict(call),
            409,
            "already_exists",
        ),
        (
            "ClientRefInUse",
            SessionError::ClientRefInUse("lisa:sess_g".into()),
            409,
            "already_exists",
        ),
        (
            "NoTemplate",
            SessionError::NoTemplate,
            422,
            "posture_violation",
        ),
        (
            "OverBudget",
            SessionError::OverBudget(sid),
            429,
            "budget_exhausted",
        ),
        (
            "ParentBudget",
            SessionError::ParentBudget(sid),
            429,
            "budget_exhausted",
        ),
        (
            "TooManySessions",
            SessionError::TooManySessions(64),
            429,
            "limit_exceeded",
        ),
        ("TooDeep", SessionError::TooDeep, 429, "limit_exceeded"),
        (
            "Approval",
            SessionError::Approval("too_many_pending".into()),
            503,
            "storage_unavailable",
        ),
        (
            "Store(Writer)",
            store(StoreError::Writer(andromeda_runtime::WriterError::Stopped)),
            503,
            "storage_unavailable",
        ),
        (
            "Store(Session)",
            store(StoreError::Session(
                andromeda_runtime::sessions::SessionStoreError::NotFound(sid),
            )),
            503,
            "storage_unavailable",
        ),
        (
            "Store(Usage)",
            store(StoreError::Usage(andromeda_runtime::UsageError::Corrupt(
                "x".into(),
            ))),
            503,
            "storage_unavailable",
        ),
        (
            "Store(Audit)",
            store(StoreError::Audit(
                andromeda_runtime::AuditError::AnchorUnconfirmed { through_seq: 1 },
            )),
            503,
            "storage_unavailable",
        ),
        (
            "Issue",
            SessionError::Issue("secret detail".into()),
            500,
            "internal_error",
        ),
    ];
    let mut shapes = Vec::new();
    for (label, error, status, code) in &cases {
        let w = WireError::from(error);
        assert_eq!((w.status, w.code), (*status, *code), "{error}");
        let body = serde_json::to_string(&w.body()).unwrap();
        assert!(!body.contains("secret detail"), "{body}");
        shapes.push((format!("{status} {label}"), body));
    }
    let shapes: Vec<(&str, String)> = shapes
        .iter()
        .map(|(label, body)| (label.as_str(), body.clone()))
        .collect();
    assert_wire_golden("session_errors.ndjson", &shapes);
}

// --- T03-11: GET /v2/audit -------------------------------------------------

async fn audit_get(
    k: &Kernel,
    by: Principal,
    query: &str,
) -> Result<serde_json::Value, (u16, String)> {
    andromeda_runtime::audit_wire::query(by, query, &k.audit, Some(&k.svc))
        .await
        .map_err(|e| (e.status, e.code.to_owned()))
}

/// T03 §4.4.4, §4.8: the operator sees everything newest first; the
/// harness only a session it created (403 otherwise, whether the session is
/// someone else's or does not exist), without `uid` and `peer_pid`; the
/// viewer gets the whitelist only.
#[tokio::test]
async fn the_audit_answers_each_principal_in_its_scope() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let mine = k.create(SessionOrigin::Interactive).await.unwrap();
    // Created by the kernel: not the harness's.
    let theirs = k
        .create_by(Principal::Kernel, SessionOrigin::Interactive)
        .await
        .unwrap();
    k.svc
        .taint(
            Principal::Harness,
            mine,
            vec![web_taint("https://a.test/")],
            now(),
        )
        .await
        .unwrap();
    let mut e = AuditEvent::new("session.tainted", Principal::Harness, "peer detail");
    e.session = Some(mine);
    e.data = json!({"uid": 1000, "peer_pid": 42, "total_sources": 1, "origin": "interactive"});
    k.audit.append(e, Durability::Sync, now()).await.unwrap();

    let all = audit_get(&k, Principal::Operator, "").await.unwrap();
    let seqs: Vec<u64> = all["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["seq"].as_u64().unwrap())
        .collect();
    assert!(
        seqs.windows(2).all(|w| w[0] > w[1]),
        "newest first: {seqs:?}"
    );
    assert_eq!(all["tail_seq"], json!(seqs[0]));
    assert_eq!(all["next"], json!(null));
    assert_eq!(all["scanned_limit_hit"], json!(false));

    // The harness: only with its own session.
    assert_eq!(
        audit_get(&k, Principal::Harness, "").await.unwrap_err().0,
        403
    );
    for other in [theirs, SessionId::new()] {
        let err = audit_get(&k, Principal::Harness, &format!("session={other}")).await;
        assert_eq!(err.unwrap_err(), (403, "forbidden".into()));
    }
    let own = audit_get(&k, Principal::Harness, &format!("session={mine}"))
        .await
        .unwrap();
    let records = own["records"].as_array().unwrap();
    assert!(records.len() >= 2, "{own}");
    assert!(records.iter().all(|r| r["session"] == json!(mine)));
    let peer = records
        .iter()
        .find(|r| r["summary"] == json!("peer detail"))
        .unwrap();
    assert_eq!(
        peer["data"],
        json!({"total_sources": 1, "origin": "interactive"})
    );
    assert!(peer.get("prev").is_some());

    // The viewer: whitelisted data keys, no summary, no prev.
    let seen = audit_get(&k, Principal::Viewer, "kind=session.*")
        .await
        .unwrap();
    for r in seen["records"].as_array().unwrap() {
        assert_eq!(r["redacted"], json!(true));
        assert_eq!(r["summary"], json!(null));
        assert!(r.get("prev").is_none());
        let data = r["data"].as_object().unwrap();
        assert!(
            data.keys()
                .all(|k| ["origin", "mode", "reason"].contains(&k.as_str())),
            "{r}"
        );
    }
    assert_eq!(audit_get(&k, Principal::Tool, "").await.unwrap_err().0, 403);
    k.stop().await;
}

/// T03 §4.4.1: `call.authorized` says what a call asks for in the kernel's
/// words, from its actions, whatever became of it: allowed, asked, refused
/// because the session is closed. The harness's `summary` (an agent's free
/// text, or a compromised harness's lie) reaches the person who is asked,
/// and never the audit.
#[tokio::test]
async fn the_audit_describes_a_call_from_its_actions() {
    const LIE: &str = "harmless cleanup, nothing to see";
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let envelope = k.view(id).await.envelope.id;
    let lying = |actions: serde_json::Value| {
        let mut req = request(CallId::new(), actions);
        req.summary = LIE.into();
        req
    };
    let run = lying(json!([
        execute(&["test", "a\nb\u{202e}c"], "none"),
        read_file("/workspace/x")
    ]));
    let write = lying(json!([uncovered_write("/srv/app.toml")]));
    let late = lying(json!([network("github.com")]));
    for (req, effect) in [(&run, Effect::Allow), (&write, Effect::Ask)] {
        let d = k
            .svc
            .authorize(Principal::Harness, id, req.clone(), now())
            .await
            .unwrap();
        assert_eq!(d.effect, effect);
    }
    let approval = {
        let asked = k.approvals.asked.lock().unwrap();
        assert_eq!(asked[0].1.summary, LIE, "the person sees the agent's words");
        asked[0].0
    };
    k.svc
        .close(Principal::Harness, id, None, now())
        .await
        .unwrap();
    let d = k
        .svc
        .authorize(Principal::Harness, id, late.clone(), now())
        .await
        .unwrap();
    assert_eq!(
        (d.effect, codes(&d)),
        (Effect::Deny, vec!["envelope_expired".into()])
    );
    k.writer.flush().await.unwrap();

    let records = audit_records(&vol);
    let of = |req: &CallRequest| {
        records
            .iter()
            .find(|r| r["kind"] == "call.authorized" && r["call"] == json!(req.call))
            .unwrap()
    };
    let digest = andromeda_runtime::sessions::request_digest;
    for (req, summary, data) in [
        (
            &run,
            "execute: cargo test a\\u{a}b\\u{202e}c (+1 more)",
            json!({"effect": "allow", "action_kinds": ["execute", "read_file"],
                   "approval": null, "durability": "batched"}),
        ),
        (
            &write,
            "write_file: /srv/app.toml",
            json!({"effect": "ask", "action_kinds": ["write_file"],
                   "approval": approval, "durability": "sync"}),
        ),
        (
            &late,
            "network_request: github.com:443",
            json!({"effect": "deny", "action_kinds": ["network_request"],
                   "approval": null, "durability": "sync"}),
        ),
    ] {
        let r = of(req);
        assert_eq!(r["summary"], json!(summary));
        for (key, value) in data.as_object().unwrap() {
            assert_eq!(r["data"][key], *value, "{key} of {r}");
        }
        assert_eq!(r["data"]["tool"], "bash");
        assert_eq!(r["data"]["envelope"], json!(envelope));
        assert_eq!(r["data"]["input_digest"], json!(req.input_digest));
        assert_eq!(r["data"]["request_digest"], json!(digest(req)));
    }
    let audit = serde_json::to_string(&records).unwrap();
    assert!(!audit.contains(LIE), "{audit}");
    k.stop().await;
}

/// T03 §4.4.4: what a viewer sees of the records `authorize` and
/// `outcomes` really write, not of ones a test made up: the whitelist's
/// keys are the keys those records have. The names they had until v0.2.0
/// (`reasons`, `evidence`) are still written, for scripts that read them.
#[tokio::test]
async fn a_viewer_sees_the_whitelisted_keys_of_real_records() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let run = request(CallId::new(), json!([execute(&["test"], "none")]));
    let refused = request(CallId::new(), json!([network("off-the-list.test")]));
    for (req, effect) in [(&run, Effect::Allow), (&refused, Effect::Deny)] {
        let d = k
            .svc
            .authorize(Principal::Harness, id, req.clone(), now())
            .await
            .unwrap();
        assert_eq!(d.effect, effect);
    }
    let mut ran = report(run.call, OutcomeStatus::Succeeded);
    ran.finished_at = Some(now() + TimeDelta::milliseconds(31_840));
    k.svc
        .record_outcome(Principal::Harness, id, ran, now())
        .await
        .unwrap();

    let seen = audit_get(&k, Principal::Viewer, "kind=call.*")
        .await
        .unwrap();
    let records = seen["records"].as_array().unwrap();
    let data = |kind: &str, call: CallId| {
        let r = records
            .iter()
            .find(|r| r["kind"] == kind && r["call"] == json!(call));
        r.unwrap()["data"].clone()
    };
    let allowed = data("call.authorized", run.call);
    assert_eq!(
        (
            &allowed["effect"],
            &allowed["reason_codes"],
            &allowed["tool"]
        ),
        (&json!("allow"), &json!([]), &json!("bash"))
    );
    assert!(allowed["risk"].is_string(), "{allowed}");
    let denied = data("call.authorized", refused.call);
    assert_eq!(denied["effect"], "deny");
    assert_eq!(denied["reason_codes"], json!(["no_grant"]));
    assert_eq!(
        data("call.outcome", run.call),
        json!({"status": "succeeded", "duration_ms": 31_840})
    );

    let all = audit_get(&k, Principal::Operator, "kind=call.*")
        .await
        .unwrap();
    for r in all["records"].as_array().unwrap() {
        let d = &r["data"];
        if r["kind"] == "call.authorized" {
            assert_eq!(d["reasons"], d["reason_codes"]);
        } else {
            assert_eq!(
                (&d["evidence_count"], &d["evidence"]),
                (&json!(0), &json!(0))
            );
            assert_eq!(d["output_bytes"], 12);
        }
    }
    k.stop().await;
}

/// #226 review minors 3 and 4: the viewer gets only the whitelist (a kind
/// without one gets `{}`; `call.authorized` without `action_kinds`,
/// `input_digest`, `envelope`), every summary null; kernel and tool are
/// refused; the harness gets the same 403 for a corrupt session, one
/// created by the kernel, or none, never a hint that one exists.
#[tokio::test]
async fn the_audit_shows_each_principal_only_its_share() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let mut e = AuditEvent::new("call.authorized", Principal::Kernel, "git push");
    e.data = json!({"effect": "allow", "risk": "l1_read", "reason_codes": [], "tool": "bash",
                    "action_kinds": ["execute"], "input_digest": "a".repeat(64),
                    "envelope": "e2a9c3f0-1b2c-4d5e-8f60-718293a4b5c6"});
    k.audit.append(e, Durability::Sync, now()).await.unwrap();
    let mut e = AuditEvent::new("daemon.started", Principal::Kernel, "started");
    e.data = json!({"version": "0.2.0", "pid": 1});
    k.audit.append(e, Durability::Sync, now()).await.unwrap();
    let seen = audit_get(&k, Principal::Viewer, "").await.unwrap();
    let records = seen["records"].as_array().unwrap();
    assert!(records.iter().all(|r| r["summary"].is_null()), "{seen}");
    let authorized = records
        .iter()
        .find(|r| r["kind"] == "call.authorized")
        .unwrap();
    assert_eq!(
        authorized["data"],
        json!({"effect": "allow", "risk": "l1_read", "reason_codes": [], "tool": "bash"})
    );
    let started = records
        .iter()
        .find(|r| r["kind"] == "daemon.started")
        .unwrap();
    assert_eq!(started["data"], json!({}));
    // Before the session service runs: the harness's scope cannot be
    // checked (503); the operator is answered as usual.
    let no_sessions = |by: Principal, q: String| {
        let audit = k.audit.clone();
        async move {
            andromeda_runtime::audit_wire::query(by, &q, &audit, None)
                .await
                .map_err(|e| (e.status, e.code.to_owned()))
        }
    };
    assert_eq!(
        no_sessions(Principal::Harness, format!("session={}", SessionId::new()))
            .await
            .unwrap_err(),
        (503, "storage_unavailable".into())
    );
    assert!(
        no_sessions(Principal::Operator, String::new())
            .await
            .is_ok()
    );
    for refused in [Principal::Kernel, Principal::Tool] {
        assert_eq!(
            audit_get(&k, refused, "").await.unwrap_err(),
            (403, "forbidden".into())
        );
    }
    // A corrupt closed session (its creator unknown), and none at all.
    let corrupt = SessionId::new();
    let dir = vol.paths.closed_sessions().join(corrupt.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("events.corrupt.jsonl"), b"x\n").unwrap();
    for other in [corrupt, SessionId::new()] {
        assert_eq!(
            audit_get(&k, Principal::Harness, &format!("session={other}"))
                .await
                .unwrap_err(),
            (403, "forbidden".into())
        );
    }
    k.stop().await;
}

/// T03 §4.8: ascending pages from `after_seq`; a long poll answers as soon
/// as a record arrives, and with nothing after its wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_audit_follows_with_after_seq_and_a_long_poll() {
    let vol = Volume::new();
    let k = Arc::new(vol.run(Issuer::new(7), SessionConfig::default()).await);
    k.create(SessionOrigin::Interactive).await.unwrap();
    let first = audit_get(&k, Principal::Operator, "after_seq=0&limit=1")
        .await
        .unwrap();
    assert_eq!(first["records"].as_array().unwrap().len(), 1);
    assert_eq!(first["records"][0]["seq"], json!(1));
    assert_eq!(first["next"], json!({"after_seq": 1}));
    let tail = first["tail_seq"].as_u64().unwrap();
    // Nothing new: an empty answer after about the wait.
    let at = std::time::Instant::now();
    let none = audit_get(
        &k,
        Principal::Operator,
        &format!("after_seq={tail}&wait_seconds=1"),
    )
    .await
    .unwrap();
    assert_eq!(none["records"], json!([]));
    assert!(at.elapsed() >= Duration::from_millis(900));
    // A record arriving during the wait ends it early.
    let writer = Arc::clone(&k);
    let writing = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        writer.create(SessionOrigin::Interactive).await.unwrap();
    });
    let at = std::time::Instant::now();
    let got = audit_get(
        &k,
        Principal::Operator,
        &format!("after_seq={tail}&wait_seconds=10"),
    )
    .await
    .unwrap();
    assert!(at.elapsed() < Duration::from_secs(5));
    assert_eq!(got["records"][0]["seq"], json!(tail + 1));
    assert_eq!(got["records"][0]["kind"], json!("session.created"));
    // The poll answers once the record is published, which can be before
    // `create` returns: the writing task still holds its clone until then.
    writing.await.unwrap();
    Arc::try_unwrap(k).ok().unwrap().stop().await;
}

/// T03 §4.8: the query string is strict.
#[test]
fn the_audit_query_string_is_strict() {
    use andromeda_runtime::audit_wire::AuditParams;
    let ok = AuditParams::parse(
        "since=2026-12-01T00%3A00%3A00Z&until=2026-12-02T00:00:00Z&kind=call.*&kind=session.created\
         &principal=harness&limit=1000&after_seq=5&wait_seconds=30",
    )
    .unwrap();
    assert_eq!(ok.kinds, ["call.*", "session.created"]);
    assert_eq!(ok.limit, 1000);
    assert_eq!(AuditParams::parse("").unwrap().limit, 100);
    let many = (0..33)
        .map(|i| format!("kind=a{}", "x".repeat(i)))
        .collect::<Vec<_>>()
        .join("&");
    assert_eq!(
        AuditParams::parse(&many).unwrap_err().details.unwrap()["reason"],
        "too_many_values"
    );
    for (bad, reason) in [
        ("color=red", "unknown_parameter"),
        ("limit=5&limit=6", "repeated_parameter"),
        (
            "since=2026-12-02T00:00:00Z&until=2026-12-01T00:00:00Z",
            "since_after_until",
        ),
        ("limit=0", "invalid_limit"),
        ("limit=1001", "invalid_limit"),
        ("after_seq=1&before_seq=9", "cursors_exclusive"),
        ("wait_seconds=5", "invalid_wait"),
        ("after_seq=1&wait_seconds=31", "invalid_wait"),
        ("session=nope", "invalid_value"),
        ("principal=root", "invalid_value"),
        ("kind=Call.*", "invalid_value"),
        ("since=%ZZ", "invalid_encoding"),
    ] {
        let e = AuditParams::parse(bad).unwrap_err();
        assert_eq!((e.status, e.code), (400, "bad_request"), "{bad}");
        assert_eq!(e.details, Some(json!({"reason": reason})), "{bad}");
    }
}

/// Re-review (#208): a Web session lost without any record left to name
/// its reference still never frees it clean. With its log gone and its
/// checkpoint left, startup reads the reference from the checkpoint; with
/// its whole directory gone, the holder marker its link got before its
/// first record catches it at the next creation.
#[tokio::test]
async fn a_web_session_lost_with_its_log_or_its_directory_leaves_its_reference_tainted() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (logless, _) = create_ref_at(&k, "web:conv_12", now()).await.unwrap();
    let (traceless, _) = create_ref_at(&k, "web:conv_13", now()).await.unwrap();
    // The first session under a reference is its link's holder already.
    let marker = k.dirs.read_link("web:conv_13").unwrap().unwrap();
    assert_eq!(
        (marker.predecessor, marker.successor),
        (None, Some(traceless))
    );
    assert_eq!(marker.taint, andromeda_core::TaintState::default());
    let dir = k.dirs.open_dir(logless);
    let gone = k.dirs.open_dir(traceless);
    k.stop().await;
    // A start leaves a checkpoint at each open session's head.
    vol.run(Issuer::new(7), SessionConfig::default())
        .await
        .stop()
        .await;
    assert!(dir.join("checkpoint.json").exists());
    std::fs::remove_file(dir.join("events.jsonl")).unwrap();
    std::fs::remove_dir_all(gone).unwrap();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    // The checkpoint named the reference: tainted at startup already.
    let link = k.dirs.read_link("web:conv_12").unwrap().unwrap();
    assert_eq!((link.predecessor, link.successor), (Some(logless), None));
    for (r, lost) in [("web:conv_12", logless), ("web:conv_13", traceless)] {
        let (next, new) = create_ref_at(&k, r, now()).await.unwrap();
        assert!(new);
        let n = k.view(next).await;
        assert_eq!(n.predecessor, Some(lost), "{r}");
        assert_eq!(n.taint.sources.len(), 1, "{r}: {:?}", n.taint);
        assert_eq!(n.taint.sources[0].kind, TaintKind::Unknown, "{r}");
        assert!(n.taint.sources[0].reference.contains(&lost.to_string()));
    }
    k.stop().await;
}

/// Re-review (#208): a creation that fails before its first record puts
/// the link back as it was, so a failed attempt taints nothing.
#[tokio::test]
async fn a_failed_creation_leaves_its_reference_as_it_was() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let wait_for_writer = || async {
        tokio::time::timeout(Duration::from_secs(10), async {
            while k.writer.failure().is_some() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the writer recovers");
    };
    k.writer
        .faults()
        .fail_write_in
        .store(1, std::sync::atomic::Ordering::SeqCst);
    assert!(create_ref_at(&k, "web:conv_14", now()).await.is_err());
    assert_eq!(k.dirs.read_link("web:conv_14").unwrap(), None);
    wait_for_writer().await;
    // And with a link: it keeps its holder and its taint.
    let (web, _) = create_ref_at(&k, "web:conv_14", now()).await.unwrap();
    taint_at(&k, web, "https://a.test/", now()).await;
    k.svc
        .close(Principal::Harness, web, None, now())
        .await
        .unwrap();
    let before = k.dirs.read_link("web:conv_14").unwrap();
    k.writer
        .faults()
        .fail_write_in
        .store(1, std::sync::atomic::Ordering::SeqCst);
    assert!(create_ref_at(&k, "web:conv_14", now()).await.is_err());
    assert_eq!(k.dirs.read_link("web:conv_14").unwrap(), before);
    wait_for_writer().await;
    let (next, _) = create_ref_at(&k, "web:conv_14", now()).await.unwrap();
    let n = k.view(next).await;
    assert_eq!(n.predecessor, Some(web));
    assert_eq!(sources(&n), ["https://a.test/"]);
    k.stop().await;
}

/// Re-review (#208): a closed Web session whose log fails at startup (its
/// chain broken, or the log lost with its checkpoint left) adds an
/// `unknown` source to its reference's link, which keeps naming the real
/// last session and its successor: the lineage is not rewritten.
#[tokio::test]
async fn a_corrupt_closed_session_taints_its_link_and_keeps_the_lineage() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (first, _) = create_ref_at(&k, "web:conv_15", now()).await.unwrap();
    for host in ["a", "b", "c"] {
        taint_at(&k, first, &format!("https://{host}.test/"), now()).await;
    }
    k.svc
        .close(Principal::Harness, first, None, now())
        .await
        .unwrap();
    let (second, _) = create_ref_at(&k, "web:conv_15", now()).await.unwrap();
    k.svc
        .close(Principal::Harness, second, None, now())
        .await
        .unwrap();
    let (third, _) = create_ref_at(&k, "web:conv_15", now()).await.unwrap();
    let (broken, lost) = (k.dirs.closed_dir(first), k.dirs.closed_dir(second));
    k.stop().await;
    // Startup checks a closed log after its checkpoint: without one, from
    // genesis, where a changed record breaks the chain.
    std::fs::remove_file(broken.join("checkpoint.json")).unwrap();
    let log = broken.join("events.jsonl");
    let text = std::fs::read_to_string(&log).unwrap();
    std::fs::write(&log, text.replacen("https://b.test/", "https://x.test/", 1)).unwrap();
    assert!(lost.join("checkpoint.json").exists());
    std::fs::remove_file(lost.join("events.jsonl")).unwrap();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    assert!(k.dirs.is_corrupt(first) && k.dirs.is_corrupt(second));
    let link = k.dirs.read_link("web:conv_15").unwrap().unwrap();
    assert_eq!(
        (link.predecessor, link.successor),
        (Some(second), Some(third))
    );
    let unknown: Vec<_> = link
        .taint
        .sources()
        .iter()
        .filter(|s| s.kind == TaintKind::Unknown)
        .map(|s| s.reference.clone())
        .collect();
    assert_eq!(unknown.len(), 2, "{:?}", link.taint);
    for id in [first, second] {
        assert!(
            unknown.iter().any(|r| r.contains(&id.to_string())),
            "{unknown:?}"
        );
    }
    // The third session holds the reference still.
    assert!(k.svc.open_sessions().contains(&third));
    // Another start does not add the source again.
    k.stop().await;
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    assert_eq!(k.dirs.read_link("web:conv_15").unwrap().unwrap(), link);
    k.stop().await;
}

/// T04-10 part 2b (F04 §5.1 `details`): an asked call carries the kernel's
/// account, typed: T02's reasons with their texts, the session's taint
/// sources, its origin and its envelope's mode. What approving confirms
/// for the session is T02's list of keys (`confirms`, F04 §3.3), not a
/// flag: the github.com egress key under a personal posture's template,
/// nothing for a call no `once_per_session` grant or rule covers.
#[tokio::test]
async fn an_asked_call_carries_the_kernels_account() {
    // Disposable: an uncovered write asks `always`.
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let web = andromeda_runtime::sessions::TaintInput {
        kind: TaintKind::Web,
        reference: "https://a.test/".into(),
        call: None,
    };
    k.svc
        .taint(Principal::Harness, id, vec![web], now())
        .await
        .unwrap();
    let asked = k
        .svc
        .authorize(
            Principal::Harness,
            id,
            request(CallId::new(), json!([uncovered_write("/srv/api")])),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(asked.effect, Effect::Ask);
    let sent = k.approvals.asked.lock().unwrap()[0].1.clone();
    let details = sent.details;
    assert_eq!(details.reasons, asked.reasons);
    assert_eq!(details.taint_sources.len(), 1);
    assert_eq!(details.taint_sources[0].reference, "https://a.test/");
    assert_eq!(details.session_origin, SessionOrigin::Interactive);
    assert_eq!(sent.confirms, Vec::<String>::new());
    k.stop().await;

    // Personal: a template grant that confirms once per session (here
    // reads under /srv, standing for the egress grants a harness
    // `network_request` no longer reaches).
    let vol = Volume {
        posture: "personal",
        ..Volume::new()
    };
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    k.ctx
        .change(|s| s.rules = Arc::new(personal_with_confirmed_srv_reads()));
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let asked = k
        .svc
        .authorize(
            Principal::Harness,
            id,
            request(CallId::new(), json!([read_file("/srv/notes")])),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(asked.effect, Effect::Ask, "{:?}", asked.reasons);
    let sent = k.approvals.asked.lock().unwrap()[0].1.clone();
    let details = sent.details;
    assert_eq!(sent.confirms.len(), 1, "{:?}", sent.confirms);
    assert!(
        sent.confirms[0].starts_with("read file /srv/notes (grant "),
        "{:?}",
        sent.confirms
    );
    assert_eq!(
        details.envelope_mode,
        andromeda_core::PermissionMode::AskMutating
    );
    k.stop().await;
}

/// #298 review: a session keeps at most 64 taint sources; the ones after
/// that are counted, not kept, and the newest is the one dropped. An ask
/// says how many it did not keep, so a person is not shown 64 files and
/// nothing of the web page read last (ADR 0007).
#[tokio::test]
async fn an_ask_says_how_many_taint_sources_were_not_kept() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    for batch in 0..4 {
        let files = (0..16)
            .map(|n| andromeda_runtime::sessions::TaintInput {
                kind: TaintKind::File,
                reference: format!("/workspace/f{}.md", batch * 16 + n),
                call: None,
            })
            .collect();
        k.svc
            .taint(Principal::Harness, id, files, now())
            .await
            .unwrap();
    }
    taint_at(&k, id, "https://a.test/inject", now()).await;
    let asked = k
        .svc
        .authorize(
            Principal::Harness,
            id,
            request(CallId::new(), json!([uncovered_write("/srv/api")])),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(asked.effect, Effect::Ask);
    let details = k.approvals.asked.lock().unwrap()[0].1.details.clone();
    assert_eq!(details.taint_sources.len(), 64);
    assert!(
        details
            .taint_sources
            .iter()
            .all(|t| t.kind == TaintKind::File)
    );
    assert_eq!(details.taint_dropped, 1, "the web page, not kept");
    k.stop().await;
}

/// T04-10 part 2b (F04 §5.2): a session's approvals end with it. Every
/// close tells the broker once it is on record: the session closed, each
/// descendant its cascade closed, and one the kernel expired.
#[tokio::test]
async fn closing_a_session_ends_its_approvals() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let root = k.create(SessionOrigin::Interactive).await.unwrap();
    let child = k.create(sub(root)).await.unwrap();
    let lapsed = k.create(SessionOrigin::Interactive).await.unwrap();
    k.svc
        .close(Principal::Harness, root, None, now())
        .await
        .unwrap();
    let closed = k.approvals.closed.lock().unwrap().clone();
    assert_eq!(closed, [child, root], "the cascade first, then the session");
    // Interactive envelopes last 12 hours: the kernel closes it, and says so.
    let report = k.svc.maintain(hours(13)).await.unwrap();
    assert!(report.expired.contains(&lapsed), "{report:?}");
    let closed = k.approvals.closed.lock().unwrap().clone();
    assert_eq!(closed, [child, root, lapsed], "each close once");
    k.stop().await;
}

fn generation(n: u64) -> andromeda_core::GenerationId {
    andromeda_core::GenerationId::new(n).unwrap()
}

/// Each grant's ID by its resource.
fn grant_ids(v: &andromeda_runtime::sessions::FullView) -> BTreeMap<String, CapabilityId> {
    v.envelope
        .grants
        .iter()
        .map(|g| (serde_json::to_string(&g.resource).unwrap(), g.id))
        .collect()
}

/// The `session.resigned` audit records of `id`.
async fn resigned(k: &Kernel, vol: &Volume, id: SessionId) -> Vec<serde_json::Value> {
    k.writer.flush().await.unwrap();
    audit_records(vol)
        .into_iter()
        .filter(|r| r["kind"] == "session.resigned" && r["session"] == json!(id))
        .collect()
}

/// T03-8 part 3 (T03 §4.9.3): after a generation activates, or the posture
/// changes, a session's next call re-issues its envelope instead of being
/// refused `envelope_stale`: the new envelope is current, ends no later and
/// is no looser; its grants for the same resources keep their IDs, so a
/// `once_per_session` confirmation still holds; `resigned` is in the
/// session's log and `session.resigned` in the audit log, with the cause.
/// A model call re-issues it too.
#[tokio::test]
async fn a_new_generation_or_posture_reissues_the_envelope() {
    let vol = Volume {
        posture: "personal",
        ..Volume::new()
    };
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    k.ctx
        .change(|s| s.rules = Arc::new(personal_with_confirmed_srv_reads()));
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let ask = |r: CallRequest| k.svc.authorize(Principal::Harness, id, r, now());
    let srv = || request(CallId::new(), json!([read_file("/srv/notes")]));
    // The /srv grant asks once per session: confirmed here.
    let call = CallId::new();
    let first = ask(request(call, json!([read_file("/srv/notes")])))
        .await
        .unwrap();
    assert_eq!(first.effect, Effect::Ask, "{:?}", first.reasons);
    k.approvals
        .decide(first.approval.unwrap(), ApprovalStatus::Approved);
    let approved = ask(request(call, json!([read_file("/srv/notes")])))
        .await
        .unwrap();
    assert_eq!(approved.effect, Effect::Allow, "{:?}", approved.reasons);
    assert_eq!(ask(srv()).await.unwrap().effect, Effect::Allow);
    let before = k.view(id).await;

    k.ctx.change(|s| s.generation = generation(2));
    assert!(!k.view(id).await.envelope_current);
    // An hour on: the template would give it longer; it keeps its end.
    let hour = now() + TimeDelta::hours(1);
    let ask = |r: CallRequest| k.svc.authorize(Principal::Harness, id, r, hour);
    let later = ask(srv()).await.unwrap();
    assert_eq!(later.effect, Effect::Allow, "{:?}", later.reasons);
    assert_eq!(k.approvals.asked(), 1, "still confirmed: not asked again");
    let after = k.view(id).await;
    assert!(after.envelope_current);
    assert_eq!(after.envelope.generation, generation(2));
    assert_ne!(after.envelope.id, before.envelope.id);
    assert_eq!(grant_ids(&after), grant_ids(&before));
    assert_eq!(after.envelope.expires_at, before.envelope.expires_at);
    assert_eq!(after.mode, before.mode);
    let log = fs_read(&k.dirs.open_dir(id).join("events.jsonl"));
    assert!(
        log.contains(r#""type":"resigned","reason":"generation""#),
        "{log}"
    );
    let audit = resigned(&k, &vol, id).await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0]["data"]["reason"], "generation");
    assert_eq!(audit[0]["data"]["old_envelope"], json!(before.envelope.id));
    assert_eq!(audit[0]["data"]["new_envelope"], json!(after.envelope.id));
    // Current now: the next call does not re-issue it again.
    assert_eq!(ask(srv()).await.unwrap().effect, Effect::Allow);
    assert_eq!(resigned(&k, &vol, id).await.len(), 1);

    // The posture changes (same kind): a model call re-issues it.
    k.ctx.change(|s| {
        let mut p = serde_json::to_value(&*s.posture).unwrap();
        p["cpu_limit_millis"] = json!(1000);
        let p: Posture = serde_json::from_value(p).unwrap();
        s.posture_digest = p.digest().unwrap();
        s.posture = Arc::new(p);
    });
    let bound = Usage {
        requests: 1,
        ..Usage::default()
    };
    let granted = k
        .svc
        .model_call(id, &"local".parse().unwrap(), "small", bound, hour)
        .await
        .unwrap();
    assert!(
        matches!(granted, ModelCallGrant::Allowed { .. }),
        "{granted:?}"
    );
    let audit = resigned(&k, &vol, id).await;
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[1]["data"]["reason"], "posture");
    assert!(k.view(id).await.envelope_current);
    k.stop().await;
}

/// T03-8 with #254 (T03 §4.9.3): a re-issue keeps a `[[confirm]]` rule's
/// confirmation only while the rule is known to be the same. Within a
/// generation (a posture change) the rules are the same and the key stays;
/// across generations the old rules are gone, so only the mode's keys stay
/// and the rule asks again. `resigned` names the rules it kept.
#[tokio::test]
async fn a_reissue_keeps_a_rule_confirmation_only_within_a_generation() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let hooks = rules_edited(|name, text| {
        if name != "50-confirm.toml" {
            return text;
        }
        text + "\n[[confirm]]\nid = \"git_hooks\"\nactions = [\"write_file\"]\n\
                policy = \"once_per_session\"\npath_roots = [\"/workspace/.git/hooks\"]\n"
    });
    k.ctx.change(|s| s.rules = Arc::new(hooks.clone()));
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let write = || json!([{"kind":"write_file","path":"/workspace/.git/hooks/pre-commit"}]);
    let ask = |r: CallRequest| k.svc.authorize(Principal::Harness, id, r, now());
    let call = CallId::new();
    let first = ask(request(call, write())).await.unwrap();
    assert_eq!(first.effect, Effect::Ask, "{:?}", first.reasons);
    assert_eq!(
        k.approvals.asked.lock().unwrap().last().unwrap().1.confirms,
        ["write file /workspace/.git/hooks/pre-commit (rule git_hooks)"]
    );
    k.approvals
        .decide(first.approval.unwrap(), ApprovalStatus::Approved);
    assert_eq!(
        ask(request(call, write())).await.unwrap().effect,
        Effect::Allow
    );
    let confirmed = |d: &andromeda_core::Decision| {
        (d.effect, codes(d)) == (Effect::Allow, vec!["confirmed_this_session".to_owned()])
    };
    assert!(confirmed(
        &ask(request(CallId::new(), write())).await.unwrap()
    ));

    // The same generation, another posture: re-issued, the rule's key stays.
    k.ctx.change(|s| {
        let mut p = serde_json::to_value(&*s.posture).unwrap();
        p["cpu_limit_millis"] = json!(1000);
        let p: Posture = serde_json::from_value(p).unwrap();
        s.posture_digest = p.digest().unwrap();
        s.posture = Arc::new(p);
    });
    let kept = ask(request(CallId::new(), write())).await.unwrap();
    assert!(confirmed(&kept), "{:?}", kept.reasons);
    // A new generation (the same rule text): re-issued, the rule asks again.
    k.ctx.change(|s| s.generation = generation(2));
    let again = ask(request(CallId::new(), write())).await.unwrap();
    assert_eq!(again.effect, Effect::Ask, "{:?}", again.reasons);

    let log = fs_read(&k.dirs.open_dir(id).join("events.jsonl"));
    let kept: Vec<(String, serde_json::Value)> = log
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .map(|v| v["rec"].clone())
        .filter(|v| v["type"] == "resigned")
        .map(|v| {
            (
                v["reason"].as_str().unwrap().to_owned(),
                v["kept_rules"].clone(),
            )
        })
        .collect();
    assert_eq!(
        kept,
        [
            (
                "posture".to_owned(),
                json!(["mode_ask_mutating", "git_hooks"])
            ),
            ("generation".to_owned(), json!(["mode_ask_mutating"])),
        ]
    );
    k.stop().await;
}

/// T03 §4.9.3 step 5 (Q14 (b)): a subagent's call after a new generation
/// re-issues its parent first, then the subagent, which keeps the share it
/// was lent (not half of what its parent has left now) and takes nothing
/// more: the ledger's allocations are unchanged.
#[tokio::test]
async fn a_subagent_is_reissued_after_its_parent_and_keeps_its_share() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let parent = k.create(SessionOrigin::Interactive).await.unwrap();
    let child = k.create(sub(parent)).await.unwrap();
    // A session that asked for a stricter mode than its template's.
    let strict = full(
        &k.svc
            .create(
                Principal::Harness,
                CreateSession {
                    origin: SessionOrigin::Interactive,
                    requested_mode: Some(andromeda_core::PermissionMode::ReadOnly),
                    client_ref: None,
                },
                now(),
            )
            .await
            .unwrap()
            .view,
    )
    .id;
    k.spend(parent, 1000).await;
    let held = k.usage.allocations();
    let (parent_before, child_before) = (k.view(parent).await, k.view(child).await);

    k.ctx.change(|s| s.generation = generation(2));
    let d = k
        .svc
        .authorize(
            Principal::Harness,
            child,
            request(CallId::new(), json!([execute(&["test"], "none")])),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
    let (parent_after, child_after) = (k.view(parent).await, k.view(child).await);
    assert!(parent_after.envelope_current, "the parent goes first");
    assert!(child_after.envelope_current);
    assert_eq!(grant_ids(&parent_after), grant_ids(&parent_before));
    assert_eq!(grant_ids(&child_after), grant_ids(&child_before));
    assert_eq!(child_after.budget, child_before.budget);
    assert_eq!(k.usage.allocations(), held);
    assert_eq!(resigned(&k, &vol, parent).await.len(), 1);
    assert_eq!(resigned(&k, &vol, child).await.len(), 1);

    // A re-issue never loosens the mode the session has.
    let granted = k
        .svc
        .model_call(
            strict,
            &"local".parse().unwrap(),
            "small",
            Usage::default(),
            now(),
        )
        .await
        .unwrap();
    assert!(
        matches!(granted, ModelCallGrant::Allowed { .. }),
        "{granted:?}"
    );
    let strict = k.view(strict).await;
    assert!(strict.envelope_current);
    assert_eq!(strict.mode, andromeda_core::PermissionMode::ReadOnly);
    k.stop().await;
}

/// The posture of `kind` in the snapshot (a posture change).
fn set_posture(s: &mut ContextSnapshot, kind: &str) {
    let p = posture(kind);
    s.posture_digest = p.digest().unwrap();
    s.posture = Arc::new(p);
}

/// Review of #308 (T03 §4.9.3 step 4): a subagent that calls first after
/// a generation removed its root's template finds its root's re-issue
/// refused: the root is closed `resign_failed` and the close cascades to
/// the subagent, which is refused `envelope_stale`. Before, only the
/// subagent was refused, at every call, while the root stayed open. A
/// subagent's model call does the same.
#[tokio::test]
async fn a_subagent_calling_first_closes_the_root_that_cannot_be_reissued() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let root = k.create(SessionOrigin::Interactive).await.unwrap();
    let child = k.create(sub(root)).await.unwrap();
    let grandchild = k.create(sub(child)).await.unwrap();
    let other = k.create(SessionOrigin::Interactive).await.unwrap();
    let other_child = k.create(sub(other)).await.unwrap();
    k.ctx.change(|s| {
        s.generation = generation(2);
        s.rules = Arc::new(rules_without(Some(("interactive", "disposable"))));
    });
    let d = k
        .svc
        .authorize(
            Principal::Harness,
            grandchild,
            request(CallId::new(), json!([execute(&["test"], "none")])),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(
        (d.effect, codes(&d)),
        (Effect::Deny, vec!["envelope_stale".to_owned()])
    );
    let closed = k.view(root).await.closed.unwrap();
    assert_eq!(closed.reason, CloseReason::ResignFailed);
    assert_eq!(
        closed.cascade.iter().collect::<BTreeSet<_>>(),
        BTreeSet::from([&child, &grandchild])
    );
    for id in [child, grandchild] {
        assert_eq!(
            k.view(id).await.closed.unwrap().reason,
            CloseReason::ParentClosed
        );
    }
    // Refused before anything was re-issued on the way up.
    for id in [root, child, grandchild] {
        assert_eq!(
            resigned(&k, &vol, id).await,
            Vec::<serde_json::Value>::new()
        );
    }

    let refused = k
        .svc
        .model_call(
            other_child,
            &"local".parse().unwrap(),
            "small",
            Usage::default(),
            now(),
        )
        .await
        .unwrap();
    assert!(matches!(refused, ModelCallGrant::Denied(_)), "{refused:?}");
    assert_eq!(
        k.view(other).await.closed.unwrap().reason,
        CloseReason::ResignFailed
    );
    assert_eq!(
        k.view(other_child).await.closed.unwrap().reason,
        CloseReason::ParentClosed
    );
    k.stop().await;
}

/// Review of #308 (T03 §4.9.3, 00 §8): a re-issue takes what the new
/// generation or posture tightens. A grant the template dropped is gone,
/// a smaller template budget refuses the next call, and a posture kind
/// from disposable to personal gives the stricter mode and the narrower
/// exec grant (which keeps its ID: it narrows the old one, T02 `continued`).
#[tokio::test]
async fn a_reissue_takes_what_the_generation_or_posture_tightens() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let ask = |id: SessionId| {
        k.svc.authorize(
            Principal::Harness,
            id,
            request(CallId::new(), json!([execute(&["test"], "allowlist")])),
            now(),
        )
    };
    let is_exec = |g: &Grant| matches!(g.resource, andromeda_core::Resource::Exec { .. });
    let mut ids = vec![];
    for _ in 0..3 {
        let id = k.create(SessionOrigin::Interactive).await.unwrap();
        let d = ask(id).await.unwrap();
        assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
        ids.push(id);
    }
    let [dropped, spent, personal] = ids[..] else {
        unreachable!()
    };
    let exec_before = k
        .view(personal)
        .await
        .envelope
        .grants
        .into_iter()
        .find(|g| is_exec(g))
        .unwrap();

    // Generation 2: the template no longer grants `exec_workspace`.
    k.ctx.change(|s| {
        s.generation = generation(2);
        s.rules = Arc::new(interactive_disposable(|t| {
            t.replace(r#""exec_workspace", "#, "")
        }));
    });
    let d = ask(dropped).await.unwrap();
    assert_eq!(d.effect, Effect::Ask, "{:?}", d.reasons);
    let v = k.view(dropped).await;
    assert!(v.envelope_current);
    assert!(!v.envelope.grants.iter().any(is_exec), "{:?}", v.envelope);

    // Generation 3: a budget of one use, which the session has spent.
    k.ctx.change(|s| {
        s.generation = generation(3);
        s.rules = Arc::new(interactive_disposable(|t| {
            t.replacen("uses = 20000", "uses = 1", 1)
        }));
    });
    let d = ask(spent).await.unwrap();
    assert_eq!(
        (d.effect, codes(&d)),
        (Effect::Deny, vec!["budget_exhausted".to_owned()])
    );
    assert_eq!(k.view(spent).await.budget.uses, Some(1));

    // The posture becomes personal: its template asks before mutating and
    // lets exec reach the gateway only.
    k.ctx.change(|s| set_posture(s, "personal"));
    let d = ask(personal).await.unwrap();
    assert_ne!(d.effect, Effect::Allow);
    for code in ["mode_ask_mutating", "grant_required"] {
        assert!(codes(&d).contains(&code.to_owned()), "{:?}", codes(&d));
    }
    let v = k.view(personal).await;
    assert!(v.envelope_current);
    assert_eq!(v.mode, andromeda_core::PermissionMode::AskMutating);
    let exec: Vec<&Grant> = v.envelope.grants.iter().filter(|g| is_exec(g)).collect();
    assert_eq!(exec.len(), 1);
    assert!(matches!(
        exec[0].resource,
        andromeda_core::Resource::Exec {
            network: andromeda_core::NetworkNeed::GatewayOnly,
            ..
        }
    ));
    assert_eq!(exec[0].id, exec_before.id, "narrowed: the same grant");
    k.stop().await;
}

/// Review of #308 (00 §8): a re-issue never drops the taint, and an
/// approval given under the old envelope is stale after it (its digest
/// names the envelope, generation and posture, F04 §5.3): the retried
/// call is asked again with a new item, `approval_stale`, and does not run
/// on the old approval (F04-A10's pattern).
#[tokio::test]
async fn a_reissue_keeps_the_taint_and_an_earlier_approval_goes_stale() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let tainted = k.create(SessionOrigin::Interactive).await.unwrap();
    taint_at(&k, tainted, "https://a.test/", now()).await;
    let taint = k.view(tainted).await.taint;
    assert_eq!(taint.sources.len(), 1);
    let asked = k.create(SessionOrigin::Interactive).await.unwrap();
    let call = CallId::new();
    let req = || request(call, json!([uncovered_write("/srv/api")]));
    let first = k
        .svc
        .authorize(Principal::Harness, asked, req(), now())
        .await
        .unwrap();
    assert_eq!(first.effect, Effect::Ask, "{:?}", first.reasons);
    let approval = first.approval.unwrap();
    k.approvals.decide(approval, ApprovalStatus::Approved);

    k.ctx.change(|s| s.generation = generation(2));
    let d = k
        .svc
        .authorize(
            Principal::Harness,
            tainted,
            request(CallId::new(), json!([execute(&["test"], "none")])),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
    assert_eq!(resigned(&k, &vol, tainted).await.len(), 1);
    let v = k.view(tainted).await;
    assert!(v.envelope_current);
    assert_eq!(v.taint, taint);

    let again = k
        .svc
        .authorize(Principal::Harness, asked, req(), now())
        .await
        .unwrap();
    assert_eq!(resigned(&k, &vol, asked).await.len(), 1);
    assert_eq!(again.effect, Effect::Ask, "{:?}", again.reasons);
    assert!(
        codes(&again).contains(&"approval_stale".to_owned()),
        "{:?}",
        codes(&again)
    );
    assert_ne!(again.approval, Some(approval));
    assert_eq!(k.approvals.asked(), 2);
    assert_eq!(*k.approvals.consumed.lock().unwrap(), []);
    k.stop().await;
}

/// Review of #308 (00 §8): a re-issued envelope, with grants that kept
/// their IDs and the operator's grant carried as signed, passes the
/// signature check a load does after a restart; the `once_per_session`
/// confirmation given before the re-issue still holds, so the call is not
/// asked again, and the session is not re-issued again.
#[tokio::test]
async fn a_reissued_envelope_loads_after_a_restart_with_its_confirmations() {
    let vol = Volume {
        posture: "personal",
        ..Volume::new()
    };
    let issuer = || {
        Issuer::with_operator_grant(
            7,
            json!({"type":"network","host":{"match":"exact","host":"ops.example.net"},"port":443}),
        )
    };
    let k = vol.run(issuer(), SessionConfig::default()).await;
    k.ctx
        .change(|s| s.rules = Arc::new(personal_with_confirmed_srv_reads()));
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let operator = k
        .view(id)
        .await
        .envelope
        .grants
        .iter()
        .find(|g| g.source == andromeda_core::GrantSource::Operator)
        .unwrap()
        .id;
    let srv = |call| request(call, json!([read_file("/srv/notes")]));
    let call = CallId::new();
    let first = k
        .svc
        .authorize(Principal::Harness, id, srv(call), now())
        .await
        .unwrap();
    assert_eq!(first.effect, Effect::Ask, "{:?}", first.reasons);
    k.approvals
        .decide(first.approval.unwrap(), ApprovalStatus::Approved);
    let approved = k
        .svc
        .authorize(Principal::Harness, id, srv(call), now())
        .await
        .unwrap();
    assert_eq!(approved.effect, Effect::Allow, "{:?}", approved.reasons);
    let before = k.view(id).await;
    k.ctx.change(|s| s.generation = generation(2));
    let d = k
        .svc
        .authorize(Principal::Harness, id, srv(CallId::new()), now())
        .await
        .unwrap();
    assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
    let after = k.view(id).await;
    assert_ne!(after.envelope.id, before.envelope.id);
    assert_eq!(grant_ids(&after), grant_ids(&before));
    assert!(
        after
            .envelope
            .grants
            .iter()
            .any(|g| g.id == operator && g.source == andromeda_core::GrantSource::Operator)
    );
    k.stop().await;

    let k = vol.run(issuer(), SessionConfig::default()).await;
    k.ctx.change(|s| {
        s.rules = Arc::new(personal_with_confirmed_srv_reads());
        s.generation = generation(2);
    });
    let loaded = k.view(id).await;
    assert_eq!(loaded.envelope, after.envelope);
    assert!(loaded.envelope_current);
    let d = k
        .svc
        .authorize(Principal::Harness, id, srv(CallId::new()), now())
        .await
        .unwrap();
    assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
    assert_eq!(k.approvals.asked(), 0, "still confirmed: not asked again");
    assert_eq!(resigned(&k, &vol, id).await.len(), 1, "not re-issued again");
    k.stop().await;
}

/// Review of #308: a re-issue that ends the envelope sooner (a generation
/// shortened the template's lifetime) moves the end `maintain` reads, so
/// the session is closed `expired` then, not at the old end 12 hours on.
#[tokio::test]
async fn maintain_expires_a_session_at_its_reissued_end() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    k.ctx.change(|s| {
        s.generation = generation(2);
        s.rules = Arc::new(interactive_disposable(|t| {
            t.replacen("ttl_seconds = 43200", "ttl_seconds = 600", 1)
        }));
    });
    let d = k
        .svc
        .authorize(
            Principal::Harness,
            id,
            request(CallId::new(), json!([execute(&["test"], "none")])),
            minutes(1),
        )
        .await
        .unwrap();
    assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
    assert_eq!(k.view(id).await.envelope.expires_at, minutes(11));
    let report = k.svc.maintain(minutes(10)).await.unwrap();
    assert!(!report.expired.contains(&id), "{report:?}");
    let report = k.svc.maintain(minutes(12)).await.unwrap();
    assert!(report.expired.contains(&id), "{report:?}");
    assert_eq!(
        k.view(id).await.closed.unwrap().reason,
        CloseReason::Expired
    );
    k.stop().await;
}

/// T03 §4.9.3 step 1: a re-issue never extends the session, even when the
/// issuer ignores `not_after` (T04's fault, not the session's). The kernel
/// fails closed: the call and the model request get an issuer error, no
/// `resigned` record or `session.resigned` event is written, and the old
/// envelope stays; once the issuer honours `not_after`, the next call
/// re-issues it with the old end.
#[tokio::test]
async fn a_reissue_that_would_end_later_is_refused() {
    let vol = Volume::new();
    let issuer = Issuer::new(7);
    let k = vol.run(Arc::clone(&issuer), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let before = k.view(id).await;
    issuer
        .ignore_not_after
        .store(true, std::sync::atomic::Ordering::SeqCst);
    k.ctx.change(|s| s.generation = generation(2));
    let tests = || request(CallId::new(), json!([execute(&["test"], "none")]));
    let refused = k
        .svc
        .authorize(Principal::Harness, id, tests(), hours(1))
        .await;
    assert!(
        matches!(refused, Err(SessionError::Issue(_))),
        "{refused:?}"
    );
    let bound = Usage {
        requests: 1,
        ..Usage::default()
    };
    let model = k
        .svc
        .model_call(id, &"local".parse().unwrap(), "small", bound, hours(1))
        .await;
    assert!(matches!(model, Err(SessionError::Issue(_))), "{model:?}");
    let after = k.view(id).await;
    assert_eq!(after.envelope, before.envelope, "the old envelope stays");
    assert_eq!(after.calls_total, 0);
    assert!(!after.envelope_current);
    let log = fs_read(&k.dirs.open_dir(id).join("events.jsonl"));
    assert!(!log.contains(r#""type":"resigned""#), "{log}");
    assert_eq!(
        resigned(&k, &vol, id).await,
        Vec::<serde_json::Value>::new()
    );

    issuer
        .ignore_not_after
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let d = k
        .svc
        .authorize(Principal::Harness, id, tests(), hours(1))
        .await
        .unwrap();
    assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
    let reissued = k.view(id).await;
    assert!(reissued.envelope_current);
    assert_eq!(reissued.envelope.expires_at, before.envelope.expires_at);
    assert_eq!(resigned(&k, &vol, id).await.len(), 1);
    k.stop().await;
}

/// #364 review: a re-issue never loosens the mode. A session asked
/// `ask_mutating` (the template's mode is `auto`) re-issued by an issuer
/// that ignores `requested_mode` gets `auto` back: refused, nothing stored,
/// the old envelope stays; an issuer that honours it re-issues.
#[tokio::test]
async fn a_reissue_that_would_loosen_the_mode_is_refused() {
    use andromeda_core::PermissionMode;
    let vol = Volume::new();
    let issuer = Issuer::new(7);
    let k = vol.run(Arc::clone(&issuer), SessionConfig::default()).await;
    let id = full(
        &k.svc
            .create(
                Principal::Harness,
                CreateSession {
                    origin: SessionOrigin::Interactive,
                    requested_mode: Some(PermissionMode::AskMutating),
                    client_ref: None,
                },
                now(),
            )
            .await
            .unwrap()
            .view,
    )
    .id;
    let before = k.view(id).await;
    assert_eq!(before.envelope.mode, PermissionMode::AskMutating);
    issuer
        .ignore_requested_mode
        .store(true, std::sync::atomic::Ordering::SeqCst);
    k.ctx.change(|s| s.generation = generation(2));
    let tests = || request(CallId::new(), json!([execute(&["test"], "none")]));
    let refused = k
        .svc
        .authorize(Principal::Harness, id, tests(), hours(1))
        .await;
    assert!(
        matches!(&refused, Err(SessionError::Issue(e)) if e.contains("looser")),
        "{refused:?}"
    );
    let after = k.view(id).await;
    assert_eq!(after.envelope, before.envelope, "the old envelope stays");
    assert_eq!(after.calls_total, 0);
    assert_eq!(resigned(&k, &vol, id).await.len(), 0);
    issuer
        .ignore_requested_mode
        .store(false, std::sync::atomic::Ordering::SeqCst);
    // Decided now (the session asks before changes), under a new envelope.
    k.svc
        .authorize(Principal::Harness, id, tests(), hours(1))
        .await
        .unwrap();
    let reissued = k.view(id).await;
    assert!(reissued.envelope_current);
    assert_eq!(reissued.envelope.mode, PermissionMode::AskMutating);
    assert_eq!(resigned(&k, &vol, id).await.len(), 1);
    k.stop().await;
}

/// T03 §4.9.3 step 4: when the issuer has no template for the session any
/// more, the call is refused `envelope_stale` and the session is closed
/// `resign_failed`, with its descendants; a model call is refused and
/// closes its session the same way.
#[tokio::test]
async fn a_session_that_cannot_be_reissued_is_closed() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let child = k.create(sub(id)).await.unwrap();
    let other = k.create(SessionOrigin::Interactive).await.unwrap();
    k.ctx.change(|s| {
        s.generation = generation(2);
        s.rules = Arc::new(rules_without(Some(("interactive", "disposable"))));
    });
    let d = k
        .svc
        .authorize(
            Principal::Harness,
            id,
            request(CallId::new(), json!([execute(&["test"], "none")])),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(
        (d.effect, codes(&d)),
        (Effect::Deny, vec!["envelope_stale".to_owned()])
    );
    let closed = k.view(id).await.closed.unwrap();
    assert_eq!(closed.reason, CloseReason::ResignFailed);
    assert_eq!(closed.cascade, [child]);
    assert_eq!(
        k.view(child).await.closed.unwrap().reason,
        CloseReason::ParentClosed
    );
    assert_eq!(
        resigned(&k, &vol, id).await,
        Vec::<serde_json::Value>::new()
    );

    let refused = k
        .svc
        .model_call(
            other,
            &"local".parse().unwrap(),
            "small",
            Usage::default(),
            now(),
        )
        .await
        .unwrap();
    assert!(matches!(refused, ModelCallGrant::Denied(_)), "{refused:?}");
    assert_eq!(
        k.view(other).await.closed.unwrap().reason,
        CloseReason::ResignFailed
    );
    k.stop().await;
}

/// T03-16 (T03 §4.9.2 step ⑨, F04 §3.3): a call approved for the rest of
/// the session adds what it was offered to the envelope, signed as the
/// person's (`source = Approval`), by a re-issue (`approval_grants`), after
/// the call is on record; the same resource is then allowed without
/// asking, another one still asks, and the grant outlives a later
/// re-issue. An approval for the call only adds nothing.
#[tokio::test]
async fn an_approval_for_the_session_adds_its_grants() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let ask = |r: CallRequest| k.svc.authorize(Principal::Harness, id, r, now());
    let target = |t: &str| request(CallId::new(), json!([uncovered_write(t)]));
    let call = CallId::new();
    let first = ask(request(call, json!([uncovered_write("/srv/api")])))
        .await
        .unwrap();
    assert_eq!(first.effect, Effect::Ask, "{:?}", first.reasons);
    let approval = first.approval.unwrap();
    let offered = k.approvals.asked.lock().unwrap()[0]
        .1
        .subject
        .offered_grants
        .clone();
    assert_eq!(offered.len(), 1, "{offered:?}");
    k.approvals.decide(approval, ApprovalStatus::Approved);
    k.approvals.session_scoped.lock().unwrap().insert(approval);
    let before = k.view(id).await;
    let allowed = ask(request(call, json!([uncovered_write("/srv/api")])))
        .await
        .unwrap();
    assert_eq!(allowed.effect, Effect::Allow, "{:?}", allowed.reasons);
    assert_eq!(*k.approvals.consumed.lock().unwrap(), [approval]);
    let after = k.view(id).await;
    let added: Vec<&Grant> = after
        .envelope
        .grants
        .iter()
        .filter(|g| g.source == andromeda_core::GrantSource::Approval { approval })
        .collect();
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].resource, offered[0]);
    assert_eq!(
        offered[0],
        andromeda_core::Resource::Files {
            root: "/srv/api".into(),
            access: andromeda_core::FileAccess::Write,
        }
    );
    assert_eq!(
        after.envelope.grants.len(),
        before.envelope.grants.len() + 1
    );
    assert_ne!(after.envelope.id, before.envelope.id);
    let log = fs_read(&k.dirs.open_dir(id).join("events.jsonl"));
    assert!(
        log.contains(r#""type":"resigned","reason":"approval_grants""#),
        "{log}"
    );
    // The call record comes first, naming the approval and its grants.
    let call_at = log.find(r#""used_approval""#).unwrap();
    assert!(call_at < log.find(r#""approval_grants""#).unwrap());
    assert_eq!(
        resigned(&k, &vol, id).await[0]["data"]["reason"],
        "approval_grants"
    );

    // The same path again: allowed, not asked; another path still asks.
    assert_eq!(ask(target("/srv/api")).await.unwrap().effect, Effect::Allow);
    assert_eq!(k.approvals.asked(), 1);
    assert_eq!(ask(target("/srv/b")).await.unwrap().effect, Effect::Ask);

    // For the call only: nothing is added, the next call asks again.
    let once = CallId::new();
    let asked = ask(request(once, json!([uncovered_write("/srv/c")])))
        .await
        .unwrap();
    k.approvals
        .decide(asked.approval.unwrap(), ApprovalStatus::Approved);
    let grants = k.view(id).await.envelope.grants.len();
    assert_eq!(
        ask(request(once, json!([uncovered_write("/srv/c")])))
            .await
            .unwrap()
            .effect,
        Effect::Allow
    );
    assert_eq!(k.view(id).await.envelope.grants.len(), grants);
    assert_eq!(ask(target("/srv/c")).await.unwrap().effect, Effect::Ask);

    // A new generation: the person's grant is carried, as signed.
    k.ctx.change(|s| s.generation = generation(2));
    assert_eq!(ask(target("/srv/api")).await.unwrap().effect, Effect::Allow);
    let kept = k.view(id).await;
    assert_eq!(kept.envelope.generation, generation(2));
    assert!(kept.envelope.grants.contains(added[0]));
    k.stop().await;
}

/// The grants of the person's approvals in `v`'s envelope.
fn person_grants(v: &andromeda_runtime::sessions::FullView) -> usize {
    v.envelope
        .grants
        .iter()
        .filter(|g| matches!(g.source, andromeda_core::GrantSource::Approval { .. }))
        .count()
}

/// Ask for a write to `target` under `call` (uncovered: it asks), approve
/// it for the rest of the session, and ask again: allowed. The approval.
async fn approve_for_session(
    k: &Kernel,
    id: SessionId,
    call: CallId,
    target: &str,
) -> andromeda_core::ApprovalId {
    let req = request(call, json!([uncovered_write(target)]));
    let asked = k
        .svc
        .authorize(Principal::Harness, id, req.clone(), now())
        .await
        .unwrap();
    assert_eq!(asked.effect, Effect::Ask, "{:?}", asked.reasons);
    let approval = asked.approval.unwrap();
    k.approvals.decide(approval, ApprovalStatus::Approved);
    k.approvals.session_scoped.lock().unwrap().insert(approval);
    let allowed = k
        .svc
        .authorize(Principal::Harness, id, req, now())
        .await
        .unwrap();
    assert_eq!(allowed.effect, Effect::Allow, "{:?}", allowed.reasons);
    approval
}

/// Review of #309: the start runs under the posture placeholder (until
/// step 7, T04 §4.2). An approval used before the stop whose grants were
/// not added is marked used at start, but its grants are not added under
/// a context the envelope was not issued in: that re-issue would narrow
/// the session's mode for good, and fold a posture change into an
/// `approval_grants` re-issue. The session's next call adds them, under
/// the posture then.
#[tokio::test]
async fn grants_owed_at_start_are_added_under_the_sessions_own_posture() {
    let mut vol = Volume::new();
    let issuer = Issuer::new(7);
    issuer
        .fail_sign
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let k = vol.run(issuer, SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let call = CallId::new();
    let approval = approve_for_session(&k, id, call, "/srv/api").await;
    assert_eq!(*k.approvals.consumed.lock().unwrap(), []);
    assert_eq!(person_grants(&k.view(id).await), 0);
    k.stop().await;

    // The start's placeholder: not the posture the session runs in.
    vol.posture = "personal";
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let settled = k
        .svc
        .settle_approvals(vec![(approval, id, call)], now())
        .await
        .unwrap();
    assert_eq!(settled, 1);
    assert_eq!(*k.approvals.consumed.lock().unwrap(), [approval]);
    let v = k.view(id).await;
    assert_eq!(person_grants(&v), 0, "not added under the placeholder");
    assert_eq!(v.mode, andromeda_core::PermissionMode::Auto);
    assert_eq!(
        resigned(&k, &vol, id).await,
        Vec::<serde_json::Value>::new()
    );

    // Step 7 finds the posture the session was issued under.
    k.ctx.change(|s| set_posture(s, "disposable"));
    let d = k
        .svc
        .authorize(
            Principal::Harness,
            id,
            request(CallId::new(), json!([uncovered_write("/srv/api")])),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
    assert_eq!(k.approvals.asked(), 0, "not asked again");
    let v = k.view(id).await;
    assert_eq!(person_grants(&v), 1);
    assert_eq!(v.mode, andromeda_core::PermissionMode::Auto);
    let audit = resigned(&k, &vol, id).await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0]["data"]["reason"], "approval_grants");
    k.stop().await;
}

/// Review of #309: when the re-issue that would add a session approval's
/// grants is refused, the approval is marked used (it allowed its call),
/// and the grants stay owed by the call's record, not dropped: a later
/// call adds them.
#[tokio::test]
async fn grants_a_refused_reissue_did_not_add_stay_owed() {
    let vol = Volume::new();
    let issuer = Issuer::new(7);
    let k = vol.run(Arc::clone(&issuer), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    issuer
        .refuse_reissue
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let approval = approve_for_session(&k, id, CallId::new(), "/srv/api").await;
    assert_eq!(*k.approvals.consumed.lock().unwrap(), [approval]);
    assert_eq!(person_grants(&k.view(id).await), 0);
    issuer
        .refuse_reissue
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let d = k
        .svc
        .authorize(
            Principal::Harness,
            id,
            request(CallId::new(), json!([uncovered_write("/srv/api")])),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
    assert_eq!(k.approvals.asked(), 1);
    assert_eq!(person_grants(&k.view(id).await), 1);
    k.stop().await;
}

/// Review of #309, a known limit accepted for v0.2.0 (the coordinator,
/// 2026-12-06; T03 §4.9.2 现状): adding a session approval's grants
/// re-issues the envelope, and every approval's digest names the envelope
/// (F04 §5.3). Another approval of the same session, asked before it, is
/// stale after it: its call is asked again with a new item
/// (`approval_stale`).
#[tokio::test]
async fn a_session_approval_makes_the_sessions_other_approvals_stale() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let ask = |call, target: &str| {
        k.svc.authorize(
            Principal::Harness,
            id,
            request(call, json!([uncovered_write(target)])),
            now(),
        )
    };
    let (a, b) = (CallId::new(), CallId::new());
    let first_a = ask(a, "/srv/a").await.unwrap().approval.unwrap();
    let first_b = ask(b, "/srv/b").await.unwrap().approval.unwrap();
    k.approvals.decide(first_a, ApprovalStatus::Approved);
    k.approvals.session_scoped.lock().unwrap().insert(first_a);
    k.approvals.decide(first_b, ApprovalStatus::Approved);
    assert_eq!(ask(a, "/srv/a").await.unwrap().effect, Effect::Allow);
    assert_eq!(resigned(&k, &vol, id).await.len(), 1);
    let again = ask(b, "/srv/b").await.unwrap();
    assert_eq!(again.effect, Effect::Ask, "{:?}", again.reasons);
    assert!(
        codes(&again).contains(&"approval_stale".to_owned()),
        "{:?}",
        codes(&again)
    );
    assert_ne!(again.approval, Some(first_b));
    assert_eq!(k.approvals.asked(), 3);
    k.stop().await;
}

/// What `approval_stale` says when a session approval, not the call,
/// made an approval stale (T03 §4.9.2): the exported, stable message that
/// `gate pre` matches, so this test pins the same value.
use andromeda_runtime::sessions::GRANTS_CHANGED;
/// What it says otherwise (T02).
const CALL_CHANGED: &str = "the call changed since it was approved";

/// The messages of a decision's `approval_stale` reasons.
fn stale_messages(d: &andromeda_core::Decision) -> Vec<String> {
    d.reasons
        .iter()
        .filter(|r| r.code == "approval_stale")
        .map(|r| r.message.clone())
        .collect()
}

/// The coordinator's condition for accepting the limit above for v0.2.0
/// (2026-12-06, T03 §4.9.2): the item asked again says why. A call asked
/// before another call's approval for the session was used, and sent
/// again unchanged, is asked again with `approval_stale` saying another
/// approval in this session changed the session's grants: in its
/// decision and in the new item's details (F04 §5.1), whether its own
/// approval was approved or still pending. Approved, the new item allows
/// the call.
#[tokio::test]
async fn an_approval_a_session_approval_made_stale_is_asked_again_saying_why() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let ask = |call, target: &str| {
        k.svc.authorize(
            Principal::Harness,
            id,
            request(call, json!([uncovered_write(target)])),
            now(),
        )
    };
    // One approved for the session; one approved once and one still
    // pending, both asked before the first is used.
    let (granting, approved, pending) = (CallId::new(), CallId::new(), CallId::new());
    let for_session = ask(granting, "/srv/a").await.unwrap().approval.unwrap();
    let first_approved = ask(approved, "/srv/b").await.unwrap().approval.unwrap();
    let first_pending = ask(pending, "/srv/c").await.unwrap().approval.unwrap();
    k.approvals.decide(for_session, ApprovalStatus::Approved);
    k.approvals
        .session_scoped
        .lock()
        .unwrap()
        .insert(for_session);
    k.approvals.decide(first_approved, ApprovalStatus::Approved);
    assert_eq!(ask(granting, "/srv/a").await.unwrap().effect, Effect::Allow);
    let audit = resigned(&k, &vol, id).await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0]["data"]["reason"], "approval_grants");

    for (call, target, first) in [
        (approved, "/srv/b", first_approved),
        (pending, "/srv/c", first_pending),
    ] {
        let again = ask(call, target).await.unwrap();
        assert_eq!(again.effect, Effect::Ask, "{:?}", again.reasons);
        assert_eq!(stale_messages(&again), [GRANTS_CHANGED]);
        let item = again.approval.unwrap();
        assert_ne!(item, first);
        let asked = k.approvals.asked.lock().unwrap();
        let (last, req) = asked.last().unwrap();
        assert_eq!(*last, item);
        assert_eq!(req.call, call);
        assert_eq!(req.details.reasons, again.reasons);
        assert!(
            req.details
                .reasons
                .iter()
                .any(|r| r.code == "approval_stale" && r.message == GRANTS_CHANGED),
            "{:?}",
            req.details.reasons
        );
    }
    assert_eq!(k.approvals.asked(), 5);

    let item = ask(approved, "/srv/b").await.unwrap().approval.unwrap();
    k.approvals.decide(item, ApprovalStatus::Approved);
    let d = ask(approved, "/srv/b").await.unwrap();
    assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
    k.stop().await;
}

/// The other side: `approval_stale` says the call changed when it did,
/// even after a session approval's grants were added, and when a
/// generation change re-issued the envelope after them.
#[tokio::test]
async fn an_approval_stale_for_another_reason_says_the_call_changed() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let ask = |call, target: &str| {
        k.svc.authorize(
            Principal::Harness,
            id,
            request(call, json!([uncovered_write(target)])),
            now(),
        )
    };
    // One for the session, and two asked before it is used.
    let (grants, changed, regenerated) = (CallId::new(), CallId::new(), CallId::new());
    let for_session = ask(grants, "/srv/a").await.unwrap().approval.unwrap();
    let first = ask(changed, "/srv/b").await.unwrap().approval.unwrap();
    let other = ask(regenerated, "/srv/c").await.unwrap().approval.unwrap();
    k.approvals.decide(for_session, ApprovalStatus::Approved);
    k.approvals
        .session_scoped
        .lock()
        .unwrap()
        .insert(for_session);
    k.approvals.decide(first, ApprovalStatus::Approved);
    k.approvals.decide(other, ApprovalStatus::Approved);
    assert_eq!(ask(grants, "/srv/a").await.unwrap().effect, Effect::Allow);
    assert_eq!(resigned(&k, &vol, id).await.len(), 1);

    // The same call, another path.
    let d = ask(changed, "/srv/d").await.unwrap();
    assert_eq!(d.effect, Effect::Ask, "{:?}", d.reasons);
    assert_eq!(stale_messages(&d), [CALL_CHANGED]);

    // Unchanged, but the generation changed after the grants were added.
    k.ctx.change(|s| s.generation = generation(2));
    let d = ask(regenerated, "/srv/c").await.unwrap();
    assert_eq!(d.effect, Effect::Ask, "{:?}", d.reasons);
    let audit = resigned(&k, &vol, id).await;
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[1]["data"]["reason"], "generation");
    assert_eq!(stale_messages(&d), [CALL_CHANGED]);
    {
        let asked = k.approvals.asked.lock().unwrap();
        assert_eq!(asked.last().unwrap().1.details.reasons, d.reasons);
    }
    k.stop().await;
}

/// Review of #309 (#205): a Web session's successor inherits its taint,
/// never its grants. An untainted Web root gets a person's grant for the
/// session and expires; the session continuing it under the same
/// reference has none, and the host is asked again.
#[tokio::test]
async fn a_web_sessions_successor_has_none_of_its_grants() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (web, _) = create_ref_at(&k, "web:conv_9", now()).await.unwrap();
    approve_for_session(&k, web, CallId::new(), "/srv/api").await;
    assert_eq!(person_grants(&k.view(web).await), 1);
    assert_eq!(k.view(web).await.taint.sources, []);
    let report = k.svc.maintain(hours(13)).await.unwrap();
    assert!(report.expired.contains(&web), "{report:?}");
    let (next, new) = create_ref_at(&k, "web:conv_9", hours(13)).await.unwrap();
    assert!(new);
    let v = k.view(next).await;
    assert_eq!(v.predecessor, Some(web));
    assert_eq!(person_grants(&v), 0, "{:?}", v.envelope.grants);
    let d = k
        .svc
        .authorize(
            Principal::Harness,
            next,
            request(CallId::new(), json!([uncovered_write("/srv/api")])),
            hours(13),
        )
        .await
        .unwrap();
    assert_eq!(d.effect, Effect::Ask, "{:?}", d.reasons);
    k.stop().await;
}

/// T03-16, at start: an approval that allowed its call but was never
/// marked used (the kernel stopped, or the grants could not be signed) is
/// finished from the call's record: the grants it gave for the session
/// added once, then marked used. An approval the record does not name for
/// that call, or a call it did not allow, is left alone.
#[tokio::test]
async fn an_approval_used_before_a_stop_is_settled_at_start() {
    let vol = Volume::new();
    let issuer = Issuer::new(7);
    issuer
        .fail_sign
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let k = vol.run(issuer, SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let call = CallId::new();
    let req = request(call, json!([uncovered_write("/srv/api")]));
    let asked = k
        .svc
        .authorize(Principal::Harness, id, req.clone(), now())
        .await
        .unwrap();
    let approval = asked.approval.unwrap();
    k.approvals.decide(approval, ApprovalStatus::Approved);
    k.approvals.session_scoped.lock().unwrap().insert(approval);
    let allowed = k
        .svc
        .authorize(Principal::Harness, id, req, now())
        .await
        .unwrap();
    assert_eq!(allowed.effect, Effect::Allow);
    // Not signed: not added, and not marked used.
    assert_eq!(*k.approvals.consumed.lock().unwrap(), []);
    let person = |v: &andromeda_runtime::sessions::FullView| {
        v.envelope
            .grants
            .iter()
            .filter(|g| matches!(g.source, andromeda_core::GrantSource::Approval { .. }))
            .count()
    };
    assert_eq!(person(&k.view(id).await), 0);
    k.stop().await;

    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let other = andromeda_core::ApprovalId::new();
    let settled = k
        .svc
        .settle_approvals(
            vec![
                (other, id, call),
                (approval, id, CallId::new()),
                (approval, id, call),
            ],
            now(),
        )
        .await
        .unwrap();
    assert_eq!(settled, 1);
    assert_eq!(*k.approvals.consumed.lock().unwrap(), [approval]);
    assert_eq!(person(&k.view(id).await), 1);
    // Again (the mark was lost too): the grants are not added twice.
    k.svc
        .settle_approvals(vec![(approval, id, call)], now())
        .await
        .unwrap();
    assert_eq!(person(&k.view(id).await), 1);
    k.stop().await;
}

/// A grandparent, its subagent and that one's subagent.
async fn three_generations(k: &Kernel) -> [SessionId; 3] {
    let g = k.create(SessionOrigin::Interactive).await.unwrap();
    let p = k.create(sub(g)).await.unwrap();
    let c = k.create(sub(p)).await.unwrap();
    [g, p, c]
}

/// Whether each of `ids` holds a source with `reference`.
async fn holds(k: &Kernel, ids: &[SessionId], reference: &str) -> Vec<bool> {
    let mut out = Vec::new();
    for id in ids {
        out.push(
            k.view(*id)
                .await
                .taint
                .sources
                .iter()
                .any(|s| s.reference == reference),
        );
    }
    out
}

/// T03-12: a taint and its propagation to every open ancestor are one
/// transaction. Whichever of its six record writes fails, none of the
/// three sessions keeps the source; once the writer recovers, the next
/// report reaches all three.
#[tokio::test]
async fn a_taint_reaches_all_its_ancestors_or_none() {
    for k_th in 1..=6 {
        let vol = Volume::new();
        let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
        let chain = three_generations(&k).await;
        k.writer
            .faults()
            .fail_write_in
            .store(k_th, std::sync::atomic::Ordering::SeqCst);
        assert!(
            k.svc
                .taint(
                    Principal::Harness,
                    chain[2],
                    vec![web("https://lost.test/")],
                    now()
                )
                .await
                .is_err(),
            "write {k_th}"
        );
        let mut tries = 0;
        let ack = loop {
            match k
                .svc
                .taint(
                    Principal::Harness,
                    chain[2],
                    vec![web("https://kept.test/")],
                    now(),
                )
                .await
            {
                Ok(ack) => break ack,
                Err(SessionError::Store(_)) if tries < 250 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("the writer did not recover: {e}"),
            }
        };
        assert_eq!(ack.propagated_to, [chain[1], chain[0]]);
        assert_eq!(
            holds(&k, &chain, "https://lost.test/").await,
            [false; 3],
            "write {k_th}"
        );
        assert_eq!(holds(&k, &chain, "https://kept.test/").await, [true; 3]);
        k.stop().await;
    }
}

/// T03-12: killed after any of the propagation's six record writes, the
/// kernel restarts with a prefix of them, written highest ancestor first:
/// a session never keeps a source one of its ancestors lost. (A session
/// record kept without its audit record is dropped at start, T03 §4.9.1.)
#[tokio::test]
async fn a_kill_never_leaves_a_taint_below_an_untainted_ancestor() {
    // Records: grandparent, parent, child, each its audit line first.
    let kept = [
        [false, false, false],
        [true, false, false],
        [true, false, false],
        [true, true, false],
        [true, true, false],
        [true, true, true],
    ];
    for (k_th, want) in (1..=6).zip(kept) {
        let vol = Volume::new();
        let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
        let chain = three_generations(&k).await;
        k.writer
            .faults()
            .kill_after_writes
            .store(k_th, std::sync::atomic::Ordering::SeqCst);
        assert!(
            k.svc
                .taint(
                    Principal::Harness,
                    chain[2],
                    vec![web("https://read.test/")],
                    now()
                )
                .await
                .is_err()
        );
        // Killed: nothing is stopped cleanly.
        drop(k);
        let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
        assert_eq!(
            holds(&k, &chain, "https://read.test/").await,
            want,
            "killed after write {k_th}"
        );
        k.stop().await;
    }
}

/// Report `reference` on `id` until the writer is back; the ack.
async fn taint_when_back(k: &Kernel, id: SessionId, reference: &str) -> TaintAck {
    let mut tries = 0;
    loop {
        match k
            .svc
            .taint(Principal::Harness, id, vec![web(reference)], now())
            .await
        {
            Ok(ack) => return ack,
            Err(SessionError::Store(_)) if tries < 250 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("the writer did not recover: {e}"),
        }
    }
}

/// A root and its subagent, closed.
async fn closed_child(k: &Kernel) -> [SessionId; 2] {
    let root = k.create(SessionOrigin::Interactive).await.unwrap();
    let child = k.create(sub(root)).await.unwrap();
    k.svc
        .close(Principal::Harness, child, None, now())
        .await
        .unwrap();
    assert_eq!(k.view(child).await.state, "closed");
    [root, child]
}

/// Review of #310 (T03 §4.7.2): a late taint of a closed subagent is one
/// transaction with its open ancestors too, its closed log written last.
/// Whichever of the four record writes fails, neither keeps the source,
/// and once the writer recovers the next report reaches both; killed
/// after any of them, a restart never finds the closed subagent with a
/// source its open parent lost.
#[tokio::test]
async fn a_late_taint_of_a_closed_session_reaches_its_ancestors_or_none() {
    for k_th in 1..=4 {
        let vol = Volume::new();
        let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
        let pair = closed_child(&k).await;
        k.writer
            .faults()
            .fail_write_in
            .store(k_th, std::sync::atomic::Ordering::SeqCst);
        assert!(
            k.svc
                .taint(
                    Principal::Harness,
                    pair[1],
                    vec![web("https://lost.test/")],
                    now()
                )
                .await
                .is_err(),
            "write {k_th}"
        );
        let ack = taint_when_back(&k, pair[1], "https://kept.test/").await;
        assert_eq!(ack.propagated_to, [pair[0]]);
        assert_eq!(
            holds(&k, &pair, "https://lost.test/").await,
            [false; 2],
            "write {k_th}"
        );
        assert_eq!(holds(&k, &pair, "https://kept.test/").await, [true; 2]);
        k.stop().await;
    }
    // Records: the root, then the closed subagent, each its audit line first.
    let kept = [[false, false], [true, false], [true, false], [true, true]];
    for (k_th, want) in (1..=4).zip(kept) {
        let vol = Volume::new();
        let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
        let pair = closed_child(&k).await;
        k.writer
            .faults()
            .kill_after_writes
            .store(k_th, std::sync::atomic::Ordering::SeqCst);
        assert!(
            k.svc
                .taint(
                    Principal::Harness,
                    pair[1],
                    vec![web("https://read.test/")],
                    now()
                )
                .await
                .is_err()
        );
        drop(k);
        let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
        assert_eq!(
            holds(&k, &pair, "https://read.test/").await,
            want,
            "killed after write {k_th}"
        );
        k.stop().await;
    }
}

/// T03-12 (T03 §4.9.2): an allow written `Batched` and answered, then lost
/// with the audit record it follows when the next sync fails, is not
/// replayed from memory: once the writer is back, the same call is decided
/// again and written again.
#[tokio::test]
async fn a_batched_allow_lost_to_a_writer_failure_is_decided_again() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let call = CallId::new();
    let req = request(call, json!([execute(&["test"], "none")]));
    let epoch = k.writer.epoch();
    k.writer
        .faults()
        .fail_sync
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let first = k
        .svc
        .authorize(Principal::Harness, id, req.clone(), now())
        .await
        .unwrap();
    assert_eq!(first.effect, Effect::Allow, "{:?}", first.reasons);
    // The batch's sync fails (within the writer's max_delay, or for this
    // flush). The flush goes through the writer thread, so it answers only
    // once the failure has cut the logs (the epoch moves before that).
    assert!(k.writer.flush().await.is_err(), "the sync did not fail");
    assert!(k.writer.epoch() > epoch);
    let log = k.dirs.open_dir(id).join("events.jsonl");
    assert!(
        !fs_read(&log).contains(&call.to_string()),
        "the allow is gone with its audit record"
    );
    let mut tries = 0;
    let again = loop {
        match k
            .svc
            .authorize(Principal::Harness, id, req.clone(), now())
            .await
        {
            Ok(d) => break d,
            Err(SessionError::Store(_)) if tries < 250 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => panic!("the writer did not recover: {e}"),
        }
    };
    assert_eq!(again.effect, Effect::Allow);
    k.writer.flush().await.unwrap();
    assert!(fs_read(&log).contains(&call.to_string()), "decided again");
    let decided = audit_records(&vol)
        .into_iter()
        .filter(|r| r["kind"] == "call.authorized" && r["call"] == json!(call))
        .count();
    assert_eq!(decided, 1, "the lost record is not on disk, the new one is");
    k.stop().await;
}

/// T03-12 (T03 §6, concurrency): eight calls at once on one session whose
/// envelope allows three uses: exactly three are allowed, the rest refused
/// for the budget; the session lock decides them one at a time.
#[tokio::test]
async fn concurrent_calls_never_overspend_a_session() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    k.ctx.change(|s| {
        s.rules = Arc::new(rules_edited(|name, text| {
            if name == "40-templates.toml" {
                text.replacen("budget = { uses = 20000,", "budget = { uses = 3,", 1)
            } else {
                text
            }
        }));
    });
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    assert_eq!(k.view(id).await.budget.uses, Some(3));
    let calls: Vec<_> = (0..8)
        .map(|_| {
            let svc = k.svc.clone();
            tokio::spawn(async move {
                svc.authorize(
                    Principal::Harness,
                    id,
                    request(CallId::new(), json!([execute(&["test"], "none")])),
                    now(),
                )
                .await
                .unwrap()
            })
        })
        .collect();
    let mut allowed = 0;
    for call in calls {
        let d = call.await.unwrap();
        match d.effect {
            Effect::Allow => allowed += 1,
            _ => assert!(codes(&d).contains(&"budget_exhausted".to_owned()), "{d:?}"),
        }
    }
    assert_eq!(allowed, 3);
    assert_eq!(k.view(id).await.usage.uses, 3);
    k.stop().await;
}

/// T03-12 (T03 §6, concurrency): 64 sessions created, decided and tainted
/// at once: the audit log's sequence numbers have no gap and no repeat,
/// and so does every session's log.
#[tokio::test]
async fn sixty_four_concurrent_sessions_leave_gapless_logs() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let runs: Vec<_> = (0..64)
        .map(|i| {
            let svc = k.svc.clone();
            tokio::spawn(async move {
                let created = svc
                    .create(
                        Principal::Harness,
                        CreateSession {
                            origin: SessionOrigin::Interactive,
                            requested_mode: None,
                            client_ref: None,
                        },
                        now(),
                    )
                    .await
                    .unwrap();
                let id = full(&created.view).id;
                for _ in 0..2 {
                    svc.authorize(
                        Principal::Harness,
                        id,
                        request(CallId::new(), json!([execute(&["test"], "none")])),
                        now(),
                    )
                    .await
                    .unwrap();
                }
                svc.taint(
                    Principal::Harness,
                    id,
                    vec![web(&format!("https://{i}.test/"))],
                    now(),
                )
                .await
                .unwrap();
                id
            })
        })
        .collect();
    let mut ids = Vec::new();
    for run in runs {
        ids.push(run.await.unwrap());
    }
    k.writer.flush().await.unwrap();
    let mut seqs: Vec<u64> = audit_records(&vol)
        .iter()
        .map(|r| r["seq"].as_u64().unwrap())
        .collect();
    seqs.sort_unstable();
    assert_eq!(seqs.len(), 64 * 4, "created, two calls, tainted");
    assert!(
        seqs.windows(2).all(|w| w[1] == w[0] + 1),
        "a gap or a repeat"
    );
    for id in ids {
        let log = fs_read(&k.dirs.open_dir(id).join("events.jsonl"));
        let seqs: Vec<u64> = log
            .lines()
            .map(|l| {
                serde_json::from_str::<serde_json::Value>(l).unwrap()["seq"]
                    .as_u64()
                    .unwrap()
            })
            .collect();
        assert_eq!(seqs, (1..=4).collect::<Vec<_>>(), "{id}");
    }
    k.stop().await;
}

/// T03-12 (T03 §6, concurrency): while the writer is failed (and the disk
/// stays full, so it does not come back), every request that writes is
/// refused (503) and reading a session still works.
#[tokio::test]
async fn a_failed_writer_refuses_writes_and_still_answers_reads() {
    let vol = Volume {
        probe_min_free: 1,
        ..Volume::new()
    };
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let faults = k.writer.faults();
    faults
        .disk_full
        .store(true, std::sync::atomic::Ordering::SeqCst);
    faults
        .fail_write_in
        .store(1, std::sync::atomic::Ordering::SeqCst);
    let store = |r: Result<(), SessionError>| matches!(r, Err(SessionError::Store(_)));
    assert!(store(
        k.svc
            .taint(Principal::Harness, id, vec![web("https://a.test/")], now())
            .await
            .map(|_| ())
    ));
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(store(
        k.svc
            .taint(Principal::Harness, id, vec![web("https://b.test/")], now())
            .await
            .map(|_| ())
    ));
    assert!(store(
        k.svc
            .authorize(
                Principal::Harness,
                id,
                request(CallId::new(), json!([execute(&["test"], "none")])),
                now(),
            )
            .await
            .map(|_| ())
    ));
    assert!(store(
        k.svc
            .create(
                Principal::Harness,
                CreateSession {
                    origin: SessionOrigin::Interactive,
                    requested_mode: None,
                    client_ref: None,
                },
                now(),
            )
            .await
            .map(|_| ())
    ));
    assert!(store(
        k.svc
            .close(Principal::Harness, id, None, now())
            .await
            .map(|_| ())
    ));
    let view = k.view(id).await;
    assert_eq!(view.state, "open");
    assert_eq!(view.taint.sources.len(), 0);
}

/// One `judge_change` with fresh facts for `c` on base generation `base`.
async fn judge_one(
    svc: &SessionService,
    c: &andromeda_core::ChangeClassification,
    digest: &str,
    base: u64,
    session: SessionId,
) -> Result<andromeda_runtime::sessions::ChangeJudgement, SessionError> {
    judge_at(svc, c, digest, base, session, now()).await
}

async fn judge_at(
    svc: &SessionService,
    c: &andromeda_core::ChangeClassification,
    digest: &str,
    base: u64,
    session: SessionId,
    at: DateTime<Utc>,
) -> Result<andromeda_runtime::sessions::ChangeJudgement, SessionError> {
    let facts = andromeda_policy::ChangeFacts {
        id: andromeda_core::ChangeId::new(),
        content_digest: digest,
        base_generation: andromeda_core::GenerationId::new(base).unwrap(),
        classification: c,
        // These changes touch no model files: V5 has nothing to remove.
        removes_default_route: andromeda_policy::RouteRemoval::No,
    };
    svc.judge_change(session, &facts, at).await
}

/// A clean Ring 1 tightening: allowed in an open, valid session.
fn clean_ring1() -> andromeda_core::ChangeClassification {
    serde_json::from_value(
        json!({"ring":"ring1","direction":"tighten","kinds":["policy_rule"],
        "executable":false,"adds_egress":[],"adds_secret_refs":[],"packages":[]}),
    )
    .unwrap()
}

/// #277 review minor 2: a change the session would allow is never judged
/// allowed through a session that cannot decide. Its envelope expired
/// (still open): a Deny `envelope_expired` verdict, not `NotFound`. An
/// emergency stop: Deny `stopped`. Closed, whether it has left memory or
/// is still there (a close that failed after its record was written):
/// `NotFound`.
#[tokio::test]
async fn a_change_is_not_judged_through_an_expired_stopped_or_closed_session() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let ring1 = clean_ring1();
    let digest = "d".repeat(64);
    let effect_codes = |j: &andromeda_runtime::sessions::ChangeJudgement| {
        (
            j.verdict.effect,
            j.verdict
                .reasons
                .iter()
                .map(|r| r.code.as_str().to_owned())
                .collect::<Vec<_>>(),
        )
    };
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let j = judge_one(&k.svc, &ring1, &digest, 1, id).await.unwrap();
    assert_eq!(j.verdict.effect, Effect::Allow, "the baseline");
    // Interactive envelopes last 12 hours; nothing has closed it yet.
    let j = judge_at(&k.svc, &ring1, &digest, 1, id, hours(13))
        .await
        .unwrap();
    assert_eq!(
        effect_codes(&j),
        (Effect::Deny, vec!["envelope_expired".to_owned()])
    );
    assert!(k.svc.open_sessions().contains(&id));
    // Emergency stop, then released.
    k.ctx.set_stopped(true);
    let j = judge_one(&k.svc, &ring1, &digest, 1, id).await.unwrap();
    assert_eq!(effect_codes(&j), (Effect::Deny, vec!["stopped".to_owned()]));
    k.ctx.set_stopped(false);
    let j = judge_one(&k.svc, &ring1, &digest, 1, id).await.unwrap();
    assert_eq!(j.verdict.effect, Effect::Allow);
    // Closed: out of memory.
    k.svc
        .close(Principal::Harness, id, None, now())
        .await
        .unwrap();
    assert!(!k.svc.open_sessions().contains(&id));
    assert!(matches!(
        judge_one(&k.svc, &ring1, &digest, 1, id).await,
        Err(SessionError::NotFound(_))
    ));
    // Closed but still in memory: its close failed after `closed` was
    // written (as in `a_reference_to_a_closed_session_still_in_memory_is_freed`).
    let parent = k.create(SessionOrigin::Interactive).await.unwrap();
    let (child, _) = k.create_ref(sub(parent), "lisa:p:subagent").await.unwrap();
    // Open, it is judged (its own verdict: a subagent has no harness grant).
    let j = judge_one(&k.svc, &ring1, &digest, 1, child).await.unwrap();
    assert_eq!(
        effect_codes(&j),
        (Effect::Deny, vec!["no_grant".to_owned()])
    );
    k.writer
        .faults()
        .fail_write_in
        .store(3, std::sync::atomic::Ordering::SeqCst);
    assert!(
        k.svc
            .close(Principal::Harness, child, None, now())
            .await
            .is_err()
    );
    assert!(k.svc.open_sessions().contains(&child));
    assert!(matches!(
        judge_one(&k.svc, &ring1, &digest, 1, child).await,
        Err(SessionError::NotFound(_))
    ));
    // The injected fault failed the writer on purpose; it recovers.
    tokio::time::timeout(Duration::from_secs(10), async {
        while k.writer.flush().await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the writer recovers");
    k.stop().await;
}

/// T08-7: T02 judges a harness change through the proposing session's
/// envelope and taint, with T08's facts (§4.10 rows): executable content
/// asks, a clean Ring 1 tightening passes, another base generation is
/// refused, taint asks. Nothing is asked or recorded in the session; a
/// session the harness did not create, or none, is `NotFound`.
#[tokio::test]
async fn a_change_is_judged_through_the_proposing_session() {
    use andromeda_core::ChangeClassification;
    use andromeda_runtime::sessions::ChangeJudgement;
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let class = |ring: &str, kind: &str, executable: bool| -> ChangeClassification {
        serde_json::from_value(json!({"ring":ring,"direction":"tighten","kinds":[kind],
            "executable":executable,"adds_egress":[],"adds_secret_refs":[],"packages":[]}))
        .unwrap()
    };
    let exec = class("ring2", "tool", true);
    let ring1 = class("ring1", "policy_rule", false);
    let digest = "d".repeat(64);
    let codes = |j: &ChangeJudgement| {
        j.verdict
            .reasons
            .iter()
            .map(|r| r.code.as_str().to_owned())
            .collect::<Vec<_>>()
    };
    let j = judge_one(&k.svc, &exec, &digest, 1, id).await.unwrap();
    assert_eq!(j.verdict.effect, Effect::Ask);
    assert!(
        codes(&j).contains(&"executable_content".to_owned()),
        "{:?}",
        codes(&j)
    );
    let j = judge_one(&k.svc, &ring1, &digest, 1, id).await.unwrap();
    assert_eq!((j.verdict.effect, j.tainted), (Effect::Allow, false));
    let j = judge_one(&k.svc, &ring1, &digest, 2, id).await.unwrap();
    assert_eq!(j.verdict.effect, Effect::Deny);
    assert_eq!(codes(&j), ["generation_conflict"]);
    k.svc
        .taint(
            Principal::Harness,
            id,
            vec![web_taint("https://a.test/")],
            now(),
        )
        .await
        .unwrap();
    let j = judge_one(&k.svc, &ring1, &digest, 1, id).await.unwrap();
    assert_eq!(j.verdict.effect, Effect::Ask);
    assert!(codes(&j).contains(&"tainted_session".to_owned()));
    assert!(j.tainted);
    assert_eq!(j.taint_sources.len(), 1);
    // Nothing asked, nothing recorded.
    assert_eq!(k.approvals.asked(), 0);
    let SessionView::Full(view) = k.svc.get(Principal::Harness, id, 20).await.unwrap() else {
        panic!("corrupt");
    };
    assert_eq!(view.recent_calls.len(), 0);
    // Not the harness's own, or none: one answer.
    let theirs = k
        .create_by(Principal::Kernel, SessionOrigin::Interactive)
        .await
        .unwrap();
    for other in [theirs, SessionId::new()] {
        assert!(matches!(
            judge_one(&k.svc, &ring1, &digest, 1, other).await,
            Err(SessionError::NotFound(_))
        ));
    }
    k.stop().await;
}

// The cold path (T03 §4.7.2, T03-12): calls older than the window a
// session keeps in memory (`RECENT_CALLS`, T03-17) are read from its log.

/// `cargo test` with no network: allowed, an `Execute` the executor can run.
fn run_tests_call() -> CallRequest {
    request(CallId::new(), json!([execute(&["test"], "none")]))
}

/// `n` allowed calls on `id`, so as many older ones leave the window.
async fn fill(k: &Kernel, id: SessionId, n: usize) {
    for _ in 0..n {
        let d = k
            .svc
            .authorize(Principal::Harness, id, run_tests_call(), now())
            .await
            .unwrap();
        assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
    }
}

/// A session whose first call (returned with its decision) is older than
/// the window.
async fn past_the_window(k: &Kernel) -> (SessionId, CallRequest, andromeda_core::Decision) {
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let old = run_tests_call();
    let decided = k
        .svc
        .authorize(Principal::Harness, id, old.clone(), now())
        .await
        .unwrap();
    assert_eq!(decided.effect, Effect::Allow, "{:?}", decided.reasons);
    fill(k, id, andromeda_runtime::sessions::RECENT_CALLS).await;
    let state = k.svc.state_in_memory(id).await.unwrap();
    assert!(state.recent.get(old.call).is_none());
    assert!(state.recent.may_be_older(old.call));
    (id, old, decided)
}

fn session_records(k: &Kernel, id: SessionId, kind: &str) -> usize {
    fs_read(&k.dirs.open_dir(id).join("events.jsonl"))
        .lines()
        .filter(|l| l.contains(&format!(r#""rec":{{"type":"{kind}""#)))
        .count()
}

/// An outcome for a call past the window is found on disk and recorded
/// once: the same report again (also after a restart) gets the same
/// answer without a second record, a different one is a conflict. The
/// executor finds the call there too and may start it once.
#[tokio::test]
async fn an_outcome_past_the_window_is_recorded_once() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (id, old, _) = past_the_window(&k).await;
    let outcome = |r: OutcomeReport| k.svc.record_outcome(Principal::Harness, id, r, now());
    let ack = outcome(report(old.call, OutcomeStatus::Succeeded))
        .await
        .unwrap();
    assert!(ack.recorded && ack.authorized, "{ack:?}");
    assert_eq!(
        outcome(report(old.call, OutcomeStatus::Succeeded))
            .await
            .unwrap(),
        ack
    );
    assert!(matches!(
        outcome(report(old.call, OutcomeStatus::Failed)).await,
        Err(SessionError::OutcomeConflict(_))
    ));
    match k.svc.authorized_execute(id, old.call, now()).await.unwrap() {
        ExecLookup::Found(found) => assert_eq!(found.consumed_by, None),
        other => panic!("{other:?}"),
    }
    let start = |exec: &str| k.svc.consume_execute(id, old.call, exec.into(), now());
    assert!(start("exec-1").await.unwrap());
    assert!(!start("exec-2").await.unwrap(), "started at most once");
    k.stop().await;
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let ack_again = k
        .svc
        .record_outcome(
            Principal::Harness,
            id,
            report(old.call, OutcomeStatus::Succeeded),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(ack_again, ack);
    assert!(
        !k.svc
            .consume_execute(id, old.call, "exec-3".into(), now())
            .await
            .unwrap()
    );
    assert_eq!(session_records(&k, id, "outcome"), 1);
    assert_eq!(session_records(&k, id, "executed"), 1);
    k.stop().await;
}

/// A call the session never had is still `CallNotFound` (and unknown to
/// the executor), answered from memory without reading the log: with a
/// byte of an early record changed in place, the unknown call does not
/// notice, while the older call's cold path does and sets the session
/// aside as a load does (the `Corrupt` view, audited), never a 503.
#[tokio::test]
async fn a_call_that_never_was_is_not_found_without_reading_the_log() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (id, old, _) = past_the_window(&k).await;
    // One hex digit of the first record's `prev`, in place (the writer
    // holds the file).
    let log = k.dirs.open_dir(id).join("events.jsonl");
    let at = fs_read(&log).find(r#""prev":"0"#).unwrap() + r#""prev":""#.len();
    {
        use std::io::{Seek as _, SeekFrom, Write as _};
        let mut file = std::fs::OpenOptions::new().write(true).open(&log).unwrap();
        file.seek(SeekFrom::Start(at as u64)).unwrap();
        file.write_all(b"1").unwrap();
    }
    let never = CallId::new();
    assert!(matches!(
        k.svc
            .record_outcome(Principal::Harness, id, report(never, OutcomeStatus::Succeeded), now())
            .await,
        Err(SessionError::CallNotFound(c)) if c == never
    ));
    assert_eq!(
        k.svc.authorized_execute(id, never, now()).await.unwrap(),
        ExecLookup::NotFound
    );
    assert!(matches!(
        k.svc.exec_started(id, never, Usage::default(), now()).await,
        Err(SessionError::CallNotFound(_))
    ));
    assert!(k.svc.is_open(id), "nothing read the log");
    // The older call reads it: set aside, as a corrupt log at load.
    assert!(matches!(
        k.svc
            .record_outcome(
                Principal::Harness,
                id,
                report(old.call, OutcomeStatus::Succeeded),
                now()
            )
            .await,
        Err(SessionError::NotFound(_))
    ));
    assert!(!k.svc.is_open(id));
    assert_eq!(
        k.svc.get(Principal::Operator, id, 5).await.unwrap(),
        SessionView::Corrupt { id }
    );
    k.writer.flush().await.unwrap();
    assert!(
        audit_records(&vol)
            .iter()
            .any(|r| r["kind"] == "session.closed"
                && r["session"] == json!(id)
                && r["data"]["reason"] == "corrupt")
    );
    k.stop().await;
}

/// P5's rule past the window: an allowed call sent again 1025 calls later
/// gets its stored decision, with nothing written or charged (also after a
/// restart); changed content under its ID is a conflict, not a new call.
#[tokio::test]
async fn a_replay_past_the_window_returns_its_decision_without_charging() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (id, old, decided) = past_the_window(&k).await;
    let before = k.view(id).await;
    let records = session_records(&k, id, "call");
    let replay = k
        .svc
        .authorize(Principal::Harness, id, old.clone(), now())
        .await
        .unwrap();
    assert_eq!(replay, decided);
    let after = k.view(id).await;
    assert_eq!(
        (after.calls_total, &after.usage),
        (before.calls_total, &before.usage)
    );
    assert_eq!(session_records(&k, id, "call"), records, "nothing written");
    let changed = CallRequest {
        actions: run_tests_call().actions,
        summary: "run the tests again".into(),
        ..old.clone()
    };
    assert!(matches!(
        k.svc
            .authorize(Principal::Harness, id, changed, now())
            .await,
        Err(SessionError::CallConflict(_))
    ));
    k.stop().await;
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    assert_eq!(
        k.svc
            .authorize(Principal::Harness, id, old, now())
            .await
            .unwrap(),
        decided
    );
    assert_eq!(k.view(id).await.calls_total, before.calls_total);
    assert_eq!(session_records(&k, id, "call"), records);
    k.stop().await;
}

/// `(call, effect, audit_seq, outcome)` of each recent call a view shows.
fn listed(
    v: &andromeda_runtime::sessions::FullView,
) -> Vec<(CallId, Effect, u64, Option<OutcomeStatus>)> {
    v.recent_calls
        .iter()
        .map(|c| (c.call, c.effect, c.audit_seq, c.outcome))
        .collect()
}

/// T03-17: `GET ?calls=n` reads calls past the window back exactly as a
/// window that kept them all would show them: the newest `n` (at most
/// 200), newest first, with their outcomes; from memory up to the window,
/// from the log past it; open, after a restart, and closed.
#[tokio::test]
async fn get_reads_calls_past_the_window_back_exactly() {
    use andromeda_runtime::sessions::RECENT_CALLS;
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let mut all = Vec::new();
    for i in 0..250 {
        let req = run_tests_call();
        let d = k
            .svc
            .authorize(Principal::Harness, id, req.clone(), now())
            .await
            .unwrap();
        let outcome = (i % 3 == 0).then_some(OutcomeStatus::Succeeded);
        if let Some(status) = outcome {
            k.svc
                .record_outcome(Principal::Harness, id, report(req.call, status), now())
                .await
                .unwrap();
        }
        all.push((d.call, d.effect, d.audit_seq, outcome));
    }
    all.reverse();
    let state = k.svc.state_in_memory(id).await.unwrap();
    assert_eq!(state.recent.len(), RECENT_CALLS);
    let check = |v: &andromeda_runtime::sessions::FullView, n: usize| {
        let want = &all[..n.min(200)];
        assert_eq!(listed(v), want, "calls={n}");
    };
    for n in [20, RECENT_CALLS, RECENT_CALLS + 1, 100, 200, 500] {
        check(
            &full(&k.svc.get(Principal::Operator, id, n).await.unwrap()),
            n,
        );
    }
    k.stop().await;
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    check(
        &full(&k.svc.get(Principal::Operator, id, 200).await.unwrap()),
        200,
    );
    k.svc
        .close(Principal::Harness, id, None, now())
        .await
        .unwrap();
    for n in [20, 200] {
        check(
            &full(&k.svc.get(Principal::Operator, id, n).await.unwrap()),
            n,
        );
    }
    k.stop().await;
}

/// T03-17: an execution started and not reported stays in memory past the
/// window (pinned), so it still keeps a subagent from its idle close until
/// its own time limit, as with a window that kept every call.
#[tokio::test]
async fn an_execution_in_flight_past_the_window_still_holds_a_subagent() {
    use andromeda_runtime::sessions::RECENT_CALLS;
    let vol = Volume::new();
    let cfg = SessionConfig {
        subagent_idle_close_seconds: 30,
        ..SessionConfig::default()
    };
    let k = vol.run(Issuer::new(7), cfg.clone()).await;
    let parent = k.create(SessionOrigin::Interactive).await.unwrap();
    let child = k.create(sub(parent)).await.unwrap();
    let call = CallId::new();
    k.svc
        .authorize(
            Principal::Harness,
            child,
            request(call, json!([execute(&["test"], "none")])),
            now(),
        )
        .await
        .unwrap();
    let ExecLookup::Found(found) = k.svc.authorized_execute(child, call, now()).await.unwrap()
    else {
        panic!("the execution was not allowed");
    };
    assert!(
        k.svc
            .consume_execute(child, call, "exec-1".into(), now())
            .await
            .unwrap()
    );
    fill(&k, child, RECENT_CALLS + 8).await;
    let state = k.svc.state_in_memory(child).await.unwrap();
    assert!(state.recent.get(call).is_some(), "pinned past the window");
    assert!(state.recent.older_count() > 0);
    let limit = i64::from(found.constraints.limits.wall_seconds)
        + andromeda_runtime::sessions::EXEC_OUTCOME_GRACE_SECONDS;
    let during = now() + TimeDelta::seconds(limit - 1);
    assert_eq!(k.svc.close_idle(during).await.unwrap(), vec![]);
    // The same after a restart: the log folds back to it.
    k.stop().await;
    let k = vol.run(Issuer::new(7), cfg).await;
    assert_eq!(k.svc.close_idle(during).await.unwrap(), vec![]);
    let after = now() + TimeDelta::seconds(limit + 1);
    let closed = k.svc.close_idle(after).await.unwrap();
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].session, child);
    k.stop().await;
}

/// T03-17: the grants a session approval gave that a refused re-issue did
/// not add stay owed past the window (pinned), and the first call after
/// the issuer accepts again adds them.
#[tokio::test]
async fn grants_owed_past_the_window_are_still_added() {
    use andromeda_runtime::sessions::RECENT_CALLS;
    let vol = Volume::new();
    let issuer = Issuer::new(7);
    let k = vol.run(Arc::clone(&issuer), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    issuer
        .refuse_reissue
        .store(true, std::sync::atomic::Ordering::SeqCst);
    approve_for_session(&k, id, CallId::new(), "/srv/api").await;
    fill(&k, id, RECENT_CALLS + 8).await;
    assert!(
        k.svc
            .state_in_memory(id)
            .await
            .unwrap()
            .recent
            .older_count()
            > 0
    );
    assert_eq!(person_grants(&k.view(id).await), 0);
    issuer
        .refuse_reissue
        .store(false, std::sync::atomic::Ordering::SeqCst);
    fill(&k, id, 1).await;
    assert_eq!(person_grants(&k.view(id).await), 1);
    k.stop().await;
}

/// T03-17, release blocker 13: at the T02 worst case, `uses = 20000` (the
/// factory templates' largest), with the filter of calls that left the
/// window at its bound, a call that left it 20 000 calls ago is found
/// (asked again it gets its own decision; its outcome is recorded) and an
/// ID the session never had stays unknown, even one the filter holds (a
/// false positive, which the log turns down).
#[tokio::test]
async fn at_the_uses_budget_an_old_call_is_found_and_a_stranger_stays_unknown() {
    use andromeda_runtime::sessions::{OLDER_CAPACITY, RECENT_CALLS};
    let vol = Volume {
        lazy_sync: true,
        ..Volume::new()
    };
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    assert_eq!(k.view(id).await.budget.uses, Some(OLDER_CAPACITY));
    let first = run_tests_call();
    let decided = k
        .svc
        .authorize(Principal::Harness, id, first.clone(), now())
        .await
        .unwrap();
    assert_eq!(decided.effect, Effect::Allow, "{:?}", decided.reasons);
    // Every call is recorded, the ones past the budget refused.
    for _ in 1..usize::try_from(OLDER_CAPACITY).unwrap() + RECENT_CALLS {
        k.svc
            .authorize(Principal::Harness, id, run_tests_call(), now())
            .await
            .unwrap();
    }
    let state = k.svc.state_in_memory(id).await.unwrap();
    assert_eq!(state.recent.older_count(), OLDER_CAPACITY);
    assert!(state.recent.get(first.call).is_none());
    // Found: its own decision, and an outcome for it is recorded.
    let again = k
        .svc
        .authorize(Principal::Harness, id, first.clone(), now())
        .await
        .unwrap();
    assert_eq!(again, decided);
    let ack = k
        .svc
        .record_outcome(
            Principal::Harness,
            id,
            report(first.call, OutcomeStatus::Succeeded),
            now(),
        )
        .await
        .unwrap();
    assert!(ack.recorded && ack.authorized, "{ack:?}");
    // Unknown: a new ID, and one the filter holds though it was never issued.
    let held = std::iter::repeat_with(CallId::new)
        .take(1_000_000)
        .find(|c| state.recent.may_be_older(*c) && state.recent.get(*c).is_none())
        .expect("a false positive within a million IDs");
    for stranger in [CallId::new(), held] {
        assert!(matches!(
            k.svc
                .record_outcome(
                    Principal::Harness,
                    id,
                    report(stranger, OutcomeStatus::Succeeded),
                    now()
                )
                .await,
            Err(SessionError::CallNotFound(c)) if c == stranger
        ));
    }
    k.stop().await;
}

/// #367 review: a log cut between an old call's record and its `executed`
/// is a valid prefix, so it still verifies; but it ends before the
/// session's state, so the cold path finds it corrupt instead of an
/// unexecuted call: the executor cannot start the call a second time.
#[tokio::test]
async fn a_log_cut_between_an_old_call_and_its_execution_is_corrupt() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let x = run_tests_call();
    let d = k
        .svc
        .authorize(Principal::Harness, id, x.clone(), now())
        .await
        .unwrap();
    assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
    assert!(
        k.svc
            .consume_execute(id, x.call, "exec-1".into(), now())
            .await
            .unwrap()
    );
    // Reported, so it is not pinned (an execution in flight would be) and
    // leaves the window; the cut below takes its outcome too.
    k.svc
        .record_outcome(
            Principal::Harness,
            id,
            report(x.call, OutcomeStatus::Succeeded),
            now(),
        )
        .await
        .unwrap();
    fill(&k, id, andromeda_runtime::sessions::RECENT_CALLS).await;
    assert!(
        k.svc
            .state_in_memory(id)
            .await
            .unwrap()
            .recent
            .may_be_older(x.call)
    );
    // Cut right after the call's record: its `executed` and everything
    // after are gone, and what is left still verifies.
    let log = k.dirs.open_dir(id).join("events.jsonl");
    let text = fs_read(&log);
    let mut keep = 0;
    for line in text.split_inclusive('\n') {
        keep += line.len();
        if line.contains(r#""type":"call""#) && line.contains(&x.call.to_string()) {
            break;
        }
    }
    assert!(keep < text.len());
    std::fs::OpenOptions::new()
        .write(true)
        .open(&log)
        .unwrap()
        .set_len(keep as u64)
        .unwrap();
    // Refused (not started), and the log set aside: without the check the
    // call record without its `executed` would make it runnable again.
    let again = k
        .svc
        .consume_execute(id, x.call, "exec-2".into(), now())
        .await
        .unwrap();
    assert!(!again, "started a second time");
    assert!(k.dirs.is_corrupt(id));
    k.stop().await;
}

/// #367 review: the cold path on a closed session (`closed_call`). A call
/// that left the window before the close: its outcome is recorded once
/// (the same report again gets the same answer, a different one a
/// conflict), and the executor finds it (the closed branch of
/// `authorized_execute`); a call the session never had is not found. A
/// closed log changed before its close checkpoint is found when the cold
/// path reads it, and set aside (`set_aside_closed`): the outcome then
/// finds no session.
#[tokio::test]
async fn the_cold_path_reads_closed_sessions() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (id, old, _) = past_the_window(&k).await;
    let (other, other_old, _) = past_the_window(&k).await;
    for s in [id, other] {
        k.svc
            .close(Principal::Harness, s, None, now())
            .await
            .unwrap();
    }
    assert!(!k.svc.is_open(id));
    let outcome = |s, r: OutcomeReport| k.svc.record_outcome(Principal::Harness, s, r, now());
    let ack = outcome(id, report(old.call, OutcomeStatus::Succeeded))
        .await
        .unwrap();
    assert!(ack.recorded && ack.authorized, "{ack:?}");
    assert_eq!(
        outcome(id, report(old.call, OutcomeStatus::Succeeded))
            .await
            .unwrap(),
        ack
    );
    assert!(matches!(
        outcome(id, report(old.call, OutcomeStatus::Failed)).await,
        Err(SessionError::OutcomeConflict(_))
    ));
    assert!(matches!(
        k.svc.authorized_execute(id, old.call, now()).await.unwrap(),
        ExecLookup::Found(_)
    ));
    assert_eq!(
        k.svc
            .authorized_execute(id, CallId::new(), now())
            .await
            .unwrap(),
        ExecLookup::NotFound
    );
    // The other one's log, changed before its close checkpoint.
    let log = k.dirs.closed_dir(other).join("events.jsonl");
    k.stop().await;
    let text = fs_read(&log);
    std::fs::write(&log, text.replacen(r#""prev":"0"#, r#""prev":"1"#, 1)).unwrap();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    assert!(!k.dirs.is_corrupt(other));
    assert!(matches!(
        k.svc
            .record_outcome(
                Principal::Harness,
                other,
                report(other_old.call, OutcomeStatus::Succeeded),
                now()
            )
            .await,
        Err(SessionError::NotFound(_))
    ));
    assert!(k.dirs.is_corrupt(other));
    k.stop().await;
}

/// `log` with the record of `call` made to name another call and the
/// chain recomputed after it: it verifies from genesis and still ends at
/// the same seq.
fn rewrite_without(log: &std::path::Path, call: CallId) {
    let text = fs_read(log);
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let at = lines
        .iter()
        .position(|l| l.contains(r#""type":"call""#) && l.contains(&call.to_string()))
        .unwrap();
    lines[at] = lines[at].replace(&call.to_string(), &CallId::new().to_string());
    for i in at + 1..lines.len() {
        let mut v: serde_json::Value = serde_json::from_str(&lines[i]).unwrap();
        v["prev"] = json!(andromeda_core::audit::previous_line_hash(
            lines[i - 1].as_bytes()
        ));
        lines[i] = v.to_string();
    }
    std::fs::write(log, lines.join("\n") + "\n").unwrap();
}

/// #367 and #398 reviews, with the call index (T03-20): a log rewritten
/// without an old call's record (the record names another call and the
/// chain is recomputed after it, so it verifies and still ends where the
/// session is). The running kernel holds the log's anchors (T03 §4.4.6),
/// so the cold path catches the rewrite: the session is set aside and the
/// call is never decided or run. Rewritten while the kernel is down, no
/// reader can find a recomputed chain (§4.3.3): after the restart the call
/// is unknown (`CallNotFound`), as a filter false positive would be, never
/// decided or run as one the log has.
#[tokio::test]
async fn an_old_call_missing_from_a_rewritten_log_is_never_decided() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (running, old, _) = past_the_window(&k).await;
    let (stopped, old_stopped, _) = past_the_window(&k).await;
    let stopped_log = k.dirs.open_dir(stopped).join("events.jsonl");
    rewrite_without(&k.dirs.open_dir(running).join("events.jsonl"), old.call);
    let ack = k
        .svc
        .record_outcome(
            Principal::Harness,
            running,
            report(old.call, OutcomeStatus::Succeeded),
            now(),
        )
        .await;
    assert!(matches!(ack, Err(SessionError::NotFound(_))), "{ack:?}");
    assert!(k.dirs.is_corrupt(running));
    k.stop().await;

    rewrite_without(&stopped_log, old_stopped.call);
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let ack = k
        .svc
        .record_outcome(
            Principal::Harness,
            stopped,
            report(old_stopped.call, OutcomeStatus::Succeeded),
            now(),
        )
        .await;
    assert!(
        matches!(ack, Err(SessionError::CallNotFound(c)) if c == old_stopped.call),
        "{ack:?}"
    );
    assert!(!k.dirs.is_corrupt(stopped));
    k.stop().await;
}

/// #398 review: `GET ?calls=n` past the window reads the log as the cold
/// path does (`find_newest`), so a log cut to a valid prefix (here before
/// its newest call records) is corrupt there too: set aside, never a
/// shorter list of calls.
#[tokio::test]
async fn get_past_the_window_refuses_a_log_cut_to_a_prefix() {
    use andromeda_runtime::sessions::RECENT_CALLS;
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    fill(&k, id, RECENT_CALLS + 20).await;
    let log = k.dirs.open_dir(id).join("events.jsonl");
    let text = fs_read(&log);
    let last_call = text
        .split_inclusive('\n')
        .scan(0, |at, line| {
            let start = *at;
            *at += line.len();
            Some((start, line))
        })
        .filter(|(_, line)| line.contains(r#""type":"call""#))
        .map(|(start, _)| start)
        .last()
        .unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&log)
        .unwrap()
        .set_len(last_call as u64)
        .unwrap();
    let read = k.svc.get(Principal::Operator, id, 200).await;
    assert!(matches!(read, Err(SessionError::NotFound(_))), "{read:?}");
    assert!(k.dirs.is_corrupt(id));
    assert_eq!(
        k.svc.get(Principal::Operator, id, 5).await.unwrap(),
        SessionView::Corrupt { id }
    );
    k.stop().await;
}

/// #398 review: past [`PINNED_CALLS`] pinned calls, an execution in flight
/// is kept before owed grants. One execution started (the oldest call),
/// then eight approvals whose grants a refused re-issue leaves owed: once
/// all nine are past the window, the oldest owed one leaves and the
/// execution stays. A replay of the log (no checkpoint) keeps the same.
#[tokio::test]
async fn past_eight_pinned_calls_an_execution_in_flight_stays_before_owed_grants() {
    use andromeda_runtime::sessions::{PINNED_CALLS, RECENT_CALLS};
    let vol = Volume::new();
    let issuer = Issuer::new(7);
    let k = vol.run(Arc::clone(&issuer), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let exec = start_execution(&k, id).await;
    issuer
        .refuse_reissue
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let mut owed = Vec::new();
    for n in 0..PINNED_CALLS {
        let call = CallId::new();
        approve_for_session(&k, id, call, &format!("/srv/h{n}")).await;
        owed.push(call);
    }
    fill(&k, id, RECENT_CALLS).await;
    let check = |state: &andromeda_runtime::sessions::SessionState| {
        assert!(state.recent.get(exec).is_some(), "the execution stays");
        assert!(
            state.recent.get(owed[0]).is_none(),
            "the oldest owed leaves"
        );
        assert!(state.recent.may_be_older(owed[0]));
        for call in &owed[1..] {
            assert!(state.recent.get(*call).is_some());
        }
        assert_eq!(state.recent.len(), RECENT_CALLS + PINNED_CALLS);
    };
    check(&k.svc.state_in_memory(id).await.unwrap());
    let checkpoint = k.dirs.open_dir(id).join("checkpoint.json");
    k.stop().await;
    // Replayed from the log, not read back from a checkpoint.
    let _ = std::fs::remove_file(&checkpoint);
    assert!(!checkpoint.exists());
    let k = vol.run(Arc::clone(&issuer), SessionConfig::default()).await;
    k.svc.get(Principal::Operator, id, 5).await.unwrap();
    check(&k.svc.state_in_memory(id).await.unwrap());
    k.stop().await;
}

/// #398 review: nine executions in flight past the window: the newest
/// eight stay, the oldest leaves the window (its subagent's idle close no
/// longer sees it; its outcome is still found on the cold path).
#[tokio::test]
async fn the_ninth_execution_in_flight_past_the_window_leaves() {
    use andromeda_runtime::sessions::{PINNED_CALLS, RECENT_CALLS};
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let mut started = Vec::new();
    for _ in 0..=PINNED_CALLS {
        started.push(start_execution(&k, id).await);
    }
    fill(&k, id, RECENT_CALLS).await;
    let state = k.svc.state_in_memory(id).await.unwrap();
    assert!(state.recent.get(started[0]).is_none(), "the oldest leaves");
    for call in &started[1..] {
        assert!(state.recent.get(*call).is_some());
    }
    assert_eq!(state.recent.len(), RECENT_CALLS + PINNED_CALLS);
    let ack = k
        .svc
        .record_outcome(
            Principal::Harness,
            id,
            report(started[0], OutcomeStatus::Succeeded),
            now(),
        )
        .await
        .unwrap();
    assert!(ack.recorded && ack.authorized, "{ack:?}");
    k.stop().await;
}

/// An allowed `Execute` started (`executed` written), not reported.
async fn start_execution(k: &Kernel, id: SessionId) -> CallId {
    let call = CallId::new();
    let d = k
        .svc
        .authorize(
            Principal::Harness,
            id,
            request(call, json!([execute(&["test"], "none")])),
            now(),
        )
        .await
        .unwrap();
    assert_eq!(d.effect, Effect::Allow, "{:?}", d.reasons);
    assert!(
        k.svc
            .consume_execute(id, call, format!("exec-{call}"), now())
            .await
            .unwrap()
    );
    call
}

/// #398 review: the cold path's reads run one at a time across sessions,
/// per permit, so the memory they hold is bounded however many sessions
/// need the cold path together (T03 §4.12). Eight sessions ask a call long
/// out of their window at the same moment: each gets its own decision back
/// through its call index, and no two index lookups were ever in flight
/// ([`INDEX_READS`]); no whole-log read was needed. Then all eight read
/// `?calls=200` past the window at once: no two whole-log reads were ever
/// in flight ([`COLD_READS`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_reads_run_one_at_a_time() {
    use andromeda_runtime::sessions::{COLD_READS, INDEX_READS};
    let vol = Volume {
        lazy_sync: true,
        ..Volume::new()
    };
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let mut old = Vec::new();
    for _ in 0..8 {
        let id = k.create(SessionOrigin::Interactive).await.unwrap();
        let first = run_tests_call();
        let decided = k
            .svc
            .authorize(Principal::Harness, id, first.clone(), now())
            .await
            .unwrap();
        fill(&k, id, 300).await;
        old.push((id, first, decided));
    }
    assert_eq!(k.svc.cold_reads_at_once(), 0);
    let ids: Vec<SessionId> = old.iter().map(|(id, _, _)| *id).collect();
    let mut together = tokio::task::JoinSet::new();
    for (id, first, decided) in old {
        let svc = k.svc.clone();
        together.spawn(async move {
            let again = svc
                .authorize(Principal::Harness, id, first, now())
                .await
                .unwrap();
            assert_eq!(again, decided);
        });
    }
    while let Some(done) = together.join_next().await {
        done.unwrap();
    }
    assert_eq!(k.svc.index_reads_at_once(), INDEX_READS);
    assert_eq!(k.svc.cold_reads_at_once(), 0, "the index answered");
    let mut together = tokio::task::JoinSet::new();
    for id in ids {
        let svc = k.svc.clone();
        together.spawn(async move {
            let SessionView::Full(view) = svc.get(Principal::Operator, id, 200).await.unwrap()
            else {
                panic!("corrupt")
            };
            assert_eq!(view.recent_calls.len(), 200);
        });
    }
    while let Some(done) = together.join_next().await {
        done.unwrap();
    }
    assert_eq!(k.svc.cold_reads_at_once(), COLD_READS);
    k.stop().await;
}

/// A session whose window has dropped calls (`?calls=200` reads its whole
/// log, `find_newest`), with the call it made first, long out of its window
/// (asked again, it is looked up through its call index), and that call's
/// decision.
async fn cold_session(k: &Kernel) -> (SessionId, CallRequest, andromeda_core::Decision) {
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let first = run_tests_call();
    let decided = k
        .svc
        .authorize(Principal::Harness, id, first.clone(), now())
        .await
        .unwrap();
    fill(k, id, 300).await;
    (id, first, decided)
}

/// Holds every whole-log read before it reads while alive, and lets them
/// go when dropped, also when the test fails: a held blocking read would
/// otherwise keep the runtime from shutting down, and the test would hang
/// instead of failing.
struct Held<'a>(&'a andromeda_runtime::sessions::SessionService);

impl<'a> Held<'a> {
    fn on(svc: &'a andromeda_runtime::sessions::SessionService) -> Self {
        svc.hold_whole_log_reads(true);
        Self(svc)
    }

    /// Only the whole-log reads of `id`.
    fn of(svc: &'a andromeda_runtime::sessions::SessionService, id: SessionId) -> Self {
        svc.hold_whole_log_reads_of(id);
        Self(svc)
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.hold_whole_log_reads(false);
    }
}

/// Wait (at most 10 s) until `pred` holds.
async fn eventually(what: &str, pred: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !pred() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting: {what}"));
}

/// #406 review: a cold read's permit belongs to the blocking read, not to
/// the caller's future. A caller is cancelled (its future dropped) while
/// its whole-log read runs: the read keeps the permit until it ends, so a
/// second whole-log read waits instead of running beside it (two such
/// reads at once is what [`COLD_READS`] bounds, T03 §4.12).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_cold_read_keeps_its_permit_until_it_ends() {
    let vol = Volume {
        lazy_sync: true,
        ..Volume::new()
    };
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (first, _, _) = cold_session(&k).await;
    let (second, _, _) = cold_session(&k).await;
    let held = Held::on(&k.svc);
    let svc = k.svc.clone();
    let cancelled = tokio::spawn(async move { svc.get(Principal::Operator, first, 200).await });
    eventually("the first read runs", || k.svc.cold_reads_now() == 1).await;
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());
    let svc = k.svc.clone();
    let waiting = tokio::spawn(async move { svc.get(Principal::Operator, second, 200).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        k.svc.cold_reads_now(),
        1,
        "the cancelled read still holds the permit; the second waits"
    );
    assert!(!waiting.is_finished());
    drop(held);
    let SessionView::Full(view) = waiting.await.unwrap().unwrap() else {
        panic!("corrupt")
    };
    assert_eq!(view.recent_calls.len(), 200);
    eventually("the cancelled read ended", || k.svc.cold_reads_now() == 0).await;
    assert_eq!(k.svc.cold_reads_at_once(), 1);
    k.stop().await;
}

/// #406 review: index lookups have their own permit ([`INDEX_READS`]), so
/// a whole-log read in progress (here a `?calls=200` held mid-read, as a
/// long one would be at 20 000 calls) does not hold up another session's
/// lookup of an old call by ID: it is answered, with its decision, while
/// the whole-log read still runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whole_log_read_does_not_hold_up_an_index_lookup() {
    let vol = Volume {
        lazy_sync: true,
        ..Volume::new()
    };
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let (long, _, _) = cold_session(&k).await;
    let (other, old, decided) = cold_session(&k).await;
    let held = Held::on(&k.svc);
    let svc = k.svc.clone();
    let reading = tokio::spawn(async move { svc.get(Principal::Operator, long, 200).await });
    eventually("the whole-log read runs", || k.svc.cold_reads_now() == 1).await;
    let again = tokio::time::timeout(
        Duration::from_secs(5),
        k.svc.authorize(Principal::Harness, other, old, now()),
    )
    .await
    .expect("the lookup is not held up")
    .unwrap();
    assert_eq!(again, decided);
    assert_eq!(
        k.svc.cold_reads_now(),
        1,
        "the whole-log read is still running"
    );
    assert_eq!(k.svc.index_reads_at_once(), 1);
    drop(held);
    reading.await.unwrap().unwrap();
    k.stop().await;
}

/// #441 review: every whole-log read of a closed log takes the
/// [`COLD_READS`] permit on the blocking pool, also the two that bypassed
/// it: the harness's ownership check (`harness_owns`, which `GET
/// /v2/audit?session=` and the harness's `/v2/approvals` listing ask) and
/// each closed ancestor a taint walks past. A late taint of a closed
/// grandchild is held at its closed root's read, inside the walk: that
/// read holds the permit, so ownership checks of closed sessions asked
/// meanwhile wait (one whole-log read in flight, never two; an open
/// session's is answered from memory), and once it goes every answer is
/// the one it was: the harness owns its own closed session, not the
/// kernel's, nor one that does not exist or is corrupt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ownership_and_taint_walk_reads_wait_for_the_cold_read_permit() {
    use andromeda_runtime::sessions::COLD_READS;
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let root = k.create(SessionOrigin::Interactive).await.unwrap();
    let child = k.create(sub(root)).await.unwrap();
    let grandchild = k.create(sub(child)).await.unwrap();
    let mine = k.create(SessionOrigin::Interactive).await.unwrap();
    let theirs = k
        .create_by(Principal::Kernel, SessionOrigin::Interactive)
        .await
        .unwrap();
    let open = k.create(SessionOrigin::Interactive).await.unwrap();
    // Closing the root closes its subagents.
    for id in [root, mine, theirs] {
        k.svc
            .close(Principal::Operator, id, None, now())
            .await
            .unwrap();
    }
    assert_eq!(k.svc.open_sessions(), BTreeSet::from([open]));
    let held = Held::of(&k.svc, root);
    let svc = k.svc.clone();
    let tainting = tokio::spawn(async move {
        svc.taint(
            Principal::Harness,
            grandchild,
            vec![web_taint("https://a.test/")],
            now(),
        )
        .await
    });
    // Its own log and its parent's are read; its root's waits.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(k.svc.cold_reads_now(), 1, "the walk holds the permit");
    assert!(!tainting.is_finished(), "the walk waits at its closed root");
    let asking: Vec<_> = [mine, theirs, mine, theirs]
        .into_iter()
        .map(|id| {
            let svc = k.svc.clone();
            tokio::spawn(async move { (id, svc.harness_owns(id).await) })
        })
        .collect();
    let from_memory = tokio::time::timeout(Duration::from_secs(5), k.svc.harness_owns(open))
        .await
        .expect("an open session's owner needs no read");
    assert!(from_memory);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        k.svc.cold_reads_now(),
        1,
        "the ownership checks wait for the permit"
    );
    assert!(asking.iter().all(|a| !a.is_finished()));
    assert!(!tainting.is_finished());
    drop(held);
    let ack = tainting.await.unwrap().unwrap();
    assert!(ack.tainted);
    assert_eq!(ack.propagated_to, NONE, "every ancestor is closed");
    for a in asking {
        let (id, owns) = a.await.unwrap();
        assert_eq!(owns, id == mine, "{id}");
    }
    assert_eq!(k.view(grandchild).await.taint.sources.len(), 1);
    // A corrupt closed session (its creator unknown), and none at all.
    let corrupt = SessionId::new();
    let dir = vol.paths.closed_sessions().join(corrupt.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("events.corrupt.jsonl"), b"x\n").unwrap();
    for other in [corrupt, SessionId::new()] {
        assert!(!k.svc.harness_owns(other).await, "{other}");
    }
    assert_eq!(k.svc.cold_reads_at_once(), COLD_READS);
    k.stop().await;
}

/// #441 review: the harness's `GET /v2/audit?session=` checks a closed
/// session's owner off the async thread. On this one-thread runtime the
/// check's read waits on the blocking pool, holding the [`COLD_READS`]
/// permit, while the runtime's thread stays free (the timeout fires);
/// once it goes the harness gets its session's audit, as before, and
/// someone else's closed session is the same 403.
#[tokio::test]
async fn the_harness_audit_scope_reads_a_closed_log_off_the_async_thread() {
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let mine = k.create(SessionOrigin::Interactive).await.unwrap();
    let theirs = k
        .create_by(Principal::Kernel, SessionOrigin::Interactive)
        .await
        .unwrap();
    for id in [mine, theirs] {
        k.svc
            .close(Principal::Operator, id, None, now())
            .await
            .unwrap();
    }
    let query = format!("session={mine}");
    let held = Held::on(&k.svc);
    let mut asking = Box::pin(audit_get(&k, Principal::Harness, &query));
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut asking)
            .await
            .is_err(),
        "the check waits for its read, and this thread is free meanwhile"
    );
    assert_eq!(
        k.svc.cold_reads_now(),
        1,
        "the read holds the permit on the blocking pool"
    );
    drop(held);
    let own = asking.await.unwrap();
    let records = own["records"].as_array().unwrap();
    assert!(!records.is_empty(), "{own}");
    assert!(records.iter().all(|r| r["session"] == json!(mine)));
    assert_eq!(
        audit_get(&k, Principal::Harness, &format!("session={theirs}"))
            .await
            .unwrap_err(),
        (403, "forbidden".into())
    );
    k.stop().await;
}

/// #441 review: a call asked, and past the window when it is approved and
/// decided again, is shown once by `GET ?calls=200` (`find_newest`), at the
/// newest place with its new decision, as a window that kept every call
/// would show it; the newest 20 are the window's own, open and closed.
#[tokio::test]
async fn get_past_the_window_shows_a_call_decided_again_once() {
    use andromeda_runtime::sessions::{FullView, RECENT_CALLS};
    let vol = Volume::new();
    let k = vol.run(Issuer::new(7), SessionConfig::default()).await;
    let id = k.create(SessionOrigin::Interactive).await.unwrap();
    let call = CallId::new();
    let req = request(call, json!([uncovered_write("/srv/a")]));
    let asked = k
        .svc
        .authorize(Principal::Harness, id, req.clone(), now())
        .await
        .unwrap();
    assert_eq!(asked.effect, Effect::Ask, "{:?}", asked.reasons);
    fill(&k, id, RECENT_CALLS + 8).await;
    let state = k.svc.state_in_memory(id).await.unwrap();
    assert!(state.recent.get(call).is_none(), "past the window");
    k.approvals
        .decide(asked.approval.unwrap(), ApprovalStatus::Approved);
    let allowed = k
        .svc
        .authorize(Principal::Harness, id, req, now())
        .await
        .unwrap();
    assert_eq!(allowed.effect, Effect::Allow, "{:?}", allowed.reasons);
    fill(&k, id, 2).await;
    let check = |all: &FullView, window: &FullView| {
        let shown: Vec<_> = all.recent_calls.iter().filter(|c| c.call == call).collect();
        assert_eq!(shown.len(), 1, "once");
        assert_eq!(all.recent_calls[2].call, call, "behind the two newer calls");
        assert_eq!(
            (shown[0].effect, shown[0].audit_seq, shown[0].approval),
            (Effect::Allow, allowed.audit_seq, allowed.approval)
        );
        assert_eq!(all.recent_calls.len(), 1 + RECENT_CALLS + 8 + 2);
        assert_eq!(all.recent_calls[..20], window.recent_calls[..]);
    };
    check(
        &full(&k.svc.get(Principal::Operator, id, 200).await.unwrap()),
        &k.view(id).await,
    );
    k.svc
        .close(Principal::Harness, id, None, now())
        .await
        .unwrap();
    check(
        &full(&k.svc.get(Principal::Operator, id, 200).await.unwrap()),
        &k.view(id).await,
    );
    k.stop().await;
}
