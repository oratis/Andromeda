//! T03-7 (first part): the session service's create, get, taint and close,
//! with subagent budget allocations (Q14 (b)) over a real volume, writer,
//! audit log and ledger, and an issuer over T02 `envelope_spec`.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use andromeda_core::{
    Budget, CapabilityId, Envelope, EnvelopeId, Grant, InstallLayout, Keyring, Paths, PathsConfig,
    Posture, Principal, SessionId, SessionOrigin, SigningKey, TaintKind, Usage, sign, verify,
};
use andromeda_policy::{
    BrokerFacts, EnvelopeRequest, ParentFacts, PathVars, RuleSet, RuleSource, TemplateError,
    envelope_spec,
};
use andromeda_runtime::audit::AUDIT_LOG;
use andromeda_runtime::sessions::{
    CloseReason, ContextSnapshot, CreateSession, EnvelopeIssuer, GrantLending, IssueError,
    IssueRequest, Issued, KernelContext, SessionConfig, SessionDirs, SessionError, SessionService,
    SessionView, TaintInput,
};
use andromeda_runtime::usage::LEDGER_LOG;
use andromeda_runtime::{
    AllocatedFrom, Allocation, AuditLog, AuditSettings, LogId, Reservation, Source, UsageStore,
    Writer, WriterConfig, open_audit, open_ledger,
};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::json;

const POLICY: &str = "../andromeda-policy/builtin";

fn now() -> DateTime<Utc> {
    "2026-12-03T01:00:00Z".parse().unwrap()
}

fn rules() -> RuleSet {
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
    .map(|n| ((*n).to_owned(), read(&format!("defaults/{n}"))))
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

fn posture() -> Posture {
    serde_json::from_value(json!({"kind":"disposable","boundary":"vm","principal_separation":"full",
      "egress_control":"enforced","sandbox_backend":"linux","sandbox_features":[],"personal_mounts":[],
      "cpu_limit_millis":null,"memory_limit_bytes":null,"degraded":[],"determined_at":now()}))
    .unwrap()
}

struct Context(Arc<ContextSnapshot>);

impl KernelContext for Context {
    fn snapshot(&self) -> Arc<ContextSnapshot> {
        Arc::clone(&self.0)
    }
}

fn context() -> Arc<Context> {
    let posture = posture();
    let attestation: andromeda_core::IsolationAttestation = serde_json::from_value(
        json!({"level":"sandbox","features":[],"boundary":"vm","backend":"linux-landlock"}),
    )
    .unwrap();
    Arc::new(Context(Arc::new(ContextSnapshot {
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
    })))
}

/// T04's issuer in miniature: T02 `envelope_spec`, issuer IDs, signatures.
struct Issuer {
    key: SigningKey,
    ring: Keyring,
}

impl Issuer {
    fn new(seed: u8) -> Arc<Self> {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let mut ring = Keyring::new();
        ring.insert(key.verifying_key());
        Arc::new(Self { key, ring })
    }
}

impl EnvelopeIssuer for Issuer {
    fn issue(&self, req: &IssueRequest<'_>) -> Result<Issued, IssueError> {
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
                requested_mode: req.requested_mode,
                posture: &req.ctx.posture,
                parent,
                model_routes: &req.ctx.model_routes,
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
        let grants: Vec<Grant> = spec
            .grants
            .iter()
            .map(|g| {
                let mut grant: Grant = serde_json::from_value(json!({
                    "id": CapabilityId::new(), "resource": g.resource, "issued_to": "harness",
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
        let mut envelope: Envelope = serde_json::from_value(json!({
            "id": EnvelopeId::new(), "session": req.session, "issued_to": "harness",
            "generation": req.ctx.generation, "mode": spec.mode, "origin": req.origin,
            "grants": grants, "budget": spec.budget, "posture_digest": req.ctx.posture_digest,
            "issued_at": req.now, "expires_at": spec.expires_at, "signature": placeholder}))
        .unwrap();
        envelope.signature = sign(&self.key, &envelope).unwrap();
        Ok(Issued {
            envelope,
            allocation: spec.allocation,
            lendings,
        })
    }

    fn verify_envelope(&self, env: &Envelope) -> bool {
        verify(&self.ring, env, &env.signature).is_verified()
            && env
                .grants
                .iter()
                .all(|g| verify(&self.ring, g, &g.signature).is_verified())
    }
}

/// A running kernel over one volume; `stop` and `run` again restart it.
struct Kernel {
    svc: SessionService,
    writer: Writer,
    usage: UsageStore,
    dirs: SessionDirs,
}

struct Volume {
    dir: tempfile::TempDir,
    paths: Paths,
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
        Self { dir, paths }
    }

    fn audit_dir(&self) -> PathBuf {
        self.dir.path().join("audit")
    }

    fn ledger_dir(&self) -> PathBuf {
        self.dir.path().join("ledger")
    }

    async fn run(&self, issuer: Arc<Issuer>, cfg: SessionConfig) -> Kernel {
        let settings = AuditSettings::default();
        std::fs::create_dir_all(self.audit_dir()).unwrap();
        let audit = open_audit(&self.audit_dir(), &settings, now()).unwrap();
        let audit_tail = audit.log.head().seq;
        let (ledger_log, ledger) = open_ledger(&self.ledger_dir(), now()).unwrap().into_parts();
        let mut wcfg = WriterConfig::new(self.dir.path().to_owned());
        wcfg.probe_min_free_bytes = 0;
        wcfg.max_delay = Duration::from_millis(1);
        wcfg.probe_every = Duration::from_millis(20);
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
        let svc = SessionService::start(
            dirs.clone(),
            writer.clone(),
            log,
            usage.clone(),
            issuer,
            context(),
            cfg,
            index,
            now(),
        )
        .await
        .unwrap();
        Kernel {
            svc,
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
        let view = self
            .svc
            .create(
                by,
                CreateSession {
                    origin,
                    requested_mode: None,
                    client_ref: Some("lisa:1".into()),
                },
                now(),
            )
            .await?;
        Ok(full(&view).id)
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
                },
                now(),
            )
            .await
            .unwrap();
    }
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
        .run(Issuer::new(7), SessionConfig { max_sessions: 2 })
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
