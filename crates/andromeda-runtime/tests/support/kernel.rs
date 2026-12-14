//! A kernel over one volume: startup steps 4 (the volume) and 6 (audit,
//! ledger and session logs verified and repaired, the writer, orphaned
//! reservations settled, a finished migration audited) as `andromedad`
//! runs them, then the session service. `start` again over the same
//! volume is a restart.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use andromeda_core::{
    ApprovalId, Budget, CallId, CallRequest, CapabilityId, Envelope, EnvelopeId, GenerationId,
    Grant, InstallLayout, Keyring, Paths, PathsConfig, Posture, Principal, Resource, SessionId,
    SessionOrigin, SigningKey, Usage, sign, verify,
};
use andromeda_policy::{
    ApprovalFacts, ApprovalStatus, BrokerFacts, EnvelopeRequest, ParentFacts, PathVars, RuleSet,
    RuleSource, TemplateError, envelope_spec,
};
use andromeda_runtime::audit::AUDIT_LOG;
use andromeda_runtime::sessions::{
    ApprovalPort, ApprovalRequest, ContextSnapshot, CreateSession, EnvelopeIssuer, FullView,
    GrantLending, IssueError, IssueRequest, Issued, KernelContext, NoSecrets, PortFuture, Ports,
    Requested, SessionConfig, SessionDirs, SessionService, SessionView,
};
use andromeda_runtime::usage::LEDGER_LOG;
use andromeda_runtime::volume::{self, Faults, Migration, Options};
use andromeda_runtime::{
    AuditEvent, AuditLog, AuditSettings, Durability, LogId, UsageStore, Writer, WriterConfig,
    open_audit, open_ledger,
};
use chrono::{DateTime, Utc};
use serde_json::json;

const POLICY: &str = "../andromeda-policy/builtin";

#[must_use]
pub fn now() -> DateTime<Utc> {
    "2026-12-03T01:00:00Z".parse().unwrap()
}

/// A volume rooted at `home`.
#[must_use]
pub fn paths(home: &Path) -> Paths {
    let cfg = PathsConfig {
        home: Some(home.to_owned()),
        ..PathsConfig::default()
    };
    Paths::resolve(&InstallLayout::LinuxFhs, &cfg).unwrap()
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

/// The kernel's context; T04 swaps the snapshot.
pub struct Context(Mutex<Arc<ContextSnapshot>>);

impl KernelContext for Context {
    fn snapshot(&self) -> Arc<ContextSnapshot> {
        Arc::clone(&self.0.lock().unwrap())
    }
}

impl Context {
    fn new(generation: u64, posture: &str) -> Arc<Self> {
        let posture: Posture = serde_json::from_value(json!({"kind":posture,"boundary":"vm",
          "principal_separation":"full","egress_control":"enforced","sandbox_backend":"linux",
          "sandbox_features":[],"personal_mounts":[],"cpu_limit_millis":null,
          "memory_limit_bytes":null,"degraded":[],"determined_at":now()}))
        .unwrap();
        let attestation: andromeda_core::IsolationAttestation = serde_json::from_value(
            json!({"level":"sandbox","features":[],"boundary":"vm","backend":"linux-landlock"}),
        )
        .unwrap();
        Arc::new(Self(Mutex::new(Arc::new(ContextSnapshot {
            rules: Arc::new(rules()),
            generation: GenerationId::new(generation).unwrap(),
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

    /// A generation is activated.
    pub fn activate(&self, generation: u64) {
        self.change(|s| s.generation = GenerationId::new(generation).unwrap());
    }

    /// T04 swaps the snapshot: a generation activated, the posture changed.
    pub fn change(&self, f: impl FnOnce(&mut ContextSnapshot)) {
        let mut current = self.0.lock().unwrap();
        let mut next = (**current).clone();
        f(&mut next);
        *current = Arc::new(next);
    }

    /// The posture changes without changing its kind (its CPU limit):
    /// another digest, so open envelopes are re-issued at their next call.
    pub fn set_cpu_limit(&self, millis: u64) {
        self.change(|s| {
            let mut p = serde_json::to_value(&*s.posture).unwrap();
            p["cpu_limit_millis"] = json!(millis);
            let p: Posture = serde_json::from_value(p).unwrap();
            s.posture_digest = p.digest().unwrap();
            s.posture = Arc::new(p);
        });
    }
}

/// T04's issuer in miniature: T02 `envelope_spec`, signed with one key.
struct Issuer {
    key: SigningKey,
    ring: Keyring,
}

impl Issuer {
    fn new() -> Arc<Self> {
        let key = SigningKey::from_bytes(&[7; 32]);
        let mut ring = Keyring::new();
        ring.insert(key.verifying_key());
        Arc::new(Self { key, ring })
    }

    fn grant(&self, value: serde_json::Value) -> Grant {
        let mut grant: Grant = serde_json::from_value(value).unwrap();
        grant.signature = sign(&self.key, &grant).unwrap();
        grant
    }
}

fn placeholder() -> serde_json::Value {
    json!({"key_id":"pending","sig":"00".repeat(64)})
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
        let mut lendings = Vec::new();
        let mut grants: Vec<Grant> = spec
            .grants
            .iter()
            .map(|g| {
                let grant = self.grant(json!({
                    "id": g.continues.unwrap_or_else(CapabilityId::new), "resource": g.resource,
                    "issued_to": "harness", "session": req.session, "issued_at": req.now,
                    "expires_at": null, "confirmation": g.confirmation, "budget": g.budget,
                    "source": {"from":"generation","generation":req.ctx.generation},
                    "signature": placeholder()}));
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
        let expires_at = req
            .not_after
            .map_or(spec.expires_at, |n| spec.expires_at.min(n));
        let mut envelope: Envelope = serde_json::from_value(json!({
            "id": EnvelopeId::new(), "session": req.session, "issued_to": "harness",
            "generation": req.ctx.generation, "mode": spec.mode, "origin": req.origin,
            "grants": grants, "budget": spec.budget, "posture_digest": req.ctx.posture_digest,
            "issued_at": req.now, "expires_at": expires_at, "signature": placeholder()}))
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
        approval: ApprovalId,
        resources: &[Resource],
        now: DateTime<Utc>,
    ) -> Result<Vec<Grant>, IssueError> {
        Ok(resources
            .iter()
            .map(|r| {
                self.grant(json!({
                    "id": CapabilityId::new(), "resource": r, "issued_to": "harness",
                    "session": session, "issued_at": now, "expires_at": null,
                    "confirmation": "never", "budget": null,
                    "source": {"from": "approval", "approval": approval},
                    "signature": placeholder()}))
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

/// T04's approval broker in miniature: every request stays pending until
/// a test approves it.
#[derive(Default)]
pub struct Approvals {
    asked: Mutex<BTreeMap<ApprovalId, String>>,
    status: Mutex<BTreeMap<ApprovalId, ApprovalStatus>>,
}

impl Approvals {
    /// A person approves `id` (for its call only).
    pub fn approve(&self, id: ApprovalId) {
        if self.asked.lock().unwrap().contains_key(&id) {
            self.status
                .lock()
                .unwrap()
                .insert(id, ApprovalStatus::Approved);
        }
    }
}

impl ApprovalPort for Approvals {
    fn session_closed(&self, _: SessionId) -> PortFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    fn request(&self, req: ApprovalRequest) -> PortFuture<'_, Result<Requested, String>> {
        let id = ApprovalId::new();
        self.asked.lock().unwrap().insert(id, req.digest);
        Box::pin(async move { Ok(Requested::Asked(id)) })
    }

    fn view(&self, id: ApprovalId) -> Option<ApprovalFacts> {
        let digest = self.asked.lock().unwrap().get(&id)?.clone();
        let status = self
            .status
            .lock()
            .unwrap()
            .get(&id)
            .copied()
            .unwrap_or(ApprovalStatus::Pending);
        Some(ApprovalFacts { id, digest, status })
    }

    fn consume(&self, id: ApprovalId) -> PortFuture<'_, Result<(), String>> {
        self.status
            .lock()
            .unwrap()
            .insert(id, ApprovalStatus::Consumed);
        Box::pin(async { Ok(()) })
    }
}

/// The release a start runs: its migrations and schema, and the volume's
/// crash points (§6 M1–M4).
#[derive(Clone, Copy)]
pub struct Release {
    pub migrations: &'static [Migration],
    pub current: u32,
    pub faults: Faults,
}

/// How one start runs.
#[derive(Clone)]
pub struct Boot {
    pub at: DateTime<Utc>,
    /// The active generation.
    pub generation: u64,
    /// The posture's kind (`disposable` or `personal`).
    pub posture: &'static str,
    pub audit: AuditSettings,
    /// `None`: this release's own migrations (`ensure_volume`).
    pub release: Option<Release>,
    /// Stop (as if killed) after step 6 settled the ledger and before it
    /// audits a finished migration (§6 M4, the step after `VERSION`).
    pub die_before_migration_audit: bool,
    /// The group commit waits an hour for `Batched` records instead of a
    /// millisecond: only a `Sync` transaction syncs them, so a power cut
    /// (`fault::arm_power_loss`) can find them unsynced.
    pub lazy_sync: bool,
    /// Records per call-index block (T03 §4.4.6); tests use small ones.
    pub call_block: u64,
    /// The unsynced bytes, and records, after which the writer syncs anyway
    /// (with `lazy_sync`, raise both to keep `Batched` records unsynced).
    pub writer_max_batch_bytes: usize,
    pub writer_max_records: usize,
}

impl Default for Boot {
    fn default() -> Self {
        Self {
            at: now(),
            generation: 1,
            posture: "disposable",
            audit: AuditSettings::default(),
            release: None,
            die_before_migration_audit: false,
            lazy_sync: false,
            call_block: andromeda_runtime::sessions::callindex::CALL_BLOCK,
            writer_max_batch_bytes: WriterConfig::new(std::path::PathBuf::new()).max_batch_bytes,
            writer_max_records: WriterConfig::new(std::path::PathBuf::new()).max_records,
        }
    }
}

#[allow(clippy::unnecessary_wraps)] // `volume::Available`
fn plenty(_: &Path) -> io::Result<u64> {
    Ok(u64::MAX)
}

/// A running kernel.
pub struct Kernel {
    pub paths: Paths,
    pub svc: SessionService,
    pub ctx: Arc<Context>,
    pub approvals: Arc<Approvals>,
    pub audit: AuditLog,
    pub writer: Writer,
    pub usage: UsageStore,
    pub dirs: SessionDirs,
}

fn failed(step: &str) -> impl FnOnce(String) -> String + '_ {
    move |e| format!("{step}: {e}")
}

/// The last part of startup step 6: a finished migration's audit record
/// (`volume.migrated`), then its journal cleared.
async fn audit_migration(paths: &Paths, audit: &AuditLog, boot: &Boot) -> Result<(), String> {
    let Some(journal) = volume::pending_audit(paths).unwrap() else {
        return Ok(());
    };
    if boot.die_before_migration_audit {
        return Err("died before auditing the migration".into());
    }
    let mut event = AuditEvent::new("volume.migrated", Principal::Kernel, "volume migrated");
    event.data = journal.audit_data();
    audit
        .append(event, Durability::Sync, boot.at)
        .await
        .map_err(|e| e.to_string())
        .map_err(failed("the migration's audit record"))?;
    volume::clear_pending_audit(paths).unwrap();
    Ok(())
}

impl Kernel {
    /// Start over the volume at `paths`.
    ///
    /// # Errors
    /// The step that refused to start, as text (a start that dies before
    /// the service comes up, `die_before_migration_audit`, too).
    pub async fn start(paths: &Paths, boot: &Boot) -> Result<Self, String> {
        match &boot.release {
            None => volume::ensure_volume(paths, boot.at),
            Some(r) => volume::ensure_volume_with(
                paths,
                boot.at,
                &Options {
                    migrations: r.migrations,
                    current: r.current,
                    available: &plenty,
                    faults: r.faults,
                },
            ),
        }
        .map_err(|e| e.to_string())
        .map_err(failed("the volume"))?;
        let audit_dir = paths.audit_dir();
        let opened = open_audit(&audit_dir, &boot.audit, boot.at)
            .map_err(|e| e.to_string())
            .map_err(failed("the audit log"))?;
        let audit_tail = opened.log.head().seq;
        let ledger_dir = paths.usage_dir().join("ledger");
        let (ledger_log, ledger) = open_ledger(&ledger_dir, boot.at)
            .map_err(|e| e.to_string())
            .map_err(failed("the ledger"))?
            .into_parts();
        let dirs = SessionDirs::new(paths).with_call_block(boot.call_block);
        let (index, _) = dirs
            .recover(audit_tail)
            .map_err(|e| e.to_string())
            .map_err(failed("the session logs"))?;
        let mut wcfg = WriterConfig::new(paths.home().to_owned());
        wcfg.probe_min_free_bytes = 0;
        wcfg.max_delay = if boot.lazy_sync {
            Duration::from_secs(3600)
        } else {
            Duration::from_millis(1)
        };
        wcfg.max_batch_bytes = boot.writer_max_batch_bytes;
        wcfg.max_records = boot.writer_max_records;
        let writer = Writer::start(
            wcfg,
            vec![
                (LogId::new(AUDIT_LOG), opened.log),
                (LogId::new(LEDGER_LOG), ledger_log),
            ],
        )
        .map_err(|e| e.to_string())
        .map_err(failed("the writer"))?;
        let audit = AuditLog::new(
            writer.clone(),
            &audit_dir,
            boot.audit.clone(),
            opened.active_first_seq,
            opened.active_opened_at,
        );
        let usage = UsageStore::new(writer.clone(), &ledger_dir, ledger);
        usage
            .recover(boot.at)
            .await
            .map_err(|e| e.to_string())
            .map_err(failed("the ledger's recovery"))?;
        audit_migration(paths, &audit, boot).await?;
        let ctx = Context::new(boot.generation, boot.posture);
        let approvals = Arc::new(Approvals::default());
        let svc = SessionService::start(
            dirs.clone(),
            writer.clone(),
            audit.clone(),
            usage.clone(),
            Ports {
                issuer: Issuer::new(),
                approvals: Arc::clone(&approvals) as Arc<dyn ApprovalPort>,
                ctx: Arc::clone(&ctx) as Arc<dyn KernelContext>,
                secrets: Arc::new(NoSecrets),
            },
            SessionConfig::default(),
            index,
            boot.at,
        )
        .await
        .map_err(|e| e.to_string())
        .map_err(failed("the session service"))?;
        Ok(Self {
            paths: paths.clone(),
            svc,
            ctx,
            approvals,
            audit,
            writer,
            usage,
            dirs,
        })
    }

    /// A clean stop: everything synced, the writer ended.
    pub async fn stop(self) {
        self.writer.flush().await.unwrap();
        drop(self.svc);
        self.writer.shutdown().unwrap();
    }

    pub async fn create(&self, origin: SessionOrigin) -> SessionId {
        let created = self
            .svc
            .create(
                Principal::Harness,
                CreateSession {
                    origin,
                    requested_mode: None,
                    client_ref: None,
                },
                now(),
            )
            .await
            .unwrap();
        full(&created.view).id
    }

    /// The operator's view of a session, open or closed.
    pub async fn view(&self, id: SessionId) -> FullView {
        full(&self.svc.get(Principal::Operator, id, 20).await.unwrap())
    }
}

#[must_use]
pub fn full(view: &SessionView) -> FullView {
    match view {
        SessionView::Full(v) => (**v).clone(),
        SessionView::Corrupt { id } => panic!("{id} is corrupt"),
    }
}

/// A call of the `bash` tool with these actions.
#[must_use]
pub fn request(call: CallId, actions: &serde_json::Value) -> CallRequest {
    serde_json::from_value(
        json!({"call": call, "tool": "bash", "summary": "run the tests",
        "input_digest": "e".repeat(64), "actions": actions}),
    )
    .unwrap()
}

/// `cargo <args>` with no network: allowed and written `Batched`.
#[must_use]
pub fn run_tests(call: CallId) -> CallRequest {
    request(
        call,
        &json!([{"kind":"execute","program":"cargo","args":["test"],"cwd":"/workspace",
          "env":{"mode":"minimal"},"network":"none","write_roots":[],
          "limits":{"wall_seconds":60,"cpu_seconds":null,"memory_bytes":null,
          "max_processes":null,"output_bytes":1024}}]),
    )
}

/// A request to a listed host (the factory egress list): allowed at L3, so
/// written synced, and charged to the session (`uses`).
#[must_use]
pub fn fetch(call: CallId) -> CallRequest {
    request(
        call,
        &json!([{"kind":"network_request","host":"github.com","port":443}]),
    )
}

/// A request to an unlisted host: asked, and written synced.
#[must_use]
pub fn reach_out(call: CallId) -> CallRequest {
    request(
        call,
        &json!([{"kind":"network_request","host":"api.example.com","port":443}]),
    )
}

#[must_use]
pub fn model_usage(requests: u64, tokens_out: u64) -> Usage {
    Usage {
        requests,
        tokens_out,
        ..Usage::default()
    }
}
