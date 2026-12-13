//! Shared by the runtime benchmarks (`runtime.rs`, `memory.rs`): a kernel
//! in miniature over a volume on `ANDROMEDA_BENCH_DIR` (T03 §4.12's
//! conditions: 64 sessions, envelopes of 256 grants), and the reporting.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use andromeda_core::{
    Budget, CallId, CallRequest, CapabilityId, Decision, Envelope, EnvelopeId, Grant,
    InstallLayout, Keyring, Paths, PathsConfig, Posture, Principal, SessionId, SessionOrigin,
    SigningKey, sign, verify,
};
use andromeda_policy::{
    ApprovalFacts, ApprovalStatus, BrokerFacts, EnvelopeRequest, ParentFacts, PathVars, RuleSet,
    RuleSource, envelope_spec,
};
use andromeda_runtime::audit::AUDIT_LOG;
use andromeda_runtime::sessions::{
    ApprovalPort, ApprovalRequest, ContextSnapshot, CreateSession, EnvelopeIssuer, IndexEntry,
    IssueError, IssueRequest, Issued, KernelContext, NoSecrets, PortFuture, Ports, Requested,
    SessionConfig, SessionDirs, SessionService, SessionView,
};
use andromeda_runtime::usage::LEDGER_LOG;
use andromeda_runtime::{
    AuditLog, AuditSettings, LogId, UsageStore, Writer, WriterConfig, open_audit, open_ledger,
};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

/// T03 §4.12's conditions.
pub const SESSIONS: usize = 64;
pub const GRANTS: usize = 256;

/// The directory on the volume to measure.
pub fn base() -> PathBuf {
    std::env::var_os("ANDROMEDA_BENCH_DIR").map_or_else(std::env::temp_dir, PathBuf::from)
}

/// Two worker threads, as many as the measurement environment's CPUs.
pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
}

pub fn report(name: &str, fields: &Value) {
    let mut line = json!({"name": name});
    if let (Some(line), Some(fields)) = (line.as_object_mut(), fields.as_object()) {
        line.extend(fields.clone());
    }
    println!("BENCH {line}");
}

pub fn tree_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir).map_or(0, |entries| {
        entries
            .flatten()
            .map(|e| match e.file_type() {
                Ok(t) if t.is_dir() => tree_bytes(&e.path()),
                Ok(_) => e.metadata().map_or(0, |m| m.len()),
                Err(_) => 0,
            })
            .sum()
    })
}

/// A `kB` field of a `/proc/self` file, in bytes (Linux).
#[cfg(target_os = "linux")]
fn proc_bytes(file: &str, key: &str) -> Option<u64> {
    let text = std::fs::read_to_string(Path::new("/proc/self").join(file)).ok()?;
    let line = text.lines().find(|l| l.starts_with(key))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

#[cfg(not(target_os = "linux"))]
fn proc_bytes(_file: &str, _key: &str) -> Option<u64> {
    None
}

/// The process's resident set (`VmRSS`).
pub fn resident_bytes() -> Option<u64> {
    proc_bytes("status", "VmRSS:")
}

/// The process's peak resident set (`VmHWM`).
pub fn peak_bytes() -> Option<u64> {
    proc_bytes("status", "VmHWM:")
}

/// The process's proportional set size (`smaps_rollup`), what the footprint
/// budgets count.
pub fn pss_bytes() -> Option<u64> {
    proc_bytes("smaps_rollup", "Pss:")
}

pub fn call(actions: &Value) -> CallRequest {
    serde_json::from_value(json!({"call": CallId::new(), "tool": "bench",
        "summary": "benchmark call", "input_digest": "e".repeat(64), "actions": actions}))
    .expect("a call")
}

/// An allowed file write: written `Batched`.
pub fn write_call() -> CallRequest {
    call(&json!([{"kind":"write_file","path":"/workspace/src/lib.rs"}]))
}

/// An allowed L3 call: written `Sync`.
pub fn network_call() -> CallRequest {
    call(&json!([{"kind":"network_request","host":"github.com","port":443}]))
}

pub fn rules() -> RuleSet {
    let vars = PathVars {
        andromeda_home: "/vol".into(),
        workspace: "/workspace".into(),
        lisa_home: "/vol/lisa".into(),
        aliases: vec![],
    };
    let files = [
        (
            "10",
            include_str!("../../../andromeda-policy/builtin/defaults/10-egress.toml"),
        ),
        (
            "20",
            include_str!("../../../andromeda-policy/builtin/defaults/20-packages.toml"),
        ),
        (
            "30",
            include_str!("../../../andromeda-policy/builtin/defaults/30-exec.toml"),
        ),
        (
            "40",
            include_str!("../../../andromeda-policy/builtin/defaults/40-templates.toml"),
        ),
        (
            "50",
            include_str!("../../../andromeda-policy/builtin/defaults/50-confirm.toml"),
        ),
    ];
    let sources: Vec<RuleSource<'_>> = files
        .iter()
        .map(|(name, text)| RuleSource { name, text })
        .collect();
    RuleSet::compile(
        RuleSource {
            name: "builtin",
            text: include_str!("../../../andromeda-policy/builtin/builtin.toml"),
        },
        &sources,
        &vars,
    )
    .expect("the factory rules compile")
}

struct Context(Arc<ContextSnapshot>);

impl KernelContext for Context {
    fn snapshot(&self) -> Arc<ContextSnapshot> {
        Arc::clone(&self.0)
    }
}

fn context(rules: Arc<RuleSet>) -> Arc<Context> {
    let posture: Posture = serde_json::from_value(json!({"kind":"disposable","boundary":"vm",
      "principal_separation":"full","egress_control":"enforced","sandbox_backend":"linux",
      "sandbox_features":[],"personal_mounts":[],"cpu_limit_millis":null,
      "memory_limit_bytes":null,"degraded":[],"determined_at":Utc::now()}))
    .expect("a posture");
    let attestation: andromeda_core::IsolationAttestation = serde_json::from_value(
        json!({"level":"sandbox","features":[],"boundary":"vm","backend":"linux-landlock"}),
    )
    .expect("an attestation");
    Arc::new(Context(Arc::new(ContextSnapshot {
        rules,
        generation: andromeda_core::GenerationId::new(1).expect("a generation"),
        posture_digest: posture.digest().expect("a digest"),
        posture: Arc::new(posture),
        executor: Arc::new(attestation.clone()),
        harness: Arc::new(attestation),
        brokers: BrokerFacts {
            gateway: true,
            privileged_executor: false,
        },
        stopped: false,
        model_routes: Arc::new(vec![(
            "local".parse().expect("a provider"),
            vec!["small".into()],
        )]),
    })))
}

/// T04's issuer in miniature (T02 `envelope_spec`), padded to 256 grants
/// with allowlist-like network grants, T03 §4.12's envelope size.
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

    fn grant(&self, req: &IssueRequest<'_>, resource: &Value, spec: &Value) -> Grant {
        let mut grant: Grant = serde_json::from_value(json!({
            "id": CapabilityId::new(), "resource": resource, "issued_to": "harness",
            "session": req.session, "issued_at": req.now, "expires_at": null,
            "confirmation": spec["confirmation"], "budget": spec["budget"],
            "source": {"from":"generation","generation":req.ctx.generation},
            "signature": {"key_id":"pending","sig":"00".repeat(64)}}))
        .expect("a grant");
        grant.signature = sign(&self.key, &grant).expect("a signature");
        grant
    }
}

impl EnvelopeIssuer for Issuer {
    /// Grants a session approval gave (T03 §4.9.2 ⑨): none in this
    /// benchmark, signed as the test issuers sign them should one come.
    fn sign_grants(
        &self,
        session: SessionId,
        approval: andromeda_core::ApprovalId,
        resources: &[andromeda_core::Resource],
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<Vec<Grant>, IssueError> {
        Ok(resources
            .iter()
            .map(|resource| {
                let mut grant: Grant = serde_json::from_value(json!({
                    "id": CapabilityId::new(), "resource": resource, "issued_to": "harness",
                    "session": session, "issued_at": now, "expires_at": null,
                    "confirmation": "never", "budget": null,
                    "source": {"from": "approval", "approval": approval},
                    "signature": {"key_id":"pending","sig":"00".repeat(64)}}))
                .expect("a grant");
                grant.signature = sign(&self.key, &grant).expect("a signature");
                grant
            })
            .collect())
    }

    fn issue(&self, req: &IssueRequest<'_>) -> Result<Issued, IssueError> {
        let unlimited = Budget::default();
        let spec = envelope_spec(
            &req.ctx.rules,
            &EnvelopeRequest {
                origin: req.origin,
                requested_mode: req.requested_mode,
                posture: &req.ctx.posture,
                parent: req.parent.map(|p| ParentFacts {
                    envelope: p.envelope,
                    usage: p.usage,
                    grant_usage: p.grant_usage,
                    template_budget: &unlimited,
                    generation: req.ctx.generation,
                    depth: p.depth,
                }),
                model_routes: &req.ctx.model_routes,
                replaces: req.replaces,
                now: req.now,
            },
        )
        .map_err(|e| IssueError::Other(e.to_string()))?;
        let mut grants: Vec<Grant> = spec
            .grants
            .iter()
            .map(|g| {
                let wire = serde_json::to_value(g).expect("a grant spec");
                self.grant(req, &wire["resource"], &wire)
            })
            .collect();
        let pad = json!({"confirmation": "never", "budget": null});
        for i in grants.len()..GRANTS {
            let host = json!({"type":"network",
                "host":{"match":"exact","host":format!("pad{i}.bench.invalid")},"port":443});
            grants.push(self.grant(req, &host, &pad));
        }
        let mut envelope: Envelope = serde_json::from_value(json!({
            "id": EnvelopeId::new(), "session": req.session, "issued_to": "harness",
            "generation": req.ctx.generation, "mode": spec.mode, "origin": req.origin,
            "grants": grants, "budget": spec.budget, "posture_digest": req.ctx.posture_digest,
            "issued_at": req.now, "expires_at": spec.expires_at,
            "signature": {"key_id":"pending","sig":"00".repeat(64)}}))
        .expect("an envelope");
        envelope.signature = sign(&self.key, &envelope).expect("a signature");
        Ok(Issued {
            envelope,
            allocation: spec.allocation,
            lendings: vec![],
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

/// Nothing in the benchmarks asks a person; a request stays pending. Only
/// the session service's state holds it (through `Ports`), so its drop
/// says that state, every session and window included, was freed.
struct Approvals {
    asked: Mutex<Vec<(andromeda_core::ApprovalId, String)>>,
    dropped: Arc<AtomicBool>,
}

impl Drop for Approvals {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl ApprovalPort for Approvals {
    fn request(&self, req: ApprovalRequest) -> PortFuture<'_, Result<Requested, String>> {
        let id = andromeda_core::ApprovalId::new();
        self.asked.lock().expect("a lock").push((id, req.digest));
        Box::pin(async move { Ok(Requested::Asked(id)) })
    }

    fn view(&self, id: andromeda_core::ApprovalId) -> Option<ApprovalFacts> {
        let asked = self.asked.lock().expect("a lock");
        let (_, digest) = asked.iter().find(|(a, _)| *a == id)?;
        Some(ApprovalFacts {
            id,
            digest: digest.clone(),
            status: ApprovalStatus::Pending,
        })
    }

    fn consume(&self, _id: andromeda_core::ApprovalId) -> PortFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    fn session_closed(&self, _session: SessionId) -> PortFuture<'_, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

pub struct Volume {
    _dir: tempfile::TempDir,
    root: PathBuf,
    pub paths: Paths,
    issuer: Arc<Issuer>,
    rules: Arc<RuleSet>,
}

/// The logs and the writer, before the session service starts.
pub struct Logs {
    writer: Writer,
    audit: AuditLog,
    usage: UsageStore,
    dirs: SessionDirs,
    index: Vec<IndexEntry>,
    audit_records: u64,
}

pub struct Kernel {
    pub svc: SessionService,
    writer: Writer,
    pub audit_records: u64,
    /// Set when the session service's state is freed.
    freed: Arc<AtomicBool>,
}

impl Volume {
    pub fn new(base: &Path, rules: Arc<RuleSet>) -> Self {
        let dir = tempfile::tempdir_in(base).expect("a directory on the volume");
        let root = dir.path().to_owned();
        let cfg = PathsConfig {
            home: Some(root.join("home")),
            ..PathsConfig::default()
        };
        let paths = Paths::resolve(&InstallLayout::LinuxFhs, &cfg).expect("paths");
        std::fs::create_dir_all(paths.open_sessions()).expect("open/");
        std::fs::create_dir_all(paths.closed_sessions()).expect("closed/");
        Self {
            _dir: dir,
            root,
            paths,
            issuer: Issuer::new(),
            rules,
        }
    }

    pub fn audit_dir(&self) -> PathBuf {
        self.root.join("audit")
    }

    /// What the daemon does at start for T03: open the logs, start the
    /// writer, recover usage and sessions, start the session service.
    pub async fn start(&self) -> Kernel {
        let logs = self.open_logs().await;
        self.start_service(logs).await
    }

    /// Open the audit log and the ledger, start the writer, recover usage
    /// and the session index.
    pub async fn open_logs(&self) -> Logs {
        let now = Utc::now();
        let settings = AuditSettings::default();
        std::fs::create_dir_all(self.audit_dir()).expect("an audit directory");
        let audit = open_audit(&self.audit_dir(), &settings, now).expect("an audit log");
        let audit_records = audit.log.head().seq;
        let ledger_dir = self.root.join("ledger");
        let (ledger_log, ledger) = open_ledger(&ledger_dir, now)
            .expect("a ledger")
            .into_parts();
        let writer = Writer::start(
            WriterConfig::new(self.root.clone()),
            vec![
                (LogId::new(AUDIT_LOG), audit.log),
                (LogId::new(LEDGER_LOG), ledger_log),
            ],
        )
        .expect("a writer");
        let log = AuditLog::new(
            writer.clone(),
            &self.audit_dir(),
            settings,
            audit.active_first_seq,
            audit.active_opened_at,
        );
        let usage = UsageStore::new(writer.clone(), &ledger_dir, ledger);
        usage.recover(now).await.expect("usage recovery");
        let dirs = SessionDirs::new(&self.paths);
        let (index, _) = dirs.recover(audit_records).expect("session recovery");
        Logs {
            writer,
            audit: log,
            usage,
            dirs,
            index,
            audit_records,
        }
    }

    pub async fn start_service(&self, logs: Logs) -> Kernel {
        let freed = Arc::new(AtomicBool::new(false));
        let svc = SessionService::start(
            logs.dirs,
            logs.writer.clone(),
            logs.audit,
            logs.usage,
            Ports {
                issuer: Arc::clone(&self.issuer) as Arc<dyn EnvelopeIssuer>,
                approvals: Arc::new(Approvals {
                    asked: Mutex::default(),
                    dropped: Arc::clone(&freed),
                }),
                ctx: context(Arc::clone(&self.rules)),
                secrets: Arc::new(NoSecrets),
            },
            SessionConfig::default(),
            logs.index,
            Utc::now(),
        )
        .await
        .expect("the session service");
        Kernel {
            svc,
            writer: logs.writer,
            audit_records: logs.audit_records,
            freed,
        }
    }
}

impl Kernel {
    pub async fn open_sessions(&self) -> Vec<SessionId> {
        let mut ids = Vec::with_capacity(SESSIONS);
        for _ in 0..SESSIONS {
            let created = self
                .svc
                .create(
                    Principal::Harness,
                    CreateSession {
                        origin: SessionOrigin::Interactive,
                        requested_mode: None,
                        client_ref: None,
                    },
                    Utc::now(),
                )
                .await
                .expect("a session");
            let SessionView::Full(view) = created.view else {
                panic!("the creator sees the full view");
            };
            assert_eq!(view.envelope.grants.len(), GRANTS);
            ids.push(view.id);
        }
        ids
    }

    pub async fn authorize(&self, session: SessionId, request: CallRequest) -> Decision {
        self.svc
            .authorize(Principal::Harness, session, request, Utc::now())
            .await
            .expect("authorize")
    }

    /// Checkpoint every session: maintenance evicts them once idle.
    pub async fn checkpoint_all(&self) {
        let later: DateTime<Utc> = Utc::now()
            + chrono::TimeDelta::seconds(
                i64::try_from(SessionConfig::default().idle_evict_seconds).expect("seconds") + 1,
            );
        let report = self.svc.maintain(later).await.expect("maintenance");
        assert_eq!(report.evicted.len(), SESSIONS, "{report:?}");
    }

    /// Flush, drop the service and stop the writer; whether the service's
    /// state (sessions, windows, ports) was freed by then, nothing else
    /// holding it.
    pub async fn stop(self) -> bool {
        self.writer.flush().await.expect("a flush");
        drop(self.svc);
        self.writer.shutdown().expect("a shutdown");
        self.freed.load(Ordering::SeqCst)
    }
}
