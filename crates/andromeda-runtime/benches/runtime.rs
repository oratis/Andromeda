//! T03-13: the runtime's performance budget (T03 §4.12), measured on the
//! volume under `ANDROMEDA_BENCH_DIR` (the system temporary directory if
//! unset). `cargo bench -p andromeda-runtime`; the M0 measurement workflow
//! runs it under the footprint's 2 CPU / 6 GiB limits.
//!
//! Each measurement prints one line `BENCH {json}` on stdout:
//! - `fdatasync`: 4 KiB append + `fdatasync` on the volume (the Sync budget
//!   is defined against its p99);
//! - `authorize_batched`, `authorize_sync`: `SessionService::authorize`
//!   round-robin over 64 open sessions whose envelopes hold 256 grants; an
//!   allowed file write is written `Batched`, an allowed L3 call `Sync`;
//! - `resident_memory` (Linux): the process's resident set with the 64
//!   sessions loaded, less before the runtime was set up;
//! - `writer_throughput_batched`, `writer_throughput_sync`: audit records
//!   per second from 16 concurrent submitters, until all are on disk;
//! - `startup_recovery`: from opening the audit log to a started session
//!   service, with 64 checkpointed sessions and under 10 000 audit records;
//! - `chain_verify`: full audit verification (`verify_all`), MB/s.
#![allow(missing_docs)]
// Statistics on counts and nanoseconds: f64 is exact far beyond these sizes.
#![allow(clippy::cast_precision_loss)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use andromeda_core::{
    Budget, CallId, CallRequest, CapabilityId, Effect, Envelope, EnvelopeId, Grant, InstallLayout,
    Keyring, Paths, PathsConfig, Posture, Principal, SessionId, SessionOrigin, SigningKey, sign,
    verify,
};
use andromeda_policy::{
    ApprovalFacts, ApprovalStatus, BrokerFacts, EnvelopeRequest, ParentFacts, PathVars, RuleSet,
    RuleSource, envelope_spec,
};
use andromeda_runtime::audit::{AUDIT_LOG, verify_all};
use andromeda_runtime::sessions::{
    ApprovalPort, ApprovalRequest, ContextSnapshot, CreateSession, EnvelopeIssuer, IssueError,
    IssueRequest, Issued, KernelContext, NoSecrets, PortFuture, Ports, Requested, SessionConfig,
    SessionDirs, SessionService, SessionView,
};
use andromeda_runtime::usage::LEDGER_LOG;
use andromeda_runtime::{
    AuditEvent, AuditLog, AuditSettings, Durability, LogId, UsageStore, Writer, WriterConfig,
    open_audit, open_ledger,
};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

/// T03 §4.12's conditions.
const SESSIONS: usize = 64;
const GRANTS: usize = 256;
const BATCHED_CALLS: usize = 6_400;
const SYNC_CALLS: usize = 1_920;
const FSYNCS: usize = 2_000;
const SUBMITTERS: usize = 16;
/// Records each submitter appends, `Batched` and `Sync` (each `Sync` one
/// waits for its `fdatasync`).
const BATCHED_PER_SUBMITTER: usize = 2_000;
const SYNC_PER_SUBMITTER: usize = 500;
const RESTARTS: usize = 3;

fn main() {
    let base =
        std::env::var_os("ANDROMEDA_BENCH_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime");
    runtime.block_on(run(&base));
}

async fn run(base: &Path) {
    let fsync_dir = tempfile::tempdir_in(base).expect("a directory on the volume");
    fdatasync(fsync_dir.path());
    let before = resident_bytes();
    let volume = Volume::new(base);
    let kernel = volume.start().await;
    let sessions = kernel.open_sessions().await;
    authorize(
        &kernel,
        &sessions,
        "authorize_batched",
        BATCHED_CALLS,
        |_| json!([{"kind":"write_file","path":"/workspace/src/lib.rs"}]),
    )
    .await;
    authorize(
        &kernel,
        &sessions,
        "authorize_sync",
        SYNC_CALLS,
        |_| json!([{"kind":"network_request","host":"github.com","port":443}]),
    )
    .await;
    if let (Some(before), Some(after)) = (before, resident_bytes()) {
        report(
            "resident_memory",
            &json!({"sessions": SESSIONS, "grants_per_envelope": GRANTS,
                    "before_bytes": before, "after_bytes": after,
                    "delta_bytes": after.saturating_sub(before), "peak_bytes": peak_bytes()}),
        );
    }
    kernel.checkpoint_all().await;
    kernel.stop().await;
    startup_recovery(&volume).await;
    chain_verify("chain_verify_sessions", &volume.audit_dir());
    let records = tempfile::tempdir_in(base).expect("a directory on the volume");
    writer_throughput(records.path()).await;
    chain_verify("chain_verify", &records.path().join("audit"));
}

fn report(name: &str, fields: &Value) {
    let mut line = json!({"name": name});
    if let (Some(line), Some(fields)) = (line.as_object_mut(), fields.as_object()) {
        line.extend(fields.clone());
    }
    println!("BENCH {line}");
}

/// p50, p90, p99, p99.9 and the maximum, in microseconds.
fn distribution(samples: &mut [Duration]) -> Value {
    samples.sort();
    // Nearest rank, in thousandths.
    let at = |per_mille: usize| {
        let i = (samples.len() * per_mille)
            .div_ceil(1000)
            .clamp(1, samples.len())
            - 1;
        samples[i].as_secs_f64() * 1e6
    };
    json!({"n": samples.len(), "p50_us": at(500), "p90_us": at(900), "p99_us": at(990),
           "p999_us": at(999), "max_us": at(1000)})
}

fn fdatasync(dir: &Path) {
    use std::io::Write as _;
    let mut file = std::fs::File::create(dir.join("fdatasync")).expect("a file");
    let block = [0x5a_u8; 4096];
    let mut samples = Vec::with_capacity(FSYNCS);
    for i in 0..FSYNCS + 50 {
        file.write_all(&block).expect("a write");
        let start = Instant::now();
        file.sync_data().expect("fdatasync");
        if i >= 50 {
            samples.push(start.elapsed());
        }
    }
    report(
        "fdatasync",
        &json!({"bytes_per_write": block.len(), "distribution": distribution(&mut samples)}),
    );
}

async fn authorize(
    kernel: &Kernel,
    sessions: &[SessionId],
    name: &str,
    calls: usize,
    actions: impl Fn(usize) -> Value,
) {
    let mut samples = Vec::with_capacity(calls);
    for i in 0..calls {
        let request: CallRequest = serde_json::from_value(json!({"call": CallId::new(),
            "tool": "bench", "summary": "benchmark call", "input_digest": "e".repeat(64),
            "actions": actions(i)}))
        .expect("a call");
        let start = Instant::now();
        let decision = kernel
            .svc
            .authorize(
                Principal::Harness,
                sessions[i % sessions.len()],
                request,
                Utc::now(),
            )
            .await
            .expect("authorize");
        samples.push(start.elapsed());
        assert_eq!(
            decision.effect,
            Effect::Allow,
            "{name}: {:?}",
            decision.reasons
        );
    }
    report(
        name,
        &json!({"sessions": sessions.len(), "grants_per_envelope": GRANTS,
                "distribution": distribution(&mut samples)}),
    );
}

async fn startup_recovery(volume: &Volume) {
    let mut samples = Vec::with_capacity(RESTARTS);
    let mut audit_records = 0;
    for _ in 0..RESTARTS {
        let start = Instant::now();
        let kernel = volume.start().await;
        samples.push(start.elapsed());
        audit_records = kernel.audit_records;
        assert_eq!(kernel.svc.open_sessions().len(), SESSIONS);
        kernel.stop().await;
    }
    report(
        "startup_recovery",
        &json!({"sessions": SESSIONS, "audit_records": audit_records,
                "session_log_bytes": tree_bytes(&volume.paths.open_sessions()),
                "distribution": distribution(&mut samples)}),
    );
}

async fn writer_throughput(dir: &Path) {
    for (name, durability, per_submitter) in [
        (
            "writer_throughput_batched",
            Durability::Batched,
            BATCHED_PER_SUBMITTER,
        ),
        (
            "writer_throughput_sync",
            Durability::Sync,
            SYNC_PER_SUBMITTER,
        ),
    ] {
        let (writer, log) = audit_writer(dir);
        let start = Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..SUBMITTERS {
            let log = log.clone();
            tasks.push(tokio::spawn(async move {
                for _ in 0..per_submitter {
                    let event = AuditEvent::new("posture.determined", Principal::Kernel, "bench");
                    log.append(event, durability, Utc::now())
                        .await
                        .expect("an append");
                }
            }));
        }
        for task in tasks {
            task.await.expect("a submitter");
        }
        writer.flush().await.expect("a flush");
        let seconds = start.elapsed().as_secs_f64();
        let records = SUBMITTERS * per_submitter;
        report(
            name,
            &json!({"submitters": SUBMITTERS, "records": records, "seconds": seconds,
                    "records_per_second": records as f64 / seconds}),
        );
        drop(log);
        writer.shutdown().expect("a shutdown");
    }
}

fn chain_verify(name: &str, dir: &Path) {
    let bytes = tree_bytes(dir);
    let mut best = f64::INFINITY;
    let mut records = 0;
    for _ in 0..RESTARTS {
        let start = Instant::now();
        let verified = verify_all(dir).expect("the chain verifies");
        best = best.min(start.elapsed().as_secs_f64());
        records = verified.last_seq + 1 - verified.first_seq;
    }
    report(
        name,
        &json!({"bytes": bytes, "records": records, "best_seconds": best,
                "mb_per_second": bytes as f64 / 1e6 / best}),
    );
}

fn tree_bytes(dir: &Path) -> u64 {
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

#[cfg(target_os = "linux")]
fn status_bytes(key: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with(key))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

#[cfg(target_os = "linux")]
fn resident_bytes() -> Option<u64> {
    status_bytes("VmRSS:")
}

#[cfg(target_os = "linux")]
fn peak_bytes() -> Option<u64> {
    status_bytes("VmHWM:")
}

#[cfg(not(target_os = "linux"))]
fn resident_bytes() -> Option<u64> {
    None
}

#[cfg(not(target_os = "linux"))]
fn peak_bytes() -> Option<u64> {
    None
}

/// An audit log of its own over a writer of its own (production defaults).
fn audit_writer(dir: &Path) -> (Writer, AuditLog) {
    let audit_dir = dir.join("audit");
    std::fs::create_dir_all(&audit_dir).expect("an audit directory");
    let settings = AuditSettings::default();
    let audit = open_audit(&audit_dir, &settings, Utc::now()).expect("an audit log");
    let writer = Writer::start(
        WriterConfig::new(dir.to_owned()),
        vec![(LogId::new(AUDIT_LOG), audit.log)],
    )
    .expect("a writer");
    let log = AuditLog::new(
        writer.clone(),
        &audit_dir,
        settings,
        audit.active_first_seq,
        audit.active_opened_at,
    );
    (writer, log)
}

fn rules() -> RuleSet {
    let vars = PathVars {
        andromeda_home: "/vol".into(),
        workspace: "/workspace".into(),
        lisa_home: "/vol/lisa".into(),
        aliases: vec![],
    };
    let files = [
        (
            "10",
            include_str!("../../andromeda-policy/builtin/defaults/10-egress.toml"),
        ),
        (
            "20",
            include_str!("../../andromeda-policy/builtin/defaults/20-packages.toml"),
        ),
        (
            "30",
            include_str!("../../andromeda-policy/builtin/defaults/30-exec.toml"),
        ),
        (
            "40",
            include_str!("../../andromeda-policy/builtin/defaults/40-templates.toml"),
        ),
        (
            "50",
            include_str!("../../andromeda-policy/builtin/defaults/50-confirm.toml"),
        ),
    ];
    let sources: Vec<RuleSource<'_>> = files
        .iter()
        .map(|(name, text)| RuleSource { name, text })
        .collect();
    RuleSet::compile(
        RuleSource {
            name: "builtin",
            text: include_str!("../../andromeda-policy/builtin/builtin.toml"),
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

fn context() -> Arc<Context> {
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
        rules: Arc::new(rules()),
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
            let host = json!({"type":"network","host":{"match":"exact","host":format!("pad{i}.bench.invalid")},"port":443});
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

/// Nothing in the benchmark asks a person; a request stays pending.
#[derive(Default)]
struct Approvals(Mutex<Vec<(andromeda_core::ApprovalId, String)>>);

impl ApprovalPort for Approvals {
    fn request(&self, req: ApprovalRequest) -> PortFuture<'_, Result<Requested, String>> {
        let id = andromeda_core::ApprovalId::new();
        self.0.lock().expect("a lock").push((id, req.digest));
        Box::pin(async move { Ok(Requested::Asked(id)) })
    }

    fn view(&self, id: andromeda_core::ApprovalId) -> Option<ApprovalFacts> {
        let asked = self.0.lock().expect("a lock");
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

struct Volume {
    _dir: tempfile::TempDir,
    root: PathBuf,
    paths: Paths,
    issuer: Arc<Issuer>,
}

struct Kernel {
    svc: SessionService,
    writer: Writer,
    audit_records: u64,
}

impl Volume {
    fn new(base: &Path) -> Self {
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
        }
    }

    fn audit_dir(&self) -> PathBuf {
        self.root.join("audit")
    }

    /// What the daemon does at start for T03: open the logs, start the
    /// writer, recover usage and sessions, start the session service.
    async fn start(&self) -> Kernel {
        let now = Utc::now();
        let settings = AuditSettings::default();
        std::fs::create_dir_all(self.audit_dir()).expect("an audit directory");
        let audit = open_audit(&self.audit_dir(), &settings, now).expect("an audit log");
        let audit_tail = audit.log.head().seq;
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
        let (index, _) = dirs.recover(audit_tail).expect("session recovery");
        let svc = SessionService::start(
            dirs,
            writer.clone(),
            log,
            usage,
            Ports {
                issuer: Arc::clone(&self.issuer) as Arc<dyn EnvelopeIssuer>,
                approvals: Arc::new(Approvals::default()),
                ctx: context(),
                secrets: Arc::new(NoSecrets),
            },
            SessionConfig::default(),
            index,
            now,
        )
        .await
        .expect("the session service");
        Kernel {
            svc,
            writer,
            audit_records: audit_tail,
        }
    }
}

impl Kernel {
    async fn open_sessions(&self) -> Vec<SessionId> {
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

    /// Checkpoint every session: maintenance evicts them once idle.
    async fn checkpoint_all(&self) {
        let later: DateTime<Utc> = Utc::now()
            + chrono::TimeDelta::seconds(
                i64::try_from(SessionConfig::default().idle_evict_seconds).expect("seconds") + 1,
            );
        let report = self.svc.maintain(later).await.expect("maintenance");
        assert_eq!(report.evicted.len(), SESSIONS, "{report:?}");
    }

    async fn stop(self) {
        self.writer.flush().await.expect("a flush");
        drop(self.svc);
        self.writer.shutdown().expect("a shutdown");
    }
}
