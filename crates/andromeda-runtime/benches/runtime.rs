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

mod support;

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use andromeda_core::{CallRequest, Effect, Principal, SessionId};
use andromeda_runtime::audit::{AUDIT_LOG, verify_all};
use andromeda_runtime::{
    AuditEvent, AuditLog, AuditSettings, Durability, LogId, Writer, WriterConfig, open_audit,
};
use chrono::Utc;
use serde_json::{Value, json};
use support::{GRANTS, Kernel, SESSIONS, Volume, peak_bytes, report, resident_bytes, tree_bytes};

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
    support::runtime().block_on(run(&support::base()));
}

async fn run(base: &Path) {
    let fsync_dir = tempfile::tempdir_in(base).expect("a directory on the volume");
    fdatasync(fsync_dir.path());
    let before = resident_bytes();
    let volume = Volume::new(base, Arc::new(support::rules()));
    let kernel = volume.start().await;
    let sessions = kernel.open_sessions().await;
    authorize(
        &kernel,
        &sessions,
        "authorize_batched",
        BATCHED_CALLS,
        support::write_call,
    )
    .await;
    authorize(
        &kernel,
        &sessions,
        "authorize_sync",
        SYNC_CALLS,
        support::network_call,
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
    request: fn() -> CallRequest,
) {
    let mut samples = Vec::with_capacity(calls);
    for i in 0..calls {
        let request = request();
        let start = Instant::now();
        let decision = kernel
            .authorize(sessions[i % sessions.len()], request)
            .await;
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
