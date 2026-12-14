//! T03-17 step 1: andromedad's whole resident memory against its budget
//! (`budgets.toml` `[idle.cli]`, group `kernel`: 50 MiB; 02 §10, T04),
//! with the v2 control plane booted as `boot::boot` boots it on a test
//! volume (the route tests' fixture), then 64 sessions and the 8 320 calls
//! of the runtime benchmark. Measurement only. The M0 footprint's daemon
//! run (`tests/footprint/measure-daemon.py`) starts the v0.1 task API, so it
//! holds no v2 control plane.
//!
//! Prints one `BENCH {json}` line, `daemon_memory`: the whole process's
//! resident set (`VmRSS`) and proportional set (`Pss`) after each stage
//! (Linux; null elsewhere), the envelopes' grant count (the factory
//! templates', not padded), and how the calls were decided. The listeners
//! and the minute's maintenance (`Booted::serve`) are not started.
#![allow(missing_docs)]

#[path = "../tests/support/mod.rs"]
mod support;

use std::collections::BTreeMap;
use std::path::PathBuf;

use andromeda_core::{CallRequest, Principal, SessionId, SessionOrigin};
use andromeda_runtime::sessions::{CreateSession, SessionView};
use chrono::Utc;
use serde_json::{Value, json};

const SESSIONS: usize = 64;
const BATCHED_CALLS: usize = 6_400;
const SYNC_CALLS: usize = 1_920;

fn main() {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(run());
}

#[cfg(target_os = "linux")]
fn proc_bytes(file: &str, key: &str) -> Option<u64> {
    let text = std::fs::read_to_string(std::path::Path::new("/proc/self").join(file)).ok()?;
    let line = text.lines().find(|l| l.starts_with(key))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

#[cfg(not(target_os = "linux"))]
fn proc_bytes(_file: &str, _key: &str) -> Option<u64> {
    None
}

fn stage(name: &str) -> Value {
    json!({"stage": name, "rss_bytes": proc_bytes("status", "VmRSS:"),
           "pss_bytes": proc_bytes("smaps_rollup", "Pss:")})
}

/// The daemon's budget, as the footprint measurement reads it.
fn budget_bytes() -> Option<i64> {
    let budgets: toml::Table = include_str!("../../../tests/footprint/budgets.toml")
        .parse()
        .ok()?;
    budgets["idle"]["cli"]["groups"]
        .as_array()?
        .iter()
        .find(|g| g["name"].as_str() == Some("kernel"))?["pss_bytes"]
        .as_integer()
}

fn call(actions: &Value) -> CallRequest {
    serde_json::from_value(
        json!({"call": andromeda_core::CallId::new(), "tool": "bench",
        "summary": "benchmark call", "input_digest": "e".repeat(64), "actions": actions}),
    )
    .expect("a call")
}

async fn run() {
    let base =
        std::env::var_os("ANDROMEDA_BENCH_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
    let mut stages = vec![stage("baseline")];
    let fixture = support::Fixture::new_in(&base).expect("the kernel account is never root");
    let kernel = fixture.boot().await.expect("the v2 control plane boots");
    stages.push(stage("booted"));
    let svc = kernel.session_service.clone().expect("a session service");
    let mut sessions: Vec<SessionId> = Vec::with_capacity(SESSIONS);
    let mut grants = 0;
    for _ in 0..SESSIONS {
        let created = svc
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
        grants += view.envelope.grants.len();
        sessions.push(view.id);
    }
    stages.push(stage("sessions"));
    let write = json!([{"kind":"write_file",
        "path": fixture.dir.path().join("workspace/src/lib.rs")}]);
    let network = json!([{"kind":"network_request","host":"github.com","port":443}]);
    let mut effects: BTreeMap<String, usize> = BTreeMap::new();
    for i in 0..BATCHED_CALLS + SYNC_CALLS {
        let actions = if i < BATCHED_CALLS { &write } else { &network };
        let decision = svc
            .authorize(
                Principal::Harness,
                sessions[i % SESSIONS],
                call(actions),
                Utc::now(),
            )
            .await
            .expect("authorize");
        *effects
            .entry(
                serde_json::to_value(decision.effect)
                    .expect("an effect")
                    .to_string(),
            )
            .or_default() += 1;
    }
    stages.push(stage("calls"));
    let line = json!({"name": "daemon_memory", "sessions": SESSIONS,
        "grants_per_envelope": grants / SESSIONS, "calls": BATCHED_CALLS + SYNC_CALLS,
        "effects": effects, "budget_pss_bytes": budget_bytes(), "stages": stages});
    println!("BENCH {line}");
    kernel.stop("bench").await;
}
