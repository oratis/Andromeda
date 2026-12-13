//! T03-17 step 1: where the runtime's resident memory goes, against T03
//! §4.12's ≤ 20 MiB with 64 sessions. Measurement only.
//!
//! Prints `BENCH {json}` lines (Linux; elsewhere the memory fields are
//! null):
//! - `memory_stages`: resident set (`VmRSS`) and proportional set (`Pss`)
//!   after each stage, and the growth from the stage before: the compiled
//!   rules; the writer, the logs and recovery; the empty session service;
//!   64 sessions whose envelopes hold 256 grants; the same 8 320 calls as
//!   `runtime.rs` (130 a session); more calls until every session's window
//!   holds its cap of 1 024; then everything but the rules stopped and
//!   dropped (`service_state_freed_before_stopped` says the session
//!   service's state was freed, nothing else holding it), so what stays
//!   above the rules stage is the allocator's retention. `allocator` names the `GLIBC_TUNABLES` in force (the
//!   measurement script runs this twice, once telling glibc to return
//!   memory eagerly: `malloc_trim` itself would need `unsafe`, which the
//!   workspace forbids);
//! - `memory_estimates`: per-structure sizes from the sessions as their
//!   logs fold back (serialized bytes of each envelope and call window,
//!   their counts), `size_of` of the in-memory types, and the measured
//!   resident cost of one call ID in a `BTreeSet` (the cold-path `older`
//!   set of #367, not on main, would hold one per call past the window).
#![allow(missing_docs)]
// Byte counts as f64 for averages: exact far beyond these sizes.
#![allow(clippy::cast_precision_loss)]

mod support;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use andromeda_core::{CallId, CallRequest, Effect, Envelope, Grant, SessionId};
use andromeda_runtime::sessions::{CallEntry, RECENT_CALLS, SessionDirs, SessionState};
use serde_json::{Value, json};
use support::{GRANTS, Kernel, SESSIONS, Volume, pss_bytes, report, resident_bytes};

/// The calls of `runtime.rs`: written `Batched`, then `Sync`.
const BATCHED_CALLS: usize = 6_400;
const SYNC_CALLS: usize = 1_920;
/// Call IDs for the per-ID cost of a `BTreeSet<CallId>`.
const IDS: usize = 100_000;

fn main() {
    support::runtime().block_on(run(&support::base()));
}

#[derive(Default)]
struct Stages(Vec<(&'static str, Option<u64>, Option<u64>)>);

impl Stages {
    fn mark(&mut self, stage: &'static str) {
        self.0.push((stage, resident_bytes(), pss_bytes()));
    }

    fn to_json(&self) -> Value {
        let mut previous: Option<(Option<u64>, Option<u64>)> = None;
        let stages: Vec<Value> = self
            .0
            .iter()
            .map(|(stage, rss, pss)| {
                let growth = |now: Option<u64>, before: Option<Option<u64>>| {
                    now.zip(before.flatten())
                        .map(|(now, before)| i128::from(now) - i128::from(before))
                };
                let entry = json!({"stage": stage, "rss_bytes": rss, "pss_bytes": pss,
                    "rss_growth_bytes": growth(*rss, previous.map(|p| p.0)),
                    "pss_growth_bytes": growth(*pss, previous.map(|p| p.1))});
                previous = Some((*rss, *pss));
                entry
            })
            .collect();
        json!(stages)
    }
}

async fn run(base: &Path) {
    let mut stages = Stages::default();
    stages.mark("baseline");
    let rules = Arc::new(support::rules());
    stages.mark("rules");
    let volume = Volume::new(base, Arc::clone(&rules));
    let logs = volume.open_logs().await;
    stages.mark("writer_and_logs");
    let kernel = volume.start_service(logs).await;
    stages.mark("service");
    let sessions = kernel.open_sessions().await;
    stages.mark("sessions");
    calls(&kernel, &sessions, BATCHED_CALLS, support::write_call).await;
    calls(&kernel, &sessions, SYNC_CALLS, support::network_call).await;
    stages.mark("calls");
    let fill = SESSIONS * RECENT_CALLS - (BATCHED_CALLS + SYNC_CALLS);
    calls(&kernel, &sessions, fill, support::write_call).await;
    stages.mark("window_full");
    let freed = kernel.stop().await;
    stages.mark("stopped");
    report(
        "memory_stages",
        &json!({"sessions": SESSIONS, "grants_per_envelope": GRANTS,
                "calls": BATCHED_CALLS + SYNC_CALLS, "window_cap": RECENT_CALLS,
                "service_state_freed_before_stopped": freed,
                "allocator": std::env::var("GLIBC_TUNABLES").unwrap_or_else(|_| "default".into()),
                "stages": stages.to_json()}),
    );
    estimates(&volume, &sessions, &rules);
}

async fn calls(kernel: &Kernel, sessions: &[SessionId], n: usize, request: fn() -> CallRequest) {
    for i in 0..n {
        let decision = kernel
            .authorize(sessions[i % sessions.len()], request())
            .await;
        assert_eq!(decision.effect, Effect::Allow, "{:?}", decision.reasons);
    }
}

fn estimates(volume: &Volume, sessions: &[SessionId], rules: &andromeda_policy::RuleSet) {
    let dirs = SessionDirs::new(&volume.paths);
    let (mut envelope, mut window, mut entries, mut grants) = (0_usize, 0_usize, 0_usize, 0_usize);
    for id in sessions {
        let state = dirs.load(*id).expect("a session folds back").state;
        envelope += serde_json::to_vec(&state.envelope).expect("json").len();
        window += serde_json::to_vec(&state.recent).expect("json").len();
        entries += state.recent.len();
        grants += state.envelope.grants.len();
    }
    let n = sessions.len() as f64;
    let before = resident_bytes();
    let ids: BTreeSet<CallId> = (0..IDS).map(|_| CallId::new()).collect();
    let after = resident_bytes();
    let per_id = before
        .zip(after)
        .map(|(before, after)| after.saturating_sub(before) as f64 / IDS as f64);
    assert_eq!(ids.len(), IDS);
    report(
        "memory_estimates",
        &json!({
            "sessions": sessions.len(),
            "envelope_json_bytes_per_session": envelope as f64 / n,
            "grants_per_session": grants as f64 / n,
            "window_json_bytes_per_session": window as f64 / n,
            "window_entries_per_session": entries as f64 / n,
            "rules_json_bytes": serde_json::to_vec(rules.compiled()).expect("json").len(),
            "size_of": {"SessionState": size_of::<SessionState>(), "Envelope": size_of::<Envelope>(),
                        "Grant": size_of::<Grant>(), "CallEntry": size_of::<CallEntry>(),
                        "CallId": size_of::<CallId>()},
            "btreeset_call_id_resident_bytes_per_id": per_id,
            "btreeset_call_ids": IDS,
        }),
    );
}
