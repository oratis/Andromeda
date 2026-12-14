//! T03-17: the runtime's resident memory against T03 §4.12's ≤ 20 MiB with
//! 64 sessions, at steady state, and the bounded filter of calls that left
//! the window (T03 §4.7.2) at the largest factory `uses` budget.
//!
//! Prints `BENCH {json}` lines (Linux; elsewhere the memory fields are
//! null):
//! - `memory_stages`: resident set (`VmRSS`) and proportional set (`Pss`)
//!   after each stage, and the growth from the stage before: the compiled
//!   rules; the writer, the logs and recovery; the empty session service;
//!   64 sessions whose envelopes hold 256 grants; the same 8 320 calls as
//!   `runtime.rs` (130 a session: every window full at `RECENT_CALLS`,
//!   every filter allocated, so this row is the steady state of 64 busy
//!   sessions); one session at a time driven until its filter holds
//!   `OLDER_CAPACITY` calls (`bound_<n>_calls`), then its long-evicted
//!   call asked again and an unknown ID reported (`bound_<n>_lookups`), so
//!   the rows show whether that growth comes with sessions, with calls or
//!   with the cold-path reads (`ANDROMEDA_BENCH_BOUND_SESSIONS`, default
//!   4, up to all 64); then every one of those calls asked again at once
//!   (`bound_concurrent_lookups`: cold reads on several threads at a
//!   time); then everything but the rules stopped and
//!   dropped (`service_state_freed_before_stopped`: the session service's
//!   state was freed, nothing else holding it; the bench fails otherwise),
//!   so what stays above the rules stage is the allocator's retention. `allocator` names the
//!   `GLIBC_TUNABLES` in force (the measurement script runs this twice,
//!   once telling glibc to return memory eagerly: `malloc_trim` itself
//!   would need `unsafe`, which the workspace forbids);
//! - `older_at_bound`: on those sessions, a call that left the window
//!   `OLDER_CAPACITY` calls ago is found (asked again, it gets its own
//!   decision, from the log) and an ID never issued stays unknown
//!   (`CallNotFound`); the time of each such lookup;
//! - `memory_estimates`: per-structure sizes from the sessions as their
//!   logs fold back (serialized bytes of each envelope and call window,
//!   their counts, the filter's bytes and how many calls it holds),
//!   `size_of` of the in-memory types, and the filter's measured false
//!   positives at its bound.
#![allow(missing_docs)]
// Byte counts as f64 for averages: exact far beyond these sizes.
#![allow(clippy::cast_precision_loss)]

mod support;

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use andromeda_core::{
    CallId, CallRequest, Effect, Envelope, Grant, OutcomeStatus, Principal, SessionId,
};
use andromeda_runtime::sessions::{
    CallEntry, OLDER_CAPACITY, OutcomeReport, RECENT_CALLS, SessionDirs, SessionError, SessionState,
};
use chrono::Utc;
use serde_json::{Value, json};
use support::{GRANTS, Kernel, SESSIONS, Volume, pss_bytes, report, resident_bytes};

/// The calls of `runtime.rs`: written `Batched`, then `Sync`.
const BATCHED_CALLS: usize = 6_400;
const SYNC_CALLS: usize = 1_920;
/// Sessions driven to the filter's bound, one after another, unless
/// `ANDROMEDA_BENCH_BOUND_SESSIONS` says how many (at most all of them).
const BOUND_SESSIONS: usize = 4;
/// IDs never issued, for the filter's false positives.
const STRANGERS: usize = 100_000;

fn main() {
    support::runtime().block_on(run(&support::base()));
}

#[derive(Default)]
struct Stages(Vec<(String, Option<u64>, Option<u64>)>);

impl Stages {
    fn mark(&mut self, stage: impl Into<String>) {
        self.0.push((stage.into(), resident_bytes(), pss_bytes()));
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
    let bound_sessions = std::env::var("ANDROMEDA_BENCH_BOUND_SESSIONS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(BOUND_SESSIONS)
        .min(sessions.len());
    let bound = older_at_bound(&kernel, &sessions[..bound_sessions], &mut stages).await;
    let freed = kernel.stop().await;
    stages.mark("stopped");
    assert!(
        freed,
        "the session service's state outlived its stop: a leak"
    );
    report(
        "memory_stages",
        &json!({"sessions": SESSIONS, "grants_per_envelope": GRANTS,
                "calls": BATCHED_CALLS + SYNC_CALLS, "window_cap": RECENT_CALLS,
                "older_capacity": OLDER_CAPACITY, "bound_sessions": bound_sessions,
                "service_state_freed_before_stopped": freed,
                "allocator": std::env::var("GLIBC_TUNABLES").unwrap_or_else(|_| "default".into()),
                "stages": stages.to_json()}),
    );
    report("older_at_bound", &bound);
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

/// `n` more calls on one session, allowed until its `uses` budget (20 000,
/// the factory's largest) is spent and denied `budget_exhausted` after:
/// recorded either way, so each one that leaves the window is in the
/// filter.
async fn to_the_budget(kernel: &Kernel, id: SessionId, n: usize) {
    for _ in 0..n {
        let decision = kernel.authorize(id, support::write_call()).await;
        assert!(
            decision.effect == Effect::Allow
                || decision
                    .reasons
                    .iter()
                    .any(|r| r.code == "budget_exhausted"),
            "{:?}",
            decision.reasons
        );
    }
}

/// Drive each session until `OLDER_CAPACITY` calls have left its window,
/// its first call among them; then ask that call again and report an
/// outcome for an ID never issued. A stage after each session's calls and
/// after its lookups.
async fn older_at_bound(kernel: &Kernel, sessions: &[SessionId], stages: &mut Stages) -> Value {
    let already = (BATCHED_CALLS + SYNC_CALLS) / SESSIONS;
    let mut found = Vec::new();
    let mut unknown = Vec::new();
    let mut firsts = Vec::new();
    for (n, id) in sessions.iter().enumerate() {
        let first = support::write_call();
        let decided = kernel.authorize(*id, first.clone()).await;
        let total = usize::try_from(OLDER_CAPACITY).expect("capacity") + RECENT_CALLS;
        to_the_budget(kernel, *id, total - already - 1).await;
        stages.mark(format!("bound_{}_calls", n + 1));
        firsts.push((*id, first.clone(), decided.clone()));
        let start = Instant::now();
        let again = kernel.authorize(*id, first).await;
        found.push(start.elapsed().as_secs_f64() * 1e3);
        assert_eq!(
            again, decided,
            "a call long out of the window is found with its decision"
        );
        let call = CallId::new();
        let stranger = OutcomeReport {
            call: andromeda_runtime::sessions::OutcomeCall::Id(call),
            status: OutcomeStatus::Succeeded,
            started_at: Some(Utc::now()),
            finished_at: Some(Utc::now()),
            exec: None,
            exit_code: Some(0),
            output_bytes: Some(0),
            output_digest: None,
            evidence: vec![],
            error: None,
        };
        let start = Instant::now();
        let answer = kernel
            .svc
            .record_outcome(Principal::Harness, *id, stranger, Utc::now())
            .await;
        unknown.push(start.elapsed().as_secs_f64() * 1e3);
        assert!(
            matches!(answer, Err(SessionError::CallNotFound(c)) if c == call),
            "an ID never issued stays unknown: {answer:?}"
        );
        stages.mark(format!("bound_{}_lookups", n + 1));
    }
    let probes = firsts.clone();
    let mut together = tokio::task::JoinSet::new();
    for (id, first, decided) in firsts {
        let svc = kernel.svc.clone();
        together.spawn(async move {
            let again = svc
                .authorize(Principal::Harness, id, first, Utc::now())
                .await
                .expect("authorize");
            assert_eq!(again, decided, "found together as alone");
        });
    }
    while let Some(done) = together.join_next().await {
        done.expect("a lookup");
    }
    stages.mark("bound_concurrent_lookups");
    // The whole-log reads on top (#406 review): `GET ?calls=200` past the
    // window on a session at the bound (`find_newest` reads and folds its
    // 20 032-call log), then that session's sibling closed and its first
    // call looked up (a closed session's cold path: the closed log folded,
    // then searched), so the claim covers the real worst case.
    let (newest_id, _, _) = &probes[0];
    let newest = kernel
        .svc
        .get(Principal::Operator, *newest_id, 200)
        .await
        .expect("a view");
    let newest_calls = match &newest {
        andromeda_runtime::sessions::SessionView::Full(view) => view.recent_calls.len(),
        other @ andromeda_runtime::sessions::SessionView::Corrupt { .. } => {
            panic!("not a full view: {other:?}")
        }
    };
    // The answer is sent and dropped; what stays is the read's retention.
    drop(newest);
    stages.mark("whole_log_newest");
    let mut closed_lookup = None;
    if let Some((closed_id, first, _)) = probes.get(1) {
        kernel
            .svc
            .close(Principal::Harness, *closed_id, None, Utc::now())
            .await
            .expect("close");
        stages.mark("closed");
        let start = Instant::now();
        let looked = kernel
            .svc
            .authorized_execute(*closed_id, first.call, Utc::now())
            .await
            .expect("a closed session's cold lookup");
        closed_lookup = Some(start.elapsed().as_secs_f64() * 1e3);
        assert!(
            !matches!(looked, andromeda_runtime::sessions::ExecLookup::NotFound),
            "a closed session's old call is found: {looked:?}"
        );
        stages.mark("closed_cold_lookup");
    }
    json!({"newest_calls": newest_calls, "closed_lookup_ms": closed_lookup,"sessions": sessions.len(), "calls_per_session": usize::try_from(OLDER_CAPACITY)
               .expect("capacity") + RECENT_CALLS,
           "long_evicted_call_found": true, "never_issued_id_unknown": true,
           "found_ms": found, "unknown_ms": unknown})
}

fn estimates(volume: &Volume, sessions: &[SessionId], rules: &andromeda_policy::RuleSet) {
    let dirs = SessionDirs::new(&volume.paths);
    let load =
        |id: &SessionId| -> SessionState { dirs.load(*id).expect("a session folds back").state };
    let (mut envelope, mut window, mut entries, mut grants, mut older) = (0, 0, 0, 0, 0);
    for id in &sessions[BOUND_SESSIONS..] {
        let state = load(id);
        envelope += serde_json::to_vec(&state.envelope).expect("json").len();
        window += serde_json::to_vec(&state.recent).expect("json").len();
        entries += state.recent.len();
        grants += state.envelope.grants.len();
        older += state.recent.older_bytes();
    }
    let n = (sessions.len() - BOUND_SESSIONS) as f64;
    let bound = load(&sessions[0]);
    let held = (0..STRANGERS)
        .filter(|_| bound.recent.may_be_older(CallId::new()))
        .count();
    report(
        "memory_estimates",
        &json!({
            "sessions": sessions.len() - BOUND_SESSIONS,
            "envelope_json_bytes_per_session": envelope as f64 / n,
            "grants_per_session": grants as f64 / n,
            "window_json_bytes_per_session": window as f64 / n,
            "window_entries_per_session": entries as f64 / n,
            "older_bytes_per_session": older as f64 / n,
            "rules_json_bytes": serde_json::to_vec(rules.compiled()).expect("json").len(),
            "size_of": {"SessionState": size_of::<SessionState>(), "Envelope": size_of::<Envelope>(),
                        "Grant": size_of::<Grant>(), "CallEntry": size_of::<CallEntry>(),
                        "CallIndex": size_of::<andromeda_runtime::sessions::callindex::CallIndex>(),
                        "CallIndexBlock": andromeda_runtime::sessions::callindex::CallIndex::block_bytes()},
            "bound_older_calls": bound.recent.older_count(),
            "bound_older_bytes": bound.recent.older_bytes(),
            "bound_false_positives": held, "strangers": STRANGERS,
        }),
    );
}
