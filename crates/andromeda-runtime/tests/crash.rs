//! T03-12 (second part): every crash-injection point of T03 §6, then a
//! restart and the invariants I1–I7 (`support::invariants`).
//!
//! The points inside the kernel (W1–W4, C1, C2, S1, A1, A2, P1, U1, U2,
//! G1) run as §6 asks: a child process (this test binary again, running
//! only `child_process`) builds a volume, runs a workload, arms the point
//! (`fault::arm`, `fault-injection` feature) and aborts there; the parent
//! restarts a kernel over what it left. U1 is W2 in the ledger's `reserve`
//! transaction. The migration points M1–M4 are the volume's own crash
//! points, which stop the step in place, so they run in process.
#![cfg(unix)]

mod support;

use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::process::Command;

use andromeda_core::{
    CallId, Effect, GenerationId, Principal, SessionId, SessionOrigin, TaintKind,
};
use andromeda_runtime::audit::list_segments;
use andromeda_runtime::fault::{self, CrashPoint};
use andromeda_runtime::sessions::{ModelCallGrant, SessionLine, SessionRec, TaintInput};
use andromeda_runtime::volume::{
    CURRENT_VOLUME_VERSION, Faults, Migration, MigrationCtx, Prepared, read_version,
};
use andromeda_runtime::{AuditEvent, AuditSettings, Durability, SettledBy};
use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use support::invariants::{self, Expect};
use support::kernel::{
    Boot, Kernel, Release, fetch, model_usage, now, paths, reach_out, run_tests,
};

/// The point the child process runs to, and its directory.
const POINT: &str = "ANDROMEDA_CRASH_POINT";
const DIR: &str = "ANDROMEDA_CRASH_DIR";
const EXPECT: &str = "expect.json";

/// A day later than the workload: the audit segment is old enough to rotate.
fn a_day_on() -> DateTime<Utc> {
    now() + TimeDelta::hours(25)
}

/// How a scenario starts (the child) and starts again (the parent).
fn boot(scenario: &str) -> Boot {
    match scenario {
        // Retention keeps nothing sealed, so the first segment goes.
        "P1" => Boot {
            at: a_day_on(),
            audit: AuditSettings {
                retain_max_bytes: 1,
                ..AuditSettings::default()
            },
            ..Boot::default()
        },
        "A1" | "A2" => Boot {
            at: a_day_on(),
            ..Boot::default()
        },
        // Every audit append crosses both thresholds (T03-18): the segment's
        // size and `head_every_records`.
        "H1" | "H2" | "R1" | "R2" => Boot {
            audit: AuditSettings {
                segment_max_bytes: 1,
                head_every_records: 1,
                ..AuditSettings::default()
            },
            ..Boot::default()
        },
        // `Batched` records wait for a `Sync` one: a power cut finds them
        // unsynced.
        "U3" | "U4" => Boot {
            lazy_sync: true,
            ..Boot::default()
        },
        // The new generation was activated before the crash.
        "G1" => Boot {
            generation: 2,
            ..Boot::default()
        },
        _ => Boot::default(),
    }
}

/// Each crash point's name in the scenarios. No `_`: a point added to
/// `CrashPoint` does not compile until the suite names it (#353 review).
fn name(point: CrashPoint) -> &'static str {
    match point {
        CrashPoint::W1 => "W1",
        CrashPoint::W2 => "W2",
        CrashPoint::W3 => "W3",
        CrashPoint::W4 => "W4",
        CrashPoint::C1 => "C1",
        CrashPoint::C2 => "C2",
        CrashPoint::S1 => "S1",
        CrashPoint::A1 => "A1",
        CrashPoint::A2 => "A2",
        CrashPoint::P1 => "P1",
        CrashPoint::U2 => "U2",
        CrashPoint::G1 => "G1",
        CrashPoint::H1 => "H1",
        CrashPoint::H2 => "H2",
        CrashPoint::R1 => "R1",
        CrashPoint::R2 => "R2",
    }
}

fn crash_point(scenario: &str) -> CrashPoint {
    [
        CrashPoint::W1,
        CrashPoint::W2,
        CrashPoint::W3,
        CrashPoint::W4,
        CrashPoint::C1,
        CrashPoint::C2,
        CrashPoint::S1,
        CrashPoint::A1,
        CrashPoint::A2,
        CrashPoint::P1,
        CrashPoint::U2,
        CrashPoint::G1,
        CrashPoint::H1,
        CrashPoint::H2,
        CrashPoint::R1,
        CrashPoint::R2,
    ]
    .into_iter()
    .find(|point| name(*point) == scenario)
    .unwrap_or_else(|| panic!("no crash point {scenario}"))
}

fn web(reference: &str) -> TaintInput {
    TaintInput {
        kind: TaintKind::Web,
        reference: reference.into(),
        call: None,
    }
}

/// A root and its subagent, each with a `Batched` allow and a `Sync`
/// question (or refusal), a charged `Sync` allow on the root (so I4's
/// charge half has a charge to find, #353 review), the subagent tainted (up
/// to the root), and a model request reserved and settled on the root.
/// Returns the two.
async fn workload(k: &Kernel, expect: &mut Expect) -> [SessionId; 2] {
    let root = k.create(SessionOrigin::Interactive).await;
    let child = k.create(SessionOrigin::Subagent { parent: root }).await;
    for id in [root, child] {
        let allowed = k
            .svc
            .authorize(Principal::Harness, id, run_tests(CallId::new()), now())
            .await
            .unwrap();
        if id == root {
            assert_eq!(allowed.effect, Effect::Allow, "{:?}", allowed.reasons);
        }
        expect.answered(id, &allowed);
        let asked = k
            .svc
            .authorize(Principal::Harness, id, reach_out(CallId::new()), now())
            .await
            .unwrap();
        assert_ne!(asked.effect, Effect::Allow, "{:?}", asked.reasons);
        expect.answered(id, &asked);
    }
    let fetched = k
        .svc
        .authorize(Principal::Harness, root, fetch(CallId::new()), now())
        .await
        .unwrap();
    assert_eq!(fetched.effect, Effect::Allow, "{:?}", fetched.reasons);
    assert!(fetched.risk >= Some(andromeda_core::RiskLevel::L3ExternalSideEffect));
    expect.answered(root, &fetched);
    k.svc
        .taint(
            Principal::Harness,
            child,
            vec![web("https://read.test/")],
            now(),
        )
        .await
        .unwrap();
    let ticket = model_call(k, root).await;
    ticket
        .settle(model_usage(1, 10), SettledBy::Gateway, now())
        .await
        .unwrap();
    expect.completed(root, model_usage(1, 10));
    expect.sessions = vec![root, child];
    k.writer.flush().await.unwrap();
    [root, child]
}

/// A model request of up to 4096 output tokens on `id`, reserved.
async fn model_call(k: &Kernel, id: SessionId) -> andromeda_runtime::UsageTicket {
    let local = "local".parse().unwrap();
    match k
        .svc
        .model_call(id, &local, "small", model_usage(1, 4096), now())
        .await
        .unwrap()
    {
        ModelCallGrant::Allowed { ticket, .. } => ticket,
        ModelCallGrant::Denied(v) => panic!("the routed model was refused: {:?}", v.reasons),
    }
}

/// U4's workload: usage metered after the fact (the gateway's record of a
/// chargeable model call, `record_model`), with no reservation behind it,
/// so it must be synced before it is acknowledged; then power is lost in
/// the next (`Batched`) write.
async fn record_then_lose_power(k: &Kernel, root: SessionId, expect: &mut Expect, saved: &Path) {
    let charge = andromeda_runtime::usage::Reservation {
        session: Some(root),
        grant: None,
        principal: Principal::Harness,
        source: andromeda_runtime::usage::Source::Model,
        origin: Some("interactive".into()),
        provider: Some("local".parse().unwrap()),
        model: Some("small".into()),
        usage: model_usage(1, 700),
        unpriced: false,
    };
    k.usage.record(charge, now()).await.unwrap();
    expect.completed(root, model_usage(1, 700));
    expect.save(saved);
    fault::arm_power_loss(CrashPoint::W2);
    let _ = k
        .svc
        .authorize(Principal::Harness, root, run_tests(CallId::new()), now())
        .await;
}

/// Not a test of its own: the child process of [`crash`]. Without its
/// environment it returns at once.
#[tokio::test]
async fn child_process() {
    let (Ok(scenario), Ok(dir)) = (std::env::var(POINT), std::env::var(DIR)) else {
        return;
    };
    let dir = Path::new(&dir);
    let start = boot(&scenario);
    let at = start.at;
    // The child starts the volume at the workload's time.
    let k = Kernel::start(
        &paths(&dir.join("home")),
        &Boot {
            at: now(),
            generation: 1,
            ..start
        },
    )
    .await
    .unwrap();
    let mut expect = Expect::new(&[CURRENT_VOLUME_VERSION]);
    let [root, child] = workload(&k, &mut expect).await;
    let save = |expect: &Expect| expect.save(&dir.join(EXPECT));
    match scenario.as_str() {
        "W1" | "W2" | "W3" | "W4" => {
            save(&expect);
            fault::arm(crash_point(&scenario));
            let _ = k
                .svc
                .authorize(Principal::Harness, root, reach_out(CallId::new()), now())
                .await;
        }
        // Both sessions are idle long enough to leave memory.
        "C1" | "C2" => {
            save(&expect);
            fault::arm(crash_point(&scenario));
            let _ = k.svc.maintain(now() + TimeDelta::minutes(11)).await;
        }
        "S1" => {
            save(&expect);
            fault::arm(CrashPoint::S1);
            let _ = k.svc.close(Principal::Harness, child, None, now()).await;
        }
        // A rotation (A1, A2 by age at a day on; H1–R2 by the thresholds).
        "A1" | "A2" | "H1" | "H2" | "R1" | "R2" => {
            save(&expect);
            fault::arm(crash_point(&scenario));
            let event = AuditEvent::new("daemon.stopping", Principal::Kernel, "stopping");
            let _ = k.audit.append(event, Durability::Sync, at).await;
        }
        "P1" => {
            // A rotation seals the first segment; then a decision in the next.
            let event = AuditEvent::new("daemon.stopping", Principal::Kernel, "stopping");
            k.audit.append(event, Durability::Sync, at).await.unwrap();
            assert_eq!(list_segments(&k.paths.audit_dir()).unwrap().len(), 2);
            let asked = k
                .svc
                .authorize(Principal::Harness, root, reach_out(CallId::new()), at)
                .await
                .unwrap();
            expect.answered(root, &asked);
            save(&expect);
            fault::arm(CrashPoint::P1);
            let _ = k.audit.prune(at).await;
        }
        "U1" => {
            save(&expect);
            fault::arm(CrashPoint::W2);
            let _ = model_call(&k, root).await;
        }
        "U3" => {
            // Used more than reserved (4096 output tokens): recorded as
            // exceeding, which must be synced before it is acknowledged.
            let ticket = model_call(&k, root).await;
            ticket
                .settle(model_usage(1, 5000), SettledBy::Gateway, now())
                .await
                .unwrap();
            expect.completed(root, model_usage(1, 5000));
            save(&expect);
            // Power is lost while the next (`Batched`) decision is written:
            // whatever was not synced is gone.
            fault::arm_power_loss(CrashPoint::W2);
            let _ = k
                .svc
                .authorize(Principal::Harness, root, run_tests(CallId::new()), now())
                .await;
        }
        "U4" => record_then_lose_power(&k, root, &mut expect, &dir.join(EXPECT)).await,
        "U2" => {
            let ticket = model_call(&k, root).await;
            // The request went out and used this much.
            expect.completed(root, model_usage(1, 20));
            save(&expect);
            fault::arm(CrashPoint::U2);
            let _ = ticket
                .settle(model_usage(1, 20), SettledBy::Gateway, now())
                .await;
        }
        "G1" => {
            save(&expect);
            k.ctx.activate(2);
            fault::arm(CrashPoint::G1);
            let _ = k
                .svc
                .authorize(Principal::Harness, root, run_tests(CallId::new()), now())
                .await;
        }
        other => panic!("no scenario {other}"),
    }
    panic!("crash point {scenario} was not reached");
}

/// Run `scenario` in a child process to its crash point `point`; the
/// volume it left and what it expects.
fn crash(scenario: &str, point: CrashPoint) -> (tempfile::TempDir, Expect) {
    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "child_process",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(POINT, scenario)
        .env(DIR, dir.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.signal(),
        Some(6),
        "{scenario}: the child did not abort ({}):\n{stderr}",
        out.status
    );
    assert!(
        stderr.contains(&format!("crash point {point:?} reached")),
        "{scenario}: aborted elsewhere:\n{stderr}"
    );
    let expect = Expect::load(&dir.path().join(EXPECT));
    (dir, expect)
}

/// Start again over what the child left, check I1–I7, decide one more
/// call on the root, and check again.
async fn recover(scenario: &str, dir: &tempfile::TempDir, expect: &mut Expect) -> Kernel {
    assert!(expect.answered.len() >= 2 && !expect.completed.is_empty());
    let k = Kernel::start(&paths(&dir.path().join("home")), &boot(scenario))
        .await
        .unwrap_or_else(|e| panic!("{scenario}: the restart failed: {e}"));
    invariants::check(&k, expect).await;
    let root = expect.sessions[0];
    let at = boot(scenario).at;
    let asked = k
        .svc
        .authorize(Principal::Harness, root, reach_out(CallId::new()), at)
        .await
        .unwrap();
    assert_ne!(asked.effect, Effect::Allow);
    expect.answered(root, &asked);
    invariants::check(&k, expect).await;
    k
}

/// The records of a session's log.
fn records(k: &Kernel, id: SessionId) -> Vec<SessionLine> {
    let dir = if k.dirs.open_dir(id).exists() {
        k.dirs.open_dir(id)
    } else {
        k.dirs.closed_dir(id)
    };
    std::fs::read_to_string(dir.join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// `call.authorized` records in the audit for `id`.
fn audited_calls(k: &Kernel, id: SessionId) -> usize {
    list_segments(&k.paths.audit_dir())
        .unwrap()
        .iter()
        .flat_map(|(_, p)| {
            std::fs::read_to_string(p)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str::<andromeda_core::AuditRecord>(l).unwrap())
                .collect::<Vec<_>>()
        })
        .filter(|r| r.kind == "call.authorized" && r.session == Some(id))
        .count()
}

fn calls_in_log(k: &Kernel, id: SessionId) -> usize {
    records(k, id)
        .iter()
        .filter(|l| matches!(l.rec, SessionRec::Call(_)))
        .count()
}

/// W1: killed between a decision's audit record and its session record.
/// The restart keeps the audit record (it records the attempt) and no
/// session record names a sequence it lacks.
#[tokio::test]
async fn w1_audit_record_written_session_record_not() {
    let (dir, mut expect) = crash("W1", CrashPoint::W1);
    let k = Kernel::start(&paths(&dir.path().join("home")), &boot("W1"))
        .await
        .unwrap();
    invariants::check(&k, &expect).await;
    let root = expect.sessions[0];
    assert_eq!(audited_calls(&k, root), calls_in_log(&k, root) + 1);
    k.stop().await;
    recover("W1", &dir, &mut expect).await.stop().await;
}

/// W2–W4: killed with both records written: before any sync, with only
/// the audit synced, and with both synced but unanswered. Nothing a kill
/// leaves on disk is lost: the restart keeps the unanswered decision in
/// both logs.
#[tokio::test]
async fn w2_to_w4_written_decisions_survive_unanswered() {
    for (scenario, point) in [
        ("W2", CrashPoint::W2),
        ("W3", CrashPoint::W3),
        ("W4", CrashPoint::W4),
    ] {
        let (dir, mut expect) = crash(scenario, point);
        let k = Kernel::start(&paths(&dir.path().join("home")), &boot(scenario))
            .await
            .unwrap();
        invariants::check(&k, &expect).await;
        let root = expect.sessions[0];
        assert_eq!(
            audited_calls(&k, root),
            calls_in_log(&k, root),
            "{scenario}"
        );
        assert_eq!(
            calls_in_log(&k, root),
            4,
            "{scenario}: the workload's three and the one cut short are kept"
        );
        k.stop().await;
        recover(scenario, &dir, &mut expect).await.stop().await;
    }
}

/// C1, C2: killed while an idle session's checkpoint is written, before
/// its rename and before its directory sync. The restart drops the
/// temporary file, and each session's state agrees with its log.
#[tokio::test]
async fn c1_c2_a_checkpoint_cut_short_is_dropped_or_agrees() {
    for (scenario, point) in [("C1", CrashPoint::C1), ("C2", CrashPoint::C2)] {
        let (dir, mut expect) = crash(scenario, point);
        let k = recover(scenario, &dir, &mut expect).await;
        for id in expect.sessions.clone() {
            let left: Vec<String> = std::fs::read_dir(k.dirs.open_dir(id))
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| Path::new(n).extension().is_some_and(|e| e == "tmp"))
                .collect();
            assert!(left.is_empty(), "{scenario}: {left:?}");
            let view = k.view(id).await;
            assert_eq!(
                view.calls_total,
                calls_in_log(&k, id) as u64,
                "{scenario}: {id}"
            );
        }
        k.stop().await;
    }
}

/// S1: killed after a subagent's `closed` record, before its directory
/// moved to `closed/`. The restart finishes the close: the session is
/// closed, its directory moved, and its share given back to the parent.
#[tokio::test]
async fn s1_a_close_cut_short_is_finished() {
    let (dir, mut expect) = crash("S1", CrashPoint::S1);
    let k = recover("S1", &dir, &mut expect).await;
    let child = expect.sessions[1];
    assert_eq!(k.view(child).await.state, "closed");
    assert!(!k.dirs.open_dir(child).exists());
    assert!(k.dirs.closed_dir(child).exists());
    assert!(
        k.usage.allocations().iter().all(|(_, a)| a.child != child),
        "{:?}",
        k.usage.allocations()
    );
    k.stop().await;
}

/// A1, A2: killed in an audit rotation, after the old segment's sync and
/// after the new segment's creation. The restart continues the chain: in
/// the old segment, which the next append then rotates, or in the empty
/// new one.
#[tokio::test]
async fn a1_a2_a_rotation_cut_short_continues_the_chain() {
    for (scenario, point) in [("A1", CrashPoint::A1), ("A2", CrashPoint::A2)] {
        let (dir, mut expect) = crash(scenario, point);
        let audit_dir = dir.path().join("home/kernel/audit");
        let left: Vec<u64> = list_segments(&audit_dir)
            .unwrap()
            .iter()
            .map(|(_, p)| std::fs::metadata(p).unwrap().len())
            .collect();
        let k = recover(scenario, &dir, &mut expect).await;
        let segments = list_segments(&audit_dir).unwrap();
        let newest = std::fs::metadata(&segments.last().unwrap().1)
            .unwrap()
            .len();
        if scenario == "A1" {
            assert_eq!(left.len(), 1);
            assert_eq!(segments.len(), 2, "rotated by the next append");
        } else {
            assert_eq!(left.len(), 2);
            assert_eq!(left[1], 0, "created, nothing written");
            assert_eq!(segments.len(), 2);
            assert!(newest > 0, "the empty segment takes the next records");
        }
        k.stop().await;
    }
}

/// H1, H2, R1, R2 (T03-18): killed around the `head.json` save and the
/// rotation an append's thresholds started (here every append crosses
/// both), after that append was acknowledged: before and after the head
/// save, before the rotation and after it (A1 and A2 are within it). The
/// restart keeps the append exactly once, the chain verifies across the
/// segments, I1–I7 hold, and the next append rotates and saves again.
#[tokio::test]
async fn h1_h2_r1_r2_a_head_save_or_rotation_cut_short_loses_nothing() {
    use andromeda_runtime::AuditQuery;
    for (scenario, point) in [
        ("H1", CrashPoint::H1),
        ("H2", CrashPoint::H2),
        ("R1", CrashPoint::R1),
        ("R2", CrashPoint::R2),
    ] {
        let (dir, mut expect) = crash(scenario, point);
        let audit_dir = dir.path().join("home/kernel/audit");
        let left = list_segments(&audit_dir).unwrap().len();
        let k = recover(scenario, &dir, &mut expect).await;
        let stopping = k
            .audit
            .query(&AuditQuery {
                kinds: vec!["daemon.stopping".into()],
                limit: 10,
                ..AuditQuery::default()
            })
            .await
            .unwrap();
        assert_eq!(
            stopping.records.len(),
            1,
            "{scenario}: the acknowledged append, once"
        );
        assert!(
            list_segments(&audit_dir).unwrap().len() > left,
            "{scenario}: the appends after the restart rotate"
        );
        k.stop().await;
    }
}

/// P1: killed in audit retention after `audit.pruned` and its anchor,
/// before any segment is deleted. The restart deletes what the anchor
/// covers and the chain verifies from the anchor.
#[tokio::test]
async fn p1_a_retention_cut_short_is_finished() {
    let (dir, mut expect) = crash("P1", CrashPoint::P1);
    let audit_dir = dir.path().join("home/kernel/audit");
    assert_eq!(list_segments(&audit_dir).unwrap().len(), 2);
    let k = recover("P1", &dir, &mut expect).await;
    let segments = list_segments(&audit_dir).unwrap();
    assert_eq!(segments.len(), 1, "{segments:?}");
    assert!(segments[0].0 > 1);
    k.stop().await;
}

/// After U1 or U2: the reservation is charged at its whole bound by the
/// restart (the days hold usage only; a subagent's share is not usage).
async fn charged_in_full(scenario: &str, point: CrashPoint) {
    let (dir, mut expect) = crash(scenario, point);
    let k = recover(scenario, &dir, &mut expect).await;
    assert_eq!(
        k.usage.between(NaiveDate::MIN, NaiveDate::MAX),
        model_usage(2, 10 + 4096),
        "{scenario}"
    );
    k.stop().await;
}

/// U1: killed after a reservation was written, before it was synced (W2
/// in the ledger's `reserve` transaction; the request never went out).
/// The restart settles it at its whole bound.
#[tokio::test]
async fn u1_a_reservation_written_unsynced_is_charged_in_full() {
    charged_in_full("U1", CrashPoint::W2).await;
}

/// U2: killed after the request completed, before its settlement was
/// written. The restart charges the reservation at its whole bound, never
/// less than what was used (I5).
#[tokio::test]
async fn u2_a_request_never_settled_is_charged_in_full() {
    charged_in_full("U2", CrashPoint::U2).await;
}

/// U3 (#363 review): a settlement past its reservation is synced before it
/// is acknowledged, so a power cut after it (every log cut back to its
/// last synced head, in the next, `Batched` write) keeps it: the restart
/// charges the real usage, not the bound below it. Were it `Batched`, the
/// cut would drop it and recovery would charge the 4096-token bound.
#[tokio::test]
async fn u3_a_settlement_past_its_bound_survives_a_power_cut() {
    let (dir, mut expect) = crash("U3", CrashPoint::W2);
    let k = recover("U3", &dir, &mut expect).await;
    assert_eq!(
        k.usage.between(NaiveDate::MIN, NaiveDate::MAX),
        model_usage(2, 10 + 5000)
    );
    k.stop().await;
}

/// U4 (#363 re-review): usage metered after the fact (`record()`, the
/// gateway's `record_model` for every chargeable model call) is synced
/// before it is acknowledged, so a power cut in the next, `Batched` write
/// keeps it: the restart counts the 700 recorded tokens. Were it
/// `Batched`, the cut would drop it and the ledger would under-count.
#[tokio::test]
async fn u4_usage_recorded_after_the_fact_survives_a_power_cut() {
    let (dir, mut expect) = crash("U4", CrashPoint::W2);
    let k = recover("U4", &dir, &mut expect).await;
    assert_eq!(
        k.usage.between(NaiveDate::MIN, NaiveDate::MAX),
        model_usage(2, 10 + 700)
    );
    k.stop().await;
}

/// G1: killed after a new generation's envelope was signed, before its
/// `resigned` record. The restart has the old envelope, which the next
/// call re-issues, and the session keeps its usage and calls.
#[tokio::test]
async fn g1_a_reissue_cut_short_is_issued_again() {
    let (dir, mut expect) = crash("G1", CrashPoint::G1);
    let k = Kernel::start(&paths(&dir.path().join("home")), &boot("G1"))
        .await
        .unwrap();
    invariants::check(&k, &expect).await;
    let root = expect.sessions[0];
    let before = k.view(root).await;
    assert!(!before.envelope_current);
    assert_eq!(before.envelope.generation, GenerationId::new(1).unwrap());
    k.stop().await;
    let k = recover("G1", &dir, &mut expect).await;
    let after = k.view(root).await;
    assert!(after.envelope_current);
    assert_eq!(after.envelope.generation, GenerationId::new(2).unwrap());
    assert_eq!(after.calls_total, before.calls_total + 1);
    assert_eq!(after.usage, before.usage);
    k.stop().await;
}

/// The I3 check itself (#353 review): `executed` is the one record that
/// names no audit record. A session record rewritten to `audit_seq` 0
/// (still JSON, and the chain still holds: no record follows it) is
/// caught after the restart.
#[tokio::test]
async fn i3_catches_a_record_that_names_no_audit_record() {
    let dir = tempfile::tempdir().unwrap();
    let paths = paths(&dir.path().join("home"));
    let k = Kernel::start(&paths, &Boot::default()).await.unwrap();
    let mut expect = Expect::new(&[CURRENT_VOLUME_VERSION]);
    let [root, _] = workload(&k, &mut expect).await;
    invariants::check(&k, &expect).await;
    let log = k.dirs.open_dir(root).join("events.jsonl");
    k.stop().await;
    let text = std::fs::read_to_string(&log).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let last = lines.last_mut().unwrap();
    let at = last.rfind("\"audit_seq\":").unwrap() + "\"audit_seq\":".len();
    let digits = last[at..].chars().take_while(char::is_ascii_digit).count();
    assert_ne!(&last[at..at + digits], "0");
    last.replace_range(at..at + digits, "0");
    std::fs::write(&log, lines.join("\n") + "\n").unwrap();
    let k = Kernel::start(&paths, &Boot::default()).await.unwrap();
    let found = invariants::violations(&k, &expect).await;
    assert!(
        found
            .iter()
            .any(|f| f.starts_with("I3:") && f.contains("audit_seq 0")),
        "{found:?}"
    );
    k.stop().await;
}

// The migration points (M1–M4).

/// 1 → 2: two new files under `kernel/tasks/v2/` (two renames).
fn tasks_v2(ctx: &MigrationCtx<'_>) -> Result<Prepared, String> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    let dir = ctx.work.join("kernel/tasks/v2");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| e.to_string())?;
    for name in ["a.json", "b.json"] {
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(dir.join(name))
            .and_then(|mut f| f.write_all(b"{}"))
            .map_err(|e| e.to_string())?;
    }
    Ok(Prepared::default())
}

static UPGRADE: [Migration; 1] = [Migration {
    from: 1,
    name: "tasks-v2",
    touches: &["kernel/tasks"],
    prepare: tasks_v2,
}];

fn v2(faults: Faults) -> Release {
    Release {
        migrations: &UPGRADE,
        current: 2,
        faults,
    }
}

/// A volume in use under schema 1, then a start of the release with the
/// 1 → 2 migration that stops at `faults` (or before auditing the
/// migration); `VERSION` is then 1 or 2, and a start of the same release
/// finishes the migration with I1–I7 intact and audits it once.
async fn crash_while_migrating(case: &str, faults: Faults, die_before_audit: bool) {
    let dir = tempfile::tempdir().unwrap();
    let paths = paths(&dir.path().join("home"));
    let k = Kernel::start(&paths, &Boot::default()).await.unwrap();
    let mut expect = Expect::new(&[1]);
    workload(&k, &mut expect).await;
    k.stop().await;
    let crashed = Kernel::start(
        &paths,
        &Boot {
            release: Some(v2(faults)),
            die_before_migration_audit: die_before_audit,
            ..Boot::default()
        },
    )
    .await;
    match crashed {
        Err(e) => assert!(
            e.contains("injected crash") || e.contains("died before"),
            "{case}: {e}"
        ),
        Ok(_) => panic!("{case}: the start did not stop"),
    }
    let version = read_version(&paths).unwrap().unwrap();
    assert!([1, 2].contains(&version), "{case}: VERSION {version}");
    let k = Kernel::start(
        &paths,
        &Boot {
            release: Some(v2(Faults::default())),
            ..Boot::default()
        },
    )
    .await
    .unwrap_or_else(|e| panic!("{case}: {e}"));
    expect.versions = vec![2];
    invariants::check(&k, &expect).await;
    for name in ["a.json", "b.json"] {
        let file = paths.kernel_dir().join("tasks/v2").join(name);
        assert_eq!(std::fs::read(&file).unwrap(), b"{}", "{case}");
    }
    let migrated: usize = list_segments(&paths.audit_dir())
        .unwrap()
        .iter()
        .map(|(_, p)| {
            std::fs::read_to_string(p)
                .unwrap()
                .lines()
                .filter(|l| l.contains(r#""kind":"volume.migrated""#))
                .count()
        })
        .sum();
    assert_eq!(migrated, 1, "{case}");
    k.stop().await;
}

/// M1: in the prepare phase (after staging, and with the first manifest
/// half written).
#[tokio::test]
async fn m1_a_prepare_cut_short_is_redone() {
    let staged = Faults {
        crash_in_prepare: true,
        ..Faults::default()
    };
    crash_while_migrating("staged", staged, false).await;
    let manifest = Faults {
        crash_writing_manifest: true,
        ..Faults::default()
    };
    crash_while_migrating("manifest", manifest, false).await;
}

/// M2: in the commit, before each rename.
#[tokio::test]
async fn m2_a_commit_cut_short_is_finished() {
    for n in 0..2 {
        let faults = Faults {
            crash_after_renames: Some(n),
            ..Faults::default()
        };
        crash_while_migrating(&format!("rename {n}"), faults, false).await;
    }
}

/// M3: after the commit, before `VERSION` is written.
#[tokio::test]
async fn m3_a_commit_without_its_version_is_finished() {
    let faults = Faults {
        crash_before_version: true,
        ..Faults::default()
    };
    crash_while_migrating("before VERSION", faults, false).await;
}

/// M4: after `VERSION` is written, before the journal records the step,
/// and after the step is done, before startup audits it.
#[tokio::test]
async fn m4_a_migration_is_audited_after_a_crash() {
    let faults = Faults {
        crash_after_version: true,
        ..Faults::default()
    };
    crash_while_migrating("after VERSION", faults, false).await;
    crash_while_migrating("before the audit", Faults::default(), true).await;
}
