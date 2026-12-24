//! T03-9: the usage ledger: reserve before, settle after, never undercount.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use andromeda_core::{CapabilityId, Principal, SessionId, Usage};
use andromeda_runtime::usage::LEDGER_LOG;
use andromeda_runtime::{
    AllocatedFrom, Allocation, DayTotals, LedgerKey, LogId, Recovery, Reservation, SettledBy,
    Source, UsageError, UsageStore, Writer, WriterConfig, open_ledger,
};
use chrono::{DateTime, Datelike as _, TimeDelta, Utc};
use serde_json::{Value, json};

fn day(n: i64) -> DateTime<Utc> {
    "2026-12-04T10:00:00Z".parse::<DateTime<Utc>>().unwrap() + TimeDelta::days(n)
}

fn at(text: &str) -> DateTime<Utc> {
    text.parse().unwrap()
}

struct Started {
    store: UsageStore,
    writer: Writer,
    open: usize,
    recovery: Recovery,
    leftovers: usize,
}

fn start(dir: &Path, now: DateTime<Utc>) -> Started {
    let opened = open_ledger(dir, now).unwrap();
    let open = opened.open_reservations();
    let recovery = opened.recovery.clone();
    let leftovers = opened.compaction_leftovers;
    let (log, state) = opened.into_parts();
    let mut cfg = WriterConfig::new(dir.to_owned());
    cfg.probe_min_free_bytes = 0;
    cfg.max_delay = Duration::from_millis(1);
    let writer = Writer::start(cfg, vec![(LogId::new(LEDGER_LOG), log)]).unwrap();
    Started {
        store: UsageStore::new(writer.clone(), dir, state),
        writer,
        open,
        recovery,
        leftovers,
    }
}

fn model_reservation(session: SessionId, tokens_out: u64) -> Reservation {
    Reservation {
        session: Some(session),
        grant: None,
        principal: Principal::Harness,
        source: Source::Model,
        origin: Some("interactive".into()),
        provider: Some("anthropic".parse().unwrap()),
        model: Some("claude-x".into()),
        usage: Usage {
            requests: 1,
            tokens_in: 1000,
            tokens_out,
            ..Usage::default()
        },
        unpriced: false,
    }
}

fn usage(requests: u64, tokens_in: u64, tokens_out: u64) -> Usage {
    Usage {
        requests,
        tokens_in,
        tokens_out,
        ..Usage::default()
    }
}

fn lines(dir: &Path, name: &str) -> Vec<Value> {
    fs::read_to_string(dir.join(name))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[tokio::test]
async fn a_reservation_counts_until_its_settlement_replaces_it() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let session = SessionId::default();
    let ticket = store
        .reserve(model_reservation(session, 8192), day(0))
        .await
        .unwrap();
    // While open, the reserved upper bound counts.
    assert_eq!(store.session(session), usage(1, 1000, 8192));
    assert_eq!(
        store.day(day(0).date_naive()).by_model["anthropic/claude-x"].tokens_out,
        8192
    );
    ticket
        .settle(usage(1, 600, 120), SettledBy::Gateway, day(0))
        .await
        .unwrap();
    assert_eq!(store.session(session), usage(1, 600, 120));
    let totals = store.day(day(0).date_naive());
    assert_eq!(totals.all, usage(1, 600, 120));
    assert_eq!(totals.by_origin["interactive"], usage(1, 600, 120));
    assert_eq!(totals.by_source[&Source::Model], usage(1, 600, 120));
    assert_eq!(totals.unattributed, Usage::default());
    writer.flush().await.unwrap();
    writer.shutdown().unwrap();
    // A restart replays to the same totals.
    let s = start(dir.path(), day(0));
    assert_eq!((s.open, s.recovery), (0, Recovery::Clean));
    assert_eq!(s.store.session(session), usage(1, 600, 120));
    s.writer.shutdown().unwrap();
}

/// 00 §8, T03 §6: the three line shapes.
#[tokio::test]
async fn ledger_lines_are_golden() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let session = SessionId::default();
    let ticket = store
        .reserve(model_reservation(session, 100), day(0))
        .await
        .unwrap();
    ticket
        .settle(usage(1, 900, 300), SettledBy::Gateway, day(0))
        .await
        .unwrap();
    let mut unattributed = model_reservation(session, 7);
    unattributed.session = None;
    store.record(unattributed, day(0)).await.unwrap();
    // A model request booked without a price (T05 §4.11.4).
    let unpriced = Reservation {
        unpriced: true,
        ..model_reservation(session, 9)
    };
    store.record(unpriced, day(0)).await.unwrap();
    writer.flush().await.unwrap();
    writer.shutdown().unwrap();
    let mut got = lines(dir.path(), "2026-12-04.jsonl");
    for line in &mut got {
        line["prev"] = json!("<prev>");
        if line["rec"].get("id").is_some() {
            line["rec"]["id"] = json!("<id>");
        }
    }
    let usage_json = |r: u64, i: u64, o: u64| {
        json!({"uses":0,"requests":r,"tokens_in":i,"tokens_out":o,"cost_usd_micros":0,
               "wall_seconds":0,"cpu_seconds":0,"egress_bytes":0})
    };
    let what = |session: Value, o: u64| {
        json!({"session":session,"grant":null,"principal":"harness","source":"model",
               "origin":"interactive","provider":"anthropic","model":"claude-x",
               "usage":usage_json(1, 1000, o)})
    };
    // An unpriced charge: the same fields, then `unpriced: true` last.
    let unpriced_what = |session: Value, o: u64| {
        let mut what = what(session, o);
        what["unpriced"] = json!(true);
        what
    };
    let s = json!(session.to_string());
    assert_eq!(
        got,
        [
            json!({"v":1,"seq":1,"ts":"2026-12-04T10:00:00Z","prev":"<prev>",
                   "rec":{"type":"reserve","id":"<id>","reservation":what(s.clone(), 100)}}),
            json!({"v":1,"seq":2,"ts":"2026-12-04T10:00:00Z","prev":"<prev>",
                   "rec":{"type":"settle","id":"<id>","by":"gateway","usage":usage_json(1, 900, 300),
                          "exceeded_reservation":true}}),
            json!({"v":1,"seq":3,"ts":"2026-12-04T10:00:00Z","prev":"<prev>",
                   "rec":{"type":"record","charge":what(Value::Null, 7)}}),
            json!({"v":1,"seq":4,"ts":"2026-12-04T10:00:00Z","prev":"<prev>",
                   "rec":{"type":"record","charge":unpriced_what(s.clone(), 9)}}),
        ]
    );
}

#[tokio::test]
async fn windows_cover_days_months_origins_unattributed_and_hours() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let session = SessionId::default();
    let mut background = model_reservation(session, 5);
    background.session = None;
    background.origin = Some("heartbeat".into());
    store
        .record(background, at("2026-12-04T13:30:00Z"))
        .await
        .unwrap();
    store
        .record(model_reservation(session, 9), at("2026-12-04T14:10:00Z"))
        .await
        .unwrap();
    let d = day(0).date_naive();
    let totals = store.totals(&[
        LedgerKey::Day(d),
        LedgerKey::UnattributedDay(d),
        LedgerKey::OriginDay("heartbeat".into(), d),
        LedgerKey::Month {
            year: d.year(),
            month: d.month(),
        },
        LedgerKey::Month {
            year: d.year(),
            month: 11,
        },
    ]);
    assert_eq!(
        totals,
        [
            usage(2, 2000, 14),
            usage(1, 1000, 5),
            usage(1, 1000, 5),
            usage(2, 2000, 14),
            Usage::default(),
        ]
    );
    let hours: Vec<(u8, Option<String>)> = store
        .day(d)
        .hours
        .keys()
        .map(|k| (k.hour, k.origin.clone()))
        .collect();
    assert_eq!(
        hours,
        [
            (13, Some("heartbeat".into())),
            (14, Some("interactive".into()))
        ]
    );
    writer.shutdown().unwrap();
}

/// Usage counts at completion: a reservation made before midnight and
/// settled after it leaves the earlier day and lands on the later one.
#[tokio::test]
async fn usage_counts_in_the_hour_it_completes() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let session = SessionId::default();
    let late = at("2026-12-04T23:59:00Z");
    let ticket = store
        .reserve(model_reservation(session, 4096), late)
        .await
        .unwrap();
    assert_eq!(store.day(late.date_naive()).all, usage(1, 1000, 4096));
    let next = at("2026-12-05T00:01:00Z");
    ticket
        .settle(usage(1, 500, 50), SettledBy::Gateway, next)
        .await
        .unwrap();
    assert_eq!(store.day(late.date_naive()).all, Usage::default());
    assert_eq!(store.day(next.date_naive()).all, usage(1, 500, 50));
    writer.shutdown().unwrap();
}

/// T05 §4.11.4's `unpriced_requests`: a model request booked without a
/// price is counted per hourly bucket by its requests, whether recorded
/// after the fact or reserved and settled (the settlement replaces the
/// reservation, as for every dimension). Only an unpriced record says so
/// on its line; the count is the same after a restart (replayed) and after
/// compaction (from `aggregates.json`).
#[tokio::test]
async fn unpriced_requests_are_counted_per_hour() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let session = SessionId::default();
    let unpriced = |tokens_out| Reservation {
        unpriced: true,
        ..model_reservation(session, tokens_out)
    };
    store.record(unpriced(7), day(0)).await.unwrap();
    store
        .record(model_reservation(session, 8), day(0))
        .await
        .unwrap();
    let ticket = store.reserve(unpriced(100), day(0)).await.unwrap();
    ticket
        .settle(usage(1, 900, 30), SettledBy::Gateway, day(0))
        .await
        .unwrap();
    writer.flush().await.unwrap();
    let counted = |store: &UsageStore| {
        let totals = store.day(day(0).date_naive());
        let requests: u64 = totals.hours.values().map(|u| u.requests).sum();
        let unpriced: Vec<u64> = totals.unpriced.values().copied().collect();
        (requests, unpriced)
    };
    assert_eq!(counted(&store), (3, vec![2]), "two of the bucket's three");
    writer.shutdown().unwrap();
    let records: Vec<Value> = lines(dir.path(), "2026-12-04.jsonl")
        .into_iter()
        .filter(|line| line["rec"]["type"] == "record")
        .collect();
    assert_eq!(records[0]["rec"]["charge"]["unpriced"], true);
    assert!(
        records[1]["rec"]["charge"].get("unpriced").is_none(),
        "a priced record's line is as before: {}",
        records[1]
    );

    let s = start(dir.path(), day(0));
    assert_eq!(counted(&s.store), (3, vec![2]), "replayed");
    s.writer.shutdown().unwrap();
    // A later day's record, so day 0's file is no longer the current one
    // and compaction folds it.
    let s = start(dir.path(), day(1));
    s.store
        .record(model_reservation(session, 1), day(1))
        .await
        .unwrap();
    s.writer.flush().await.unwrap();
    s.writer.shutdown().unwrap();
    let s = start(dir.path(), day(15));
    assert_eq!(s.store.compact(day(15), 14, 400).unwrap().len(), 1);
    s.writer.flush().await.unwrap();
    s.writer.shutdown().unwrap();
    // The on-disk shape (00 §8): the day's `unpriced` is `[{key, requests}]`.
    let aggregates: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("aggregates.json")).unwrap())
            .unwrap();
    assert_eq!(
        aggregates["days"]["2026-12-04"]["unpriced"],
        json!([{"key": {"hour": 10, "source": "model", "provider": "anthropic",
                        "model": "claude-x", "origin": "interactive"},
                "requests": 2}]),
        "{aggregates}"
    );
    let s = start(dir.path(), day(15));
    assert_eq!(counted(&s.store), (3, vec![2]), "from aggregates.json");
    s.writer.shutdown().unwrap();
}

/// Review blocker: compaction must not lose a reservation that is settled
/// in a later file. Reserve at 23:59 on day D, settle at 00:01 on D+1,
/// compact on D+15, restart.
#[tokio::test]
async fn compaction_keeps_reservations_settled_in_a_later_file() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let session = SessionId::default();
    let ticket = store
        .reserve(model_reservation(session, 4096), at("2026-12-04T23:59:00Z"))
        .await
        .unwrap();
    ticket
        .settle(
            usage(1, 500, 50),
            SettledBy::Gateway,
            at("2026-12-05T00:01:00Z"),
        )
        .await
        .unwrap();
    writer.flush().await.unwrap();
    let removed = store.compact(day(15), 14, 400).unwrap();
    assert_eq!(removed.len(), 1, "{removed:?}");
    writer.shutdown().unwrap();
    let s = start(dir.path(), day(15));
    assert_eq!(s.open, 0);
    assert_eq!(
        s.store.between(day(0).date_naive(), day(15).date_naive()),
        usage(1, 500, 50)
    );
    assert_eq!(s.store.day(day(0).date_naive()).all, Usage::default());
    s.writer.shutdown().unwrap();
}

/// A reservation still open when its file is folded is carried by the
/// snapshot, settles after the restart, and counts exactly once.
#[tokio::test]
async fn an_open_reservation_is_carried_through_compaction() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let session = SessionId::default();
    let ticket = store
        .reserve(model_reservation(session, 4096), day(0))
        .await
        .unwrap();
    store
        .record(model_reservation(session, 1), day(1))
        .await
        .unwrap();
    writer.flush().await.unwrap();
    store.compact(day(3), 2, 400).unwrap();
    std::mem::forget(ticket);
    writer.shutdown().unwrap();
    let s = start(dir.path(), day(3));
    assert_eq!(s.open, 1);
    assert_eq!(s.store.session(session), usage(2, 2000, 4097));
    assert_eq!(s.store.recover(day(3)).await.unwrap(), 1);
    assert_eq!(s.store.session(session), usage(2, 2000, 4097));
    assert_eq!(
        s.store.between(day(0).date_naive(), day(3).date_naive()),
        usage(2, 2000, 4097)
    );
    s.writer.shutdown().unwrap();
}

/// Review blocker: a crash after `aggregates.json` is replaced and before
/// the folded files are deleted. The next start deletes them and counts
/// nothing twice.
#[tokio::test]
async fn an_interrupted_compaction_is_finished_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let s = SessionId::default();
    for n in 0..5 {
        let t = store
            .reserve(model_reservation(s, 10), day(n))
            .await
            .unwrap();
        t.settle(usage(1, 10, 10), SettledBy::Gateway, day(n))
            .await
            .unwrap();
    }
    writer.flush().await.unwrap();
    let saved: Vec<(std::path::PathBuf, Vec<u8>)> = ["2026-12-04.jsonl", "2026-12-05.jsonl"]
        .iter()
        .map(|n| (dir.path().join(n), fs::read(dir.path().join(n)).unwrap()))
        .collect();
    assert_eq!(store.compact(day(4), 2, 400).unwrap().len(), 2);
    writer.shutdown().unwrap();
    for (path, bytes) in &saved {
        fs::write(path, bytes).unwrap();
    }
    let s2 = start(dir.path(), day(4));
    assert_eq!((s2.leftovers, s2.recovery), (2, Recovery::Clean));
    assert!(saved.iter().all(|(p, _)| !p.exists()));
    assert_eq!(
        s2.store.between(day(0).date_naive(), day(4).date_naive()),
        usage(5, 50, 50)
    );
    s2.writer.shutdown().unwrap();
}

/// A folded file that could not be deleted is still there for the next run
/// (`maintain` compacts every minute): it is deleted then, and what the
/// snapshot already holds of it is not counted again.
#[tokio::test]
async fn a_file_a_compaction_could_not_delete_is_not_folded_again() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let s = SessionId::default();
    for n in 0..5 {
        let t = store
            .reserve(model_reservation(s, 10), day(n))
            .await
            .unwrap();
        t.settle(usage(1, 10, 10), SettledBy::Gateway, day(n))
            .await
            .unwrap();
    }
    writer.flush().await.unwrap();
    let left = dir.path().join("2026-12-04.jsonl");
    let bytes = fs::read(&left).unwrap();
    assert_eq!(store.compact(day(3), 2, 400).unwrap().len(), 1);
    // Left alone a minute later, and with the next file due a day later.
    for (now, due) in [(day(3), 1), (day(4), 2)] {
        fs::write(&left, &bytes).unwrap();
        assert_eq!(store.compact(now, 2, 400).unwrap().len(), due);
        assert!(!left.exists());
    }
    writer.shutdown().unwrap();
    let s2 = start(dir.path(), day(4));
    assert_eq!((s2.leftovers, s2.recovery), (0, Recovery::Clean));
    assert_eq!(
        s2.store.between(day(0).date_naive(), day(4).date_naive()),
        usage(5, 50, 50)
    );
    s2.writer.shutdown().unwrap();
}

/// `maintain` compacts every minute; with no file due, the snapshot (years
/// of totals) is not read: one that cannot be read is no matter then, and
/// stops the run that needs it before any file goes.
#[tokio::test]
async fn a_compaction_with_nothing_due_does_not_read_the_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let s = SessionId::default();
    for n in 0..3 {
        store
            .record(model_reservation(s, 10), day(n))
            .await
            .unwrap();
    }
    writer.flush().await.unwrap();
    let snapshot = dir.path().join("aggregates.json");
    fs::write(&snapshot, b"not a snapshot").unwrap();
    assert_eq!(
        store.compact(day(2), 2, 400).unwrap(),
        Vec::<std::path::PathBuf>::new()
    );
    assert!(store.compact(day(3), 2, 400).is_err());
    assert!(dir.path().join("2026-12-04.jsonl").exists());
    fs::remove_file(&snapshot).unwrap();
    assert_eq!(store.compact(day(3), 2, 400).unwrap().len(), 1);
    writer.shutdown().unwrap();
}

#[tokio::test]
async fn compaction_settings_are_checked() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    for (raw, agg) in [(1, 400), (14, 7)] {
        assert!(matches!(
            store.compact(day(0), raw, agg),
            Err(UsageError::Config(_))
        ));
    }
    writer.shutdown().unwrap();
}

/// Review: a limit that only one more request fits is passed by exactly
/// one of many concurrent callers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checked_reservations_do_not_overspend_concurrently() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let session = SessionId::default();
    let granted = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let store = store.clone();
        let granted = Arc::clone(&granted);
        tasks.push(tokio::spawn(async move {
            let d = day(0).date_naive();
            let ticket = store
                .reserve_if(model_reservation(session, 10), day(0), |view| {
                    view.totals(&[LedgerKey::Day(d)])[0].requests < 3
                })
                .await
                .unwrap();
            if let Some(ticket) = ticket {
                granted.fetch_add(1, Ordering::SeqCst);
                std::mem::forget(ticket);
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(granted.load(Ordering::SeqCst), 3);
    writer.shutdown().unwrap();
}

#[tokio::test]
async fn a_reservation_that_cannot_be_written_is_withdrawn() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let session = SessionId::default();
    writer.faults().fail_write_in.store(1, Ordering::SeqCst);
    assert!(matches!(
        store.reserve(model_reservation(session, 10), day(0)).await,
        Err(UsageError::Writer(_))
    ));
    assert_eq!(store.session(session), Usage::default());
    assert_eq!(store.day(day(0).date_naive()).all, Usage::default());
    let _ = writer.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_callers_at_midnight_open_one_new_file() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let session = SessionId::default();
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            let t = store
                .reserve(model_reservation(session, 1), day(1))
                .await
                .unwrap();
            t.settle(usage(1, 1, 1), SettledBy::Gateway, day(1))
                .await
                .unwrap();
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(store.day(day(1).date_naive()).all, usage(16, 16, 16));
    writer.flush().await.unwrap();
    writer.shutdown().unwrap();
    assert_eq!(lines(dir.path(), "2026-12-05.jsonl").len(), 32);
}

/// Review: recovery settles only what a crash left open, never a live ticket.
#[tokio::test]
async fn recovery_leaves_live_tickets_alone() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let session = SessionId::default();
    let live = store
        .reserve(model_reservation(session, 10), day(0))
        .await
        .unwrap();
    assert_eq!(store.recover(day(0)).await.unwrap(), 0);
    live.settle(usage(1, 5, 5), SettledBy::Gateway, day(0))
        .await
        .unwrap();
    assert_eq!(store.session(session), usage(1, 5, 5));
    writer.shutdown().unwrap();
}

/// Review: a huge reservation settled lower does not wipe other spending.
#[tokio::test]
async fn totals_do_not_lose_other_spending_near_u64_max() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let session = SessionId::default();
    let mut huge = model_reservation(session, 0);
    huge.usage.cost_usd_micros = u64::MAX;
    let mut small = model_reservation(session, 0);
    small.usage.cost_usd_micros = 5;
    store.record(small, day(0)).await.unwrap();
    let ticket = store.reserve(huge, day(0)).await.unwrap();
    assert_eq!(store.day(day(0).date_naive()).all.cost_usd_micros, u64::MAX);
    ticket
        .settle(Usage::default(), SettledBy::Gateway, day(0))
        .await
        .unwrap();
    assert_eq!(store.day(day(0).date_naive()).all.cost_usd_micros, 5);
    assert_eq!(store.session(session).cost_usd_micros, 5);
    writer.shutdown().unwrap();
}

#[tokio::test]
async fn a_crash_before_settling_is_charged_at_the_reserved_amount() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let session = SessionId::default();
    let ticket = store
        .reserve(model_reservation(session, 4096), day(0))
        .await
        .unwrap();
    // The process dies: the ticket is never settled and no runtime settles it.
    std::mem::forget(ticket);
    writer.shutdown().unwrap();
    let s = start(dir.path(), day(0));
    assert_eq!(s.open, 1);
    assert_eq!(
        s.store.session(session),
        usage(1, 1000, 4096),
        "never undercounted"
    );
    assert_eq!(s.store.recover(day(0)).await.unwrap(), 1);
    assert_eq!(s.store.session(session), usage(1, 1000, 4096));
    s.writer.shutdown().unwrap();
    let text = fs::read_to_string(dir.path().join("2026-12-04.jsonl")).unwrap();
    assert!(text.lines().last().unwrap().contains("\"by\":\"recovery\""));
    let s = start(dir.path(), day(0));
    assert_eq!(s.open, 0);
    s.writer.shutdown().unwrap();
}

#[tokio::test]
async fn a_dropped_ticket_settles_at_the_reserved_amount() {
    // A dropped ticket settles at the wall clock (`Drop` has no `now` to take),
    // so this test runs at the wall clock too instead of at `day(0)`.
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), Utc::now());
    let session = SessionId::default();
    drop(
        store
            .reserve(model_reservation(session, 50), Utc::now())
            .await
            .unwrap(),
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    writer.flush().await.unwrap();
    writer.shutdown().unwrap();
    // The settlement is the newest record: the last line of the newest day
    // file, even if midnight passed between the reservation and the drop.
    let newest = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension().is_some_and(|x| x == "jsonl")
                && path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .is_some_and(|stem| stem.parse::<chrono::NaiveDate>().is_ok())
        })
        .max()
        .unwrap();
    let text = fs::read_to_string(newest).unwrap();
    assert!(text.lines().last().unwrap().contains("\"by\":\"dropped\""));
    let s = start(dir.path(), Utc::now());
    assert_eq!((s.open, s.store.session(session)), (0, usage(1, 1000, 50)));
    s.writer.shutdown().unwrap();
}

#[tokio::test]
async fn days_get_their_own_chained_files_and_windows_add_up() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let s = SessionId::default();
    for n in 0..3 {
        let t = store
            .reserve(model_reservation(s, 10), day(n))
            .await
            .unwrap();
        t.settle(usage(1, 10, 10), SettledBy::Gateway, day(n))
            .await
            .unwrap();
    }
    assert_eq!(
        store.between(day(0).date_naive(), day(1).date_naive()),
        usage(2, 20, 20)
    );
    writer.flush().await.unwrap();
    writer.shutdown().unwrap();
    let files = fs::read_dir(dir.path())
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|x| x == "jsonl")
        })
        .count();
    assert_eq!(files, 3);
    let s2 = start(dir.path(), day(2));
    assert_eq!(s2.recovery, Recovery::Clean);
    assert_eq!(
        s2.store.between(day(0).date_naive(), day(2).date_naive()),
        usage(3, 30, 30)
    );
    s2.writer.shutdown().unwrap();
}

#[tokio::test]
async fn compaction_folds_old_days_and_the_chain_still_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let s = SessionId::default();
    for n in 0..5 {
        let t = store
            .reserve(model_reservation(s, 10), day(n))
            .await
            .unwrap();
        t.settle(usage(1, 10, 10), SettledBy::Gateway, day(n))
            .await
            .unwrap();
    }
    writer.flush().await.unwrap();
    let removed = store.compact(day(4), 2, 400).unwrap();
    assert_eq!(removed.len(), 2, "days before day 4 - 2 go: {removed:?}");
    let snapshot: Value =
        serde_json::from_slice(&fs::read(dir.path().join("aggregates.json")).unwrap()).unwrap();
    assert_eq!(snapshot["v"], 1);
    assert_eq!(snapshot["days"]["2026-12-04"]["all"]["requests"], 1);
    assert_eq!(
        snapshot["days"]["2026-12-04"]["hours"][0]["key"]["hour"],
        10
    );
    assert_eq!(
        store
            .between(day(0).date_naive(), day(4).date_naive())
            .requests,
        5
    );
    writer.shutdown().unwrap();
    // The oldest remaining file chains from the snapshot, and totals survive.
    let s2 = start(dir.path(), day(4));
    assert_eq!(s2.recovery, Recovery::Clean);
    assert_eq!(
        s2.store
            .between(day(0).date_naive(), day(4).date_naive())
            .requests,
        5
    );
    // Folding again with a shorter aggregate retention drops the oldest days.
    s2.store.compact(day(5), 2, 2).unwrap();
    assert_eq!(s2.store.day(day(0).date_naive()).all, Usage::default());
    s2.writer.shutdown().unwrap();
}

#[tokio::test]
async fn a_tampered_ledger_does_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let s = SessionId::default();
    for n in 0..2 {
        let t = store
            .reserve(model_reservation(s, 10), day(n))
            .await
            .unwrap();
        t.settle(usage(1, 10, 10), SettledBy::Gateway, day(n))
            .await
            .unwrap();
    }
    writer.flush().await.unwrap();
    writer.shutdown().unwrap();
    let first = dir.path().join("2026-12-04.jsonl");
    let text = fs::read_to_string(&first)
        .unwrap()
        .replace("\"tokens_in\":10,", "\"tokens_in\":1,");
    fs::write(&first, text).unwrap();
    assert!(matches!(
        open_ledger(dir.path(), day(1)),
        Err(UsageError::Chain(_) | UsageError::Corrupt(_))
    ));
}

// Q14 (b): a child's share of its parent's budget.

fn tokens(tokens_out: u64) -> Usage {
    Usage {
        tokens_out,
        ..Usage::default()
    }
}

fn uses(n: u64) -> Usage {
    Usage {
        uses: n,
        ..Usage::default()
    }
}

struct Family {
    parent: SessionId,
    child: SessionId,
    grant: CapabilityId,
    child_grant: CapabilityId,
}

impl Family {
    fn new() -> Self {
        Self {
            parent: SessionId::new(),
            child: SessionId::new(),
            grant: CapabilityId::new(),
            child_grant: CapabilityId::new(),
        }
    }

    fn session_part(&self, usage: Usage) -> Allocation {
        Allocation {
            child: self.child,
            from: AllocatedFrom::Session(self.parent),
            usage,
        }
    }

    fn grant_part(&self, usage: Usage) -> Allocation {
        Allocation {
            child: self.child,
            from: AllocatedFrom::Grant {
                parent: self.grant,
                child: self.child_grant,
            },
            usage,
        }
    }
}

async fn allocate(store: &UsageStore, parts: Vec<Allocation>, now: DateTime<Utc>) -> Vec<String> {
    store
        .allocate_if(parts, now, |_| true)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn an_allocation_holds_the_parent_budget_and_is_not_usage() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let f = Family::new();
    let ids = allocate(
        &store,
        vec![f.session_part(tokens(500)), f.grant_part(uses(3))],
        day(0),
    )
    .await;
    // The parent cannot spend what its child holds.
    assert_eq!(store.session(f.parent), tokens(500));
    assert_eq!(store.grant(f.grant), uses(3));
    // It is not usage: no day, origin or hourly total moves, and the child starts at zero.
    assert_eq!(store.day(day(0).date_naive()), DayTotals::default());
    assert_eq!(store.session(f.child), Usage::default());
    // The child spends on its own account.
    store
        .record(model_reservation(f.child, 120), day(0))
        .await
        .unwrap();
    assert_eq!(store.day(day(0).date_naive()).all, usage(1, 1000, 120));
    // The child closes: the parent keeps paying for what it used, the rest goes back.
    let spent = store.session(f.child);
    store
        .release(&ids[0], &spent, SettledBy::Released, day(0))
        .await
        .unwrap();
    store
        .release(&ids[1], &uses(1), SettledBy::Released, day(0))
        .await
        .unwrap();
    assert_eq!(store.session(f.parent), usage(1, 1000, 120));
    assert_eq!(store.grant(f.grant), uses(1));
    assert_eq!(store.day(day(0).date_naive()).all, usage(1, 1000, 120));
    assert_eq!(store.allocations(), vec![]);
    writer.flush().await.unwrap();
    writer.shutdown().unwrap();
    // Review minor (#178): the child used dimensions the parent does not
    // limit (requests, tokens_in), which the allocation does not hold;
    // that is not an overrun.
    let settles: Vec<Value> = lines(dir.path(), "2026-12-04.jsonl")
        .into_iter()
        .filter(|l| l["rec"]["type"] == "settle")
        .collect();
    assert_eq!(settles.len(), 2);
    assert!(
        settles
            .iter()
            .all(|l| l["rec"]["exceeded_reservation"] == false)
    );
    let s = start(dir.path(), day(0));
    assert_eq!(s.store.session(f.parent), usage(1, 1000, 120));
    assert_eq!(s.store.grant(f.grant), uses(1));
    assert_eq!(s.store.day(day(0).date_naive()).all, usage(1, 1000, 120));
    s.writer.shutdown().unwrap();
}

#[tokio::test]
async fn allocation_lines_are_golden() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let f = Family::new();
    let ids = allocate(
        &store,
        vec![f.session_part(tokens(500)), f.grant_part(uses(3))],
        day(0),
    )
    .await;
    store
        .release(&ids[1], &uses(1), SettledBy::Reconciled, day(0))
        .await
        .unwrap();
    writer.flush().await.unwrap();
    writer.shutdown().unwrap();
    let got = lines(dir.path(), "2026-12-04.jsonl");
    let full = |u: Usage| serde_json::to_value(u).unwrap();
    let rec = |i: usize| got[i]["rec"].clone();
    assert_eq!(
        rec(0),
        json!({"type":"allocate","id":ids[0],"allocation":{"child":f.child.to_string(),
               "from":{"session":f.parent.to_string()},"usage":full(tokens(500))}})
    );
    assert_eq!(
        rec(1),
        json!({"type":"allocate","id":ids[1],"allocation":{"child":f.child.to_string(),
               "from":{"grant":{"parent":serde_json::to_value(f.grant).unwrap(),
                                "child":serde_json::to_value(f.child_grant).unwrap()}},
               "usage":full(uses(3))}})
    );
    assert_eq!(
        rec(2),
        json!({"type":"settle","id":ids[1],"by":"reconciled","usage":full(uses(1)),
               "exceeded_reservation":false})
    );
    assert_eq!(got.len(), 3);
}

#[tokio::test]
async fn a_crash_leaves_allocations_held_for_the_start_reconciliation() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let f = Family::new();
    allocate(
        &store,
        vec![f.session_part(tokens(500)), f.grant_part(uses(3))],
        day(0),
    )
    .await;
    writer.shutdown().unwrap();
    let s = start(dir.path(), day(0));
    // Not an orphan reservation: recovery does not charge it at the held amount.
    assert_eq!(s.open, 0);
    assert_eq!(s.store.recover(day(0)).await.unwrap(), 0);
    assert_eq!(s.store.session(f.parent), tokens(500));
    let held = s.store.allocations();
    assert_eq!(held.len(), 2);
    assert!(held.iter().all(|(_, a)| a.child == f.child));
    // The child is gone and spent nothing: everything goes back.
    for (id, _) in &held {
        s.store
            .release(id, &Usage::default(), SettledBy::Reconciled, day(0))
            .await
            .unwrap();
    }
    assert_eq!(s.store.session(f.parent), Usage::default());
    assert_eq!(s.store.grant(f.grant), Usage::default());
    s.writer.flush().await.unwrap();
    s.writer.shutdown().unwrap();
    let s = start(dir.path(), day(0));
    assert_eq!(s.store.allocations(), vec![]);
    assert_eq!(s.store.session(f.parent), Usage::default());
    s.writer.shutdown().unwrap();
}

/// Two children cannot both take a share only one of them fits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn children_do_not_overdraw_the_parent_concurrently() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let parent = SessionId::new();
    let granted = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let store = store.clone();
        let granted = Arc::clone(&granted);
        tasks.push(tokio::spawn(async move {
            let part = Allocation {
                child: SessionId::new(),
                from: AllocatedFrom::Session(parent),
                usage: tokens(30),
            };
            let ids = store
                .allocate_if(vec![part], day(0), |view| {
                    view.session(parent).tokens_out + 30 <= 100
                })
                .await
                .unwrap();
            if ids.is_some() {
                granted.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(granted.load(Ordering::SeqCst), 3);
    assert_eq!(store.session(parent), tokens(90));
    writer.shutdown().unwrap();
}

#[tokio::test]
async fn allocations_that_cannot_be_written_are_all_withdrawn() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let f = Family::new();
    writer.faults().fail_write_in.store(1, Ordering::SeqCst);
    assert!(matches!(
        store
            .allocate_if(
                vec![f.session_part(tokens(500)), f.grant_part(uses(3))],
                day(0),
                |_| true
            )
            .await,
        Err(UsageError::Writer(_))
    ));
    assert_eq!(store.session(f.parent), Usage::default());
    assert_eq!(store.grant(f.grant), Usage::default());
    assert_eq!(store.allocations(), vec![]);
    let _ = writer.shutdown();
}

#[tokio::test]
async fn a_refused_check_holds_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let f = Family::new();
    let got = store
        .allocate_if(vec![f.session_part(tokens(500))], day(0), |_| false)
        .await
        .unwrap();
    assert!(got.is_none());
    assert_eq!(store.session(f.parent), Usage::default());
    writer.flush().await.unwrap();
    writer.shutdown().unwrap();
    assert_eq!(lines(dir.path(), "2026-12-04.jsonl"), Vec::<Value>::new());
}

#[tokio::test]
async fn an_open_allocation_is_carried_through_compaction() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let f = Family::new();
    let ids = allocate(&store, vec![f.session_part(tokens(500))], day(0)).await;
    store
        .record(model_reservation(f.child, 40), day(1))
        .await
        .unwrap();
    writer.flush().await.unwrap();
    assert_eq!(store.compact(day(3), 2, 400).unwrap().len(), 1);
    writer.shutdown().unwrap();
    let snapshot: Value =
        serde_json::from_slice(&fs::read(dir.path().join("aggregates.json")).unwrap()).unwrap();
    assert_eq!(snapshot["held"][&ids[0]]["usage"], json!(tokens(500)));
    let s = start(dir.path(), day(3));
    assert_eq!(s.store.allocations().len(), 1);
    assert_eq!(s.store.session(f.parent), tokens(500));
    s.store
        .release(&ids[0], &tokens(40), SettledBy::Released, day(3))
        .await
        .unwrap();
    assert_eq!(s.store.session(f.parent), tokens(40));
    // The day totals never saw the allocation.
    assert_eq!(
        s.store.between(day(0).date_naive(), day(3).date_naive()),
        usage(1, 1000, 40)
    );
    s.writer.shutdown().unwrap();
}

#[tokio::test]
async fn release_only_settles_a_held_allocation_once() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let f = Family::new();
    let ticket = store
        .reserve(model_reservation(f.parent, 10), day(0))
        .await
        .unwrap();
    // A reservation is settled by its ticket, never by `release`.
    assert!(matches!(
        store
            .release(ticket.id(), &Usage::default(), SettledBy::Released, day(0))
            .await,
        Err(UsageError::NotOpen(_))
    ));
    let ids = allocate(&store, vec![f.session_part(tokens(500))], day(0)).await;
    store
        .release(&ids[0], &tokens(7), SettledBy::Released, day(0))
        .await
        .unwrap();
    assert!(matches!(
        store
            .release(&ids[0], &Usage::default(), SettledBy::Released, day(0))
            .await,
        Err(UsageError::NotOpen(_))
    ));
    assert_eq!(store.session(f.parent), usage(1, 1000, 17));
    ticket
        .settle(usage(1, 1000, 10), SettledBy::Gateway, day(0))
        .await
        .unwrap();
    writer.shutdown().unwrap();
}

/// Re-review (#178): releasing more than an allocation holds in a
/// dimension it holds is flagged; the flag is not just always false.
#[tokio::test]
async fn releasing_past_a_held_dimension_is_flagged() {
    let dir = tempfile::tempdir().unwrap();
    let Started { store, writer, .. } = start(dir.path(), day(0));
    let f = Family::new();
    let ids = allocate(&store, vec![f.session_part(tokens(500))], day(0)).await;
    store
        .release(&ids[0], &tokens(600), SettledBy::Released, day(0))
        .await
        .unwrap();
    writer.flush().await.unwrap();
    writer.shutdown().unwrap();
    let settle = lines(dir.path(), "2026-12-04.jsonl")
        .into_iter()
        .find(|l| l["rec"]["type"] == "settle")
        .unwrap();
    assert_eq!(settle["rec"]["exceeded_reservation"], true);
}
