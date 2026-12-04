//! T03-9: the usage ledger: reserve before, settle after, never undercount.

use std::fs;
use std::path::Path;
use std::time::Duration;

use andromeda_core::{Principal, SessionId, Usage};
use andromeda_runtime::usage::LEDGER_LOG;
use andromeda_runtime::{
    LogId, Recovery, Reservation, SettledBy, Source, UsageError, UsageStore, Writer, WriterConfig,
    open_ledger,
};
use chrono::{DateTime, TimeDelta, Utc};

fn day(n: i64) -> DateTime<Utc> {
    "2026-12-04T10:00:00Z".parse::<DateTime<Utc>>().unwrap() + TimeDelta::days(n)
}

fn start(dir: &Path, now: DateTime<Utc>) -> (UsageStore, Writer, usize, Recovery) {
    let opened = open_ledger(dir, now).unwrap();
    let open = opened.open_reservations();
    let recovery = opened.recovery.clone();
    let (log, state) = opened.into_parts();
    let mut cfg = WriterConfig::new(dir.to_owned());
    cfg.probe_min_free_bytes = 0;
    cfg.max_delay = Duration::from_millis(1);
    let writer = Writer::start(cfg, vec![(LogId::new(LEDGER_LOG), log)]).unwrap();
    (
        UsageStore::new(writer.clone(), dir, state),
        writer,
        open,
        recovery,
    )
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

#[tokio::test]
async fn a_reservation_counts_until_its_settlement_replaces_it() {
    let dir = tempfile::tempdir().unwrap();
    let (store, writer, _, _) = start(dir.path(), day(0));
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
    assert_eq!(totals.by_source["model"], usage(1, 600, 120));
    writer.flush().await.unwrap();
    writer.shutdown();
    // A restart replays to the same totals.
    let (store, writer, open, recovery) = start(dir.path(), day(0));
    assert_eq!((open, recovery), (0, Recovery::Clean));
    assert_eq!(store.session(session), usage(1, 600, 120));
    writer.shutdown();
}

#[tokio::test]
async fn a_settlement_above_the_reservation_is_kept_and_flagged() {
    let dir = tempfile::tempdir().unwrap();
    let (store, writer, _, _) = start(dir.path(), day(0));
    let session = SessionId::default();
    let ticket = store
        .reserve(model_reservation(session, 100), day(0))
        .await
        .unwrap();
    ticket
        .settle(usage(1, 900, 300), SettledBy::Gateway, day(0))
        .await
        .unwrap();
    assert_eq!(store.session(session).tokens_out, 300);
    writer.flush().await.unwrap();
    writer.shutdown();
    let text = fs::read_to_string(dir.path().join("2026-12-04.jsonl")).unwrap();
    let settle: serde_json::Value = serde_json::from_str(text.lines().nth(1).unwrap()).unwrap();
    assert_eq!(settle["rec"]["exceeded_reservation"], true);
}

#[tokio::test]
async fn a_crash_before_settling_is_charged_at_the_reserved_amount() {
    let dir = tempfile::tempdir().unwrap();
    let (store, writer, _, _) = start(dir.path(), day(0));
    let session = SessionId::default();
    let ticket = store
        .reserve(model_reservation(session, 4096), day(0))
        .await
        .unwrap();
    // The process dies: the ticket is never settled and no runtime settles it.
    std::mem::forget(ticket);
    writer.shutdown();
    let (store, writer, open, _) = start(dir.path(), day(0));
    assert_eq!(open, 1);
    assert_eq!(
        store.session(session),
        usage(1, 1000, 4096),
        "never undercounted"
    );
    assert_eq!(store.recover(day(0)).await.unwrap(), 1);
    assert_eq!(store.session(session), usage(1, 1000, 4096));
    writer.shutdown();
    let text = fs::read_to_string(dir.path().join("2026-12-04.jsonl")).unwrap();
    assert!(text.lines().last().unwrap().contains("\"by\":\"recovery\""));
    let (_, writer, open, _) = start(dir.path(), day(0));
    assert_eq!(open, 0);
    writer.shutdown();
}

#[tokio::test]
async fn a_dropped_ticket_settles_at_the_reserved_amount() {
    let dir = tempfile::tempdir().unwrap();
    let (store, writer, _, _) = start(dir.path(), day(0));
    let session = SessionId::default();
    drop(
        store
            .reserve(model_reservation(session, 50), day(0))
            .await
            .unwrap(),
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    writer.flush().await.unwrap();
    writer.shutdown();
    let text = fs::read_to_string(dir.path().join("2026-12-04.jsonl")).unwrap();
    assert!(text.lines().last().unwrap().contains("\"by\":\"dropped\""));
    let (store, writer, open, _) = start(dir.path(), day(0));
    assert_eq!((open, store.session(session)), (0, usage(1, 1000, 50)));
    writer.shutdown();
}

#[tokio::test]
async fn days_get_their_own_chained_files_and_windows_add_up() {
    let dir = tempfile::tempdir().unwrap();
    let (store, writer, _, _) = start(dir.path(), day(0));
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
    assert_eq!(
        store
            .between(day(0).date_naive(), day(2).date_naive())
            .requests,
        3
    );
    writer.flush().await.unwrap();
    writer.shutdown();
    let files: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| {
            std::path::Path::new(n)
                .extension()
                .is_some_and(|e| e == "jsonl")
        })
        .collect();
    assert_eq!(files.len(), 3);
    let (store, writer, _, recovery) = start(dir.path(), day(2));
    assert_eq!(recovery, Recovery::Clean);
    assert_eq!(
        store.between(day(0).date_naive(), day(2).date_naive()),
        usage(3, 30, 30)
    );
    writer.shutdown();
}

#[tokio::test]
async fn compaction_folds_old_days_and_the_chain_still_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let (store, writer, _, _) = start(dir.path(), day(0));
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
    assert!(dir.path().join("aggregates.json").exists());
    assert_eq!(
        store
            .between(day(0).date_naive(), day(4).date_naive())
            .requests,
        5
    );
    writer.shutdown();
    // The oldest remaining file chains from the snapshot, and totals survive.
    let (store, writer, _, recovery) = start(dir.path(), day(4));
    assert_eq!(recovery, Recovery::Clean);
    assert_eq!(
        store
            .between(day(0).date_naive(), day(4).date_naive())
            .requests,
        5
    );
    // Day totals past the aggregate retention go too.
    store.compact(day(4), 2, 1).unwrap();
    writer.shutdown();
}

#[tokio::test]
async fn a_tampered_ledger_does_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let (store, writer, _, _) = start(dir.path(), day(0));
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
    writer.shutdown();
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
