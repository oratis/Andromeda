//! T03-4: the single writer: transactions, group commit, failure and recovery.
#![allow(clippy::needless_pass_by_value)] // JSON fixtures read better by value

use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;

use andromeda_runtime::chain::any_record;
use andromeda_runtime::{
    Append, AppendCtx, ChainStart, ChainedLog, Durability, LogId, Recovery, Txn, Writer,
    WriterConfig, WriterError,
};
use serde_json::{Value, json};

fn line(ctx: &AppendCtx<'_>, rec: Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec(
        &json!({"v":1,"seq":ctx.seq,"ts":"2026-12-04T00:00:00Z","prev":ctx.prev,"rec":rec}),
    )
    .map_err(|e| e.to_string())
}

fn note(log: &str, text: &str) -> Append {
    let text = text.to_owned();
    Append::new(LogId::new(log), move |ctx| {
        line(ctx, json!({"type":"note","text":text}))
    })
}

fn txn(appends: Vec<Append>, durability: Durability) -> Txn {
    Txn {
        appends,
        durability,
    }
}

fn config(dir: &Path) -> WriterConfig {
    let mut cfg = WriterConfig::new(dir.to_owned());
    cfg.probe_every = Duration::from_millis(20);
    cfg.probe_min_free_bytes = 0;
    cfg.enqueue_wait = Duration::from_millis(200);
    cfg
}

fn start(dir: &Path, names: &[&str], cfg: WriterConfig) -> Writer {
    let logs = names
        .iter()
        .map(|n| {
            let log = ChainedLog::create(
                &dir.join(format!("{n}.jsonl")),
                &ChainStart::genesis(),
                any_record,
            )
            .unwrap();
            (LogId::new(*n), log)
        })
        .collect();
    Writer::start(cfg, logs).unwrap()
}

fn reopen(dir: &Path, name: &str) -> (u64, Recovery) {
    let (log, recovery) = ChainedLog::open(
        &dir.join(format!("{name}.jsonl")),
        &ChainStart::genesis(),
        any_record,
    )
    .unwrap();
    (log.head().seq, recovery)
}

fn records(dir: &Path, name: &str) -> Vec<Value> {
    std::fs::read_to_string(dir.join(format!("{name}.jsonl")))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[tokio::test]
async fn sync_waits_for_the_disk_and_batched_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let w = start(dir.path(), &["audit"], config(dir.path()));
    let ack = w
        .write(txn(vec![note("audit", "one")], Durability::Sync))
        .await
        .unwrap();
    assert!(ack.durable);
    assert_eq!(
        (ack.assigned[0].seq, ack.assigned[0].log.0.as_str()),
        (1, "audit")
    );
    // Counted before the write: the group commit may sync the lone batched
    // record (after max_delay) before this task runs again.
    let before = w.stats().syncs.load(Ordering::SeqCst);
    let ack = w
        .write(txn(vec![note("audit", "two")], Durability::Batched))
        .await
        .unwrap();
    assert!(!ack.durable);
    assert_eq!(ack.assigned[0].seq, 2);
    // The group commit syncs it without another write, exactly once.
    for _ in 0..200 {
        if w.stats().syncs.load(Ordering::SeqCst) > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(w.stats().syncs.load(Ordering::SeqCst), before + 1);
    w.shutdown().unwrap();
    assert_eq!(reopen(dir.path(), "audit"), (2, Recovery::Clean));
}

#[tokio::test]
async fn later_records_of_a_transaction_see_the_earlier_ones() {
    let dir = tempfile::tempdir().unwrap();
    let w = start(dir.path(), &["audit", "session"], config(dir.path()));
    w.write(txn(vec![note("audit", "unrelated")], Durability::Batched))
        .await
        .unwrap();
    let ack = w
        .write(txn(
            vec![
                note("audit", "call.authorized"),
                Append::new(LogId::new("session"), |ctx| {
                    let audit_seq = ctx.earlier[0].seq;
                    line(ctx, json!({"type":"call","audit_seq":audit_seq}))
                }),
            ],
            Durability::Sync,
        ))
        .await
        .unwrap();
    assert_eq!(
        ack.assigned
            .iter()
            .map(|a| (a.log.0.as_str(), a.seq))
            .collect::<Vec<_>>(),
        [("audit", 2), ("session", 1)]
    );
    w.shutdown().unwrap();
    assert_eq!(records(dir.path(), "session")[0]["rec"]["audit_seq"], 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writers_get_one_global_order_per_log() {
    let dir = tempfile::tempdir().unwrap();
    let w = start(dir.path(), &["audit", "session"], config(dir.path()));
    let mut tasks = Vec::new();
    for t in 0..8 {
        let w = w.clone();
        tasks.push(tokio::spawn(async move {
            for i in 0..100 {
                let durability = if i % 10 == 0 {
                    Durability::Sync
                } else {
                    Durability::Batched
                };
                w.write(txn(
                    vec![
                        note("audit", &format!("{t}/{i}")),
                        Append::new(LogId::new("session"), |ctx| {
                            let audit_seq = ctx.earlier[0].seq;
                            line(ctx, json!({"type":"call","audit_seq":audit_seq}))
                        }),
                    ],
                    durability,
                ))
                .await
                .unwrap();
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    w.flush().await.unwrap();
    let heads = w.heads().await.unwrap();
    assert_eq!(heads[&LogId::new("audit")].seq, 800);
    w.shutdown().unwrap();
    assert_eq!(reopen(dir.path(), "audit"), (800, Recovery::Clean));
    assert_eq!(reopen(dir.path(), "session"), (800, Recovery::Clean));
    // Transactions are applied whole and in one order on every log.
    let seqs: Vec<u64> = records(dir.path(), "session")
        .iter()
        .map(|r| r["rec"]["audit_seq"].as_u64().unwrap())
        .collect();
    assert_eq!(seqs, (1..=800).collect::<Vec<_>>());
}

#[tokio::test]
async fn a_rejected_record_undoes_its_whole_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let w = start(dir.path(), &["audit", "session"], config(dir.path()));
    w.write(txn(vec![note("audit", "kept")], Durability::Sync))
        .await
        .unwrap();
    let err = w
        .write(txn(
            vec![
                note("audit", "undone"),
                Append::new(LogId::new("session"), |_| Err("cannot serialize".into())),
            ],
            Durability::Sync,
        ))
        .await
        .unwrap_err();
    assert_eq!(err, WriterError::Rejected("cannot serialize".into()));
    // A builder that breaks the chain is refused the same way.
    let err = w
        .write(txn(
            vec![
                note("audit", "undone too"),
                Append::new(LogId::new("session"), |_| Ok(b"{}".to_vec())),
            ],
            Durability::Batched,
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, WriterError::Rejected(_)));
    let err = w
        .write(txn(
            vec![note("audit", "x"), note("nowhere", "y")],
            Durability::Sync,
        ))
        .await
        .unwrap_err();
    assert_eq!(err, WriterError::UnknownLog(LogId::new("nowhere")));
    // Nothing of those reached the files, and the writer carries on.
    let ack = w
        .write(txn(vec![note("audit", "next")], Durability::Sync))
        .await
        .unwrap();
    assert_eq!(ack.assigned[0].seq, 2);
    assert_eq!(w.failure(), None);
    w.shutdown().unwrap();
    let texts: Vec<_> = records(dir.path(), "audit")
        .iter()
        .map(|r| r["rec"]["text"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(texts, ["kept", "next"]);
    assert_eq!(reopen(dir.path(), "session"), (0, Recovery::Clean));
}

#[tokio::test]
// The guard pauses the writer's own OS thread, not a task of this runtime.
#[allow(clippy::await_holding_lock)]
async fn one_sync_commits_a_whole_group() {
    let dir = tempfile::tempdir().unwrap();
    let w = start(dir.path(), &["audit"], config(dir.path()));
    let paused = w.faults().pause.lock().unwrap();
    let mut pending = Vec::new();
    for i in 0..40 {
        let w = w.clone();
        let durability = if i == 39 {
            Durability::Sync
        } else {
            Durability::Batched
        };
        pending.push(tokio::spawn(async move {
            w.write(txn(vec![note("audit", &i.to_string())], durability))
                .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(paused);
    for p in pending {
        p.await.unwrap().unwrap();
    }
    assert_eq!(w.stats().records.load(Ordering::SeqCst), 40);
    assert!(w.stats().syncs.load(Ordering::SeqCst) <= 2, "group commit");
    w.shutdown().unwrap();
}

#[tokio::test]
async fn a_failed_write_stops_all_writes_until_the_probe_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.probe_every = Duration::from_millis(30);
    cfg.probe_min_free_bytes = 1;
    let w = start(dir.path(), &["audit", "session"], cfg);
    w.write(txn(vec![note("audit", "before")], Durability::Sync))
        .await
        .unwrap();
    w.faults().disk_full.store(true, Ordering::SeqCst);
    w.faults().fail_write_in.store(2, Ordering::SeqCst);
    let err = w
        .write(txn(
            vec![note("audit", "a"), note("session", "b")],
            Durability::Batched,
        ))
        .await
        .unwrap_err();
    assert!(
        matches!(err, WriterError::Failed(ref r) if r.contains("injected partial write")),
        "{err:?}"
    );
    assert!(w.failure().is_some());
    // Refused at once while failed, and still refused while the disk is full.
    assert!(matches!(
        w.write(txn(vec![note("audit", "c")], Durability::Batched))
            .await,
        Err(WriterError::Failed(_))
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    w.flush().await.unwrap_err();
    assert!(w.failure().is_some());
    // Room again: the probe re-verifies every log and writes resume.
    w.faults().disk_full.store(false, Ordering::SeqCst);
    let mut recovered = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = w.flush().await;
        if w.failure().is_none() {
            recovered = true;
            break;
        }
    }
    assert!(recovered);
    let ack = w
        .write(txn(vec![note("audit", "after")], Durability::Sync))
        .await
        .unwrap();
    assert_eq!(
        ack.assigned[0].seq, 2,
        "the failed transaction left nothing behind"
    );
    w.shutdown().unwrap();
    assert_eq!(reopen(dir.path(), "audit"), (2, Recovery::Clean));
    assert_eq!(reopen(dir.path(), "session"), (0, Recovery::Clean));
}

#[tokio::test]
async fn a_failed_sync_fails_the_waiting_transactions() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.probe_min_free_bytes = u64::MAX;
    let w = start(dir.path(), &["audit"], cfg);
    w.faults().fail_sync.store(true, Ordering::SeqCst);
    let err = w
        .write(txn(vec![note("audit", "x")], Durability::Sync))
        .await
        .unwrap_err();
    assert!(
        matches!(err, WriterError::Failed(ref r) if r.contains("injected sync failure")),
        "{err:?}"
    );
    assert!(matches!(
        w.write(txn(vec![note("audit", "y")], Durability::Sync))
            .await,
        Err(WriterError::Failed(_))
    ));
    // Never recovered, so shutdown reports the failure.
    assert!(matches!(w.shutdown(), Err(WriterError::Failed(_))));
    // The failed transaction's record was cut right away, although reading
    // it back would have worked: bytes whose sync failed are not trusted.
    assert_eq!(reopen(dir.path(), "audit"), (0, Recovery::Clean));
}

#[tokio::test]
// The guard pauses the writer's own OS thread, not a task of this runtime.
#[allow(clippy::await_holding_lock)]
async fn a_full_queue_pushes_back_instead_of_growing() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.queue = 2;
    cfg.enqueue_wait = Duration::from_millis(50);
    let w = start(dir.path(), &["audit"], cfg);
    let paused = w.faults().pause.lock().unwrap();
    let mut pending = Vec::new();
    for i in 0..3 {
        let w = w.clone();
        pending.push(tokio::spawn(async move {
            w.write(txn(
                vec![note("audit", &i.to_string())],
                Durability::Batched,
            ))
            .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    let refused = w
        .write(txn(vec![note("audit", "late")], Durability::Batched))
        .await;
    assert_eq!(refused.unwrap_err(), WriterError::Backpressure);
    drop(paused);
    for p in pending {
        p.await.unwrap().unwrap();
    }
    w.shutdown().unwrap();
}

#[tokio::test]
async fn rotation_hands_over_to_a_continued_segment() {
    let dir = tempfile::tempdir().unwrap();
    let w = start(dir.path(), &["audit"], config(dir.path()));
    let last = w
        .write(txn(vec![note("audit", "one")], Durability::Batched))
        .await
        .unwrap();
    // A factory that fails keeps the old segment in use.
    let refused = w
        .replace_log(LogId::new("audit"), |_| {
            Err(andromeda_runtime::ChainError::Rejected {
                path: "x".into(),
                reason: "no".into(),
            })
        })
        .await;
    assert!(matches!(refused, Err(WriterError::Rejected(_))));
    let path = dir.path().join("audit-2.jsonl");
    let hash = last.assigned[0].hash.clone();
    let old = w
        .replace_log(LogId::new("audit"), move |head| {
            // The factory sees the head at the moment of rotation.
            assert_eq!((head.seq, &head.hash), (1, &hash));
            ChainedLog::create(
                &path,
                &ChainStart {
                    first_seq: head.seq + 1,
                    prev: head.hash.clone(),
                },
                any_record,
            )
        })
        .await
        .unwrap();
    assert_eq!(old.seq, 1);
    let ack = w
        .write(txn(vec![note("audit", "two")], Durability::Sync))
        .await
        .unwrap();
    assert_eq!(ack.assigned[0].seq, 2);
    assert_eq!(w.remove_log(LogId::new("audit")).await.unwrap().seq, 2);
    assert_eq!(
        w.write(txn(vec![note("audit", "gone")], Durability::Sync))
            .await
            .unwrap_err(),
        WriterError::UnknownLog(LogId::new("audit"))
    );
    let again = ChainedLog::create(
        &dir.path().join("x.jsonl"),
        &ChainStart::genesis(),
        any_record,
    )
    .unwrap();
    w.add_log(LogId::new("x"), again).await.unwrap();
    let dup = ChainedLog::create(
        &dir.path().join("y.jsonl"),
        &ChainStart::genesis(),
        any_record,
    )
    .unwrap();
    assert!(matches!(
        w.add_log(LogId::new("x"), dup).await,
        Err(WriterError::Rejected(_))
    ));
    w.shutdown().unwrap();
    assert_eq!(reopen(dir.path(), "audit"), (1, Recovery::Clean));
}

#[tokio::test]
async fn shutdown_syncs_what_was_written_and_stops_other_handles() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.max_delay = Duration::from_secs(3600);
    let w = start(dir.path(), &["audit"], cfg);
    let other = w.clone();
    w.write(txn(vec![note("audit", "batched")], Durability::Batched))
        .await
        .unwrap();
    assert_eq!(w.stats().syncs.load(Ordering::SeqCst), 0);
    w.shutdown().unwrap();
    assert_eq!(other.stats().syncs.load(Ordering::SeqCst), 1);
    assert_eq!(
        other
            .write(txn(vec![note("audit", "late")], Durability::Sync))
            .await
            .unwrap_err(),
        WriterError::Stopped
    );
    assert_eq!(reopen(dir.path(), "audit"), (1, Recovery::Clean));
}

async fn wait_for_recovery(w: &Writer) {
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let _ = w.flush().await;
        if w.failure().is_none() {
            return;
        }
    }
    panic!("the writer did not recover: {:?}", w.failure());
}

fn texts(dir: &Path, name: &str) -> Vec<String> {
    records(dir, name)
        .iter()
        .map(|r| r["rec"]["text"].as_str().unwrap().to_owned())
        .collect()
}

/// A real I/O error on the second record of a one-log transaction poisons
/// the log; the first record must not survive (all or nothing).
#[tokio::test]
async fn a_failed_write_inside_one_log_leaves_none_of_the_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let w = start(dir.path(), &["audit"], config(dir.path()));
    w.write(txn(vec![note("audit", "kept")], Durability::Sync))
        .await
        .unwrap();
    w.faults().fail_write_in.store(2, Ordering::SeqCst);
    let err = w
        .write(txn(
            vec![note("audit", "a1"), note("audit", "a2")],
            Durability::Batched,
        ))
        .await
        .unwrap_err();
    assert!(
        matches!(err, WriterError::Failed(ref r) if r.contains("injected partial write")),
        "{err:?}"
    );
    // Cut on disk at once, before any probe.
    assert_eq!(texts(dir.path(), "audit"), ["kept"]);
    wait_for_recovery(&w).await;
    let ack = w
        .write(txn(vec![note("audit", "after")], Durability::Sync))
        .await
        .unwrap();
    assert_eq!(ack.assigned[0].seq, 2);
    w.shutdown().unwrap();
    assert_eq!(texts(dir.path(), "audit"), ["kept", "after"]);
    assert_eq!(reopen(dir.path(), "audit"), (2, Recovery::Clean));
}

/// After a failed sync only records that were synced are trusted: the
/// acknowledged `Batched` record written after the last sync is rolled back
/// with the failed `Sync` one, and the epoch tells caches to drop it.
#[tokio::test]
async fn recovery_after_a_failed_sync_keeps_only_synced_records() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.max_delay = Duration::from_secs(3600);
    let w = start(dir.path(), &["audit"], cfg);
    w.write(txn(vec![note("audit", "synced")], Durability::Sync))
        .await
        .unwrap();
    let batched = w
        .write(txn(vec![note("audit", "batched")], Durability::Batched))
        .await
        .unwrap();
    assert!(!batched.durable);
    assert_eq!(w.epoch(), 0);
    w.faults().fail_sync.store(true, Ordering::SeqCst);
    let err = w
        .write(txn(vec![note("audit", "failed")], Durability::Sync))
        .await
        .unwrap_err();
    assert!(
        matches!(err, WriterError::Failed(ref r) if r.contains("injected sync failure")),
        "{err:?}"
    );
    assert_eq!(w.epoch(), 1);
    assert_eq!(texts(dir.path(), "audit"), ["synced"]);
    wait_for_recovery(&w).await;
    let ack = w
        .write(txn(vec![note("audit", "after")], Durability::Sync))
        .await
        .unwrap();
    assert_eq!(ack.assigned[0].seq, 2);
    w.shutdown().unwrap();
    assert_eq!(texts(dir.path(), "audit"), ["synced", "after"]);
}

/// A failed `Sync` transaction across two logs is cut on both, and a
/// healthy log keeps (and syncs at once) what was acknowledged on it.
#[tokio::test]
// The guard pauses the writer's own OS thread, not a task of this runtime.
#[allow(clippy::await_holding_lock)]
async fn a_failure_cuts_every_log_of_the_failed_transaction() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.max_delay = Duration::from_secs(3600);
    cfg.probe_min_free_bytes = u64::MAX;
    let w = start(dir.path(), &["audit", "ledger", "session"], cfg);
    // One batch: the audit log is synced first and its sync fails.
    w.faults().fail_sync.store(true, Ordering::SeqCst);
    let paused = w.faults().pause.lock().unwrap();
    let failing = {
        let w = w.clone();
        tokio::spawn(async move {
            w.write(txn(
                vec![note("audit", "x"), note("session", "y")],
                Durability::Sync,
            ))
            .await
        })
    };
    tokio::time::sleep(Duration::from_millis(10)).await;
    let acknowledged = {
        let w = w.clone();
        tokio::spawn(async move {
            w.write(txn(
                vec![note("ledger", "acknowledged")],
                Durability::Batched,
            ))
            .await
        })
    };
    tokio::time::sleep(Duration::from_millis(10)).await;
    let syncs = w.stats().syncs.load(Ordering::SeqCst);
    drop(paused);
    assert!(!acknowledged.await.unwrap().unwrap().durable);
    assert!(matches!(
        failing.await.unwrap(),
        Err(WriterError::Failed(_))
    ));
    assert_eq!(texts(dir.path(), "audit"), Vec::<String>::new());
    assert_eq!(texts(dir.path(), "session"), Vec::<String>::new());
    assert_eq!(texts(dir.path(), "ledger"), ["acknowledged"]);
    // The failed audit sync, then the ledger synced by the failure itself
    // rather than after max_delay.
    assert_eq!(w.stats().syncs.load(Ordering::SeqCst), syncs + 2);
    assert!(w.shutdown().is_err());
}

#[tokio::test]
// The guard pauses the writer's own OS thread, not a task of this runtime.
#[allow(clippy::await_holding_lock)]
async fn commands_queued_before_a_failure_fail_too() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.max_records = 1;
    cfg.probe_every = Duration::from_secs(3600);
    let w = start(dir.path(), &["audit"], cfg);
    w.faults().fail_write_in.store(1, Ordering::SeqCst);
    let paused = w.faults().pause.lock().unwrap();
    let mut pending = Vec::new();
    for text in ["fails", "queued 1", "queued 2"] {
        let w = w.clone();
        pending.push(tokio::spawn(async move {
            w.write(txn(vec![note("audit", text)], Durability::Batched))
                .await
        }));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(paused);
    for p in pending {
        assert!(matches!(p.await.unwrap(), Err(WriterError::Failed(_))));
    }
    assert!(w.shutdown().is_err());
    assert_eq!(texts(dir.path(), "audit"), Vec::<String>::new());
}

fn picky(line: &[u8]) -> bool {
    assert!(
        !String::from_utf8_lossy(line).contains("boom"),
        "the owner's check panicked"
    );
    true
}

#[tokio::test]
async fn panics_in_builders_checks_and_factories_are_rejections() {
    let dir = tempfile::tempdir().unwrap();
    let audit = ChainedLog::create(
        &dir.path().join("audit.jsonl"),
        &ChainStart::genesis(),
        picky,
    )
    .unwrap();
    let w = Writer::start(config(dir.path()), vec![(LogId::new("audit"), audit)]).unwrap();
    w.write(txn(vec![note("audit", "kept")], Durability::Sync))
        .await
        .unwrap();
    let err = w
        .write(txn(
            vec![
                note("audit", "undone"),
                Append::new(LogId::new("audit"), |_| panic!("builder bug")),
            ],
            Durability::Sync,
        ))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        WriterError::Rejected("the record builder panicked".into())
    );
    let err = w
        .write(txn(
            vec![note("audit", "undone"), note("audit", "boom")],
            Durability::Sync,
        ))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        WriterError::Rejected("the record check panicked".into())
    );
    let err = w
        .replace_log(LogId::new("audit"), |_| panic!("factory bug"))
        .await
        .unwrap_err();
    assert_eq!(
        err,
        WriterError::Rejected("the log factory panicked".into())
    );
    assert_eq!(w.failure(), None);
    let ack = w
        .write(txn(vec![note("audit", "next")], Durability::Sync))
        .await
        .unwrap();
    assert_eq!(ack.assigned[0].seq, 2);
    w.shutdown().unwrap();
    assert_eq!(texts(dir.path(), "audit"), ["kept", "next"]);
}

#[tokio::test]
async fn a_panicking_writer_thread_reports_failure() {
    let dir = tempfile::tempdir().unwrap();
    let w = start(dir.path(), &["audit"], config(dir.path()));
    w.faults().panic.store(true, Ordering::SeqCst);
    let err = w
        .write(txn(vec![note("audit", "x")], Durability::Sync))
        .await
        .unwrap_err();
    assert_eq!(err, WriterError::Stopped);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        w.failure().as_deref(),
        Some("the storage writer thread panicked")
    );
    assert_eq!(w.epoch(), 1);
    assert!(matches!(
        w.write(txn(vec![note("audit", "y")], Durability::Sync))
            .await,
        Err(WriterError::Failed(_))
    ));
}

#[tokio::test]
// The guard pauses the writer's own OS thread, not a task of this runtime.
#[allow(clippy::await_holding_lock)]
async fn batches_and_syncs_count_real_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.max_delay = Duration::from_secs(3600);
    cfg.max_records = 1000;
    cfg.max_batch_bytes = 2048;
    let w = start(dir.path(), &["audit"], cfg);
    let big = "x".repeat(900);
    let paused = w.faults().pause.lock().unwrap();
    let mut pending = Vec::new();
    for _ in 0..8 {
        let w = w.clone();
        let big = big.clone();
        pending.push(tokio::spawn(async move {
            w.write(txn(vec![note("audit", &big)], Durability::Batched))
                .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    let batches = w.stats().batches.load(Ordering::SeqCst);
    drop(paused);
    for p in pending {
        p.await.unwrap().unwrap();
    }
    // About 1 KiB per record: three per 2 KiB batch, and the unsynced bytes
    // force syncs although no record waited max_delay.
    assert!(w.stats().batches.load(Ordering::SeqCst) >= batches + 3);
    assert!(w.stats().syncs.load(Ordering::SeqCst) >= 2);
    // A transaction may not carry more than max_txn_appends records.
    let too_many = (0..257).map(|i| note("audit", &i.to_string())).collect();
    assert!(matches!(
        w.write(txn(too_many, Durability::Batched)).await,
        Err(WriterError::Rejected(_))
    ));
    w.shutdown().unwrap();
}

#[test]
fn a_log_given_twice_is_refused_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let make = |name: &str| {
        ChainedLog::create(&dir.path().join(name), &ChainStart::genesis(), any_record).unwrap()
    };
    let logs = vec![
        (LogId::new("audit"), make("a.jsonl")),
        (LogId::new("audit"), make("b.jsonl")),
    ];
    assert!(Writer::start(config(dir.path()), logs).is_err());
}

/// T03-12: a record that follows an audit record in its transaction never
/// outlives it. The audit log's sync fails, so it goes back to its last
/// sync; the session record acknowledged after the lost audit record goes
/// with it (kept, it would name a sequence number the next audit record
/// reuses). A ledger record of a transaction without an audit record stays.
#[tokio::test]
async fn a_record_never_outlives_the_audit_record_it_follows() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.max_delay = Duration::from_secs(3600);
    cfg.probe_min_free_bytes = u64::MAX;
    let w = start(dir.path(), &["audit", "ledger", "session"], cfg);
    w.write(txn(
        vec![note("audit", "kept"), note("session", "kept")],
        Durability::Sync,
    ))
    .await
    .unwrap();
    w.faults().fail_sync.store(true, Ordering::SeqCst);
    let ack = w
        .write(txn(
            vec![note("audit", "lost"), note("session", "follows it")],
            Durability::Batched,
        ))
        .await
        .unwrap();
    assert!(!ack.durable);
    w.write(txn(vec![note("ledger", "alone")], Durability::Batched))
        .await
        .unwrap();
    assert!(w.flush().await.is_err(), "the audit sync fails");
    assert_eq!(texts(dir.path(), "audit"), ["kept"]);
    assert_eq!(texts(dir.path(), "session"), ["kept"]);
    assert_eq!(texts(dir.path(), "ledger"), ["alone"]);
}

/// Review of #310: the other way an audit record is lost. A `Sync`
/// transaction still waiting for its sync fails with the batch (here
/// another write fails), so the healthy audit log is cut back to where it
/// began, and with it the audit record of a `Batched` transaction written
/// after it, already acknowledged: that transaction's session record goes
/// too (on another log, healthy and untouched by the failure).
#[tokio::test]
// The guard pauses the writer's own OS thread, not a task of this runtime.
#[allow(clippy::await_holding_lock)]
async fn a_waiting_transaction_cut_back_takes_a_batched_record_that_followed_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.max_delay = Duration::from_secs(3600);
    cfg.probe_min_free_bytes = u64::MAX;
    let w = start(dir.path(), &["audit", "ledger", "one", "two"], cfg);
    w.write(txn(
        vec![note("audit", "kept"), note("one", "kept")],
        Durability::Sync,
    ))
    .await
    .unwrap();
    // One batch: the waiting transaction (two writes), the batched one
    // (two writes), then the fifth write fails.
    w.faults().fail_write_in.store(5, Ordering::SeqCst);
    let paused = w.faults().pause.lock().unwrap();
    let mut pending = Vec::new();
    for (appends, durability) in [
        (
            vec![note("audit", "waits"), note("one", "waits")],
            Durability::Sync,
        ),
        (
            vec![note("audit", "batched"), note("two", "follows it")],
            Durability::Batched,
        ),
        (vec![note("ledger", "fails")], Durability::Batched),
    ] {
        let w = w.clone();
        pending.push(tokio::spawn(async move {
            w.write(txn(appends, durability)).await
        }));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(paused);
    let mut results = Vec::new();
    for p in pending {
        results.push(p.await.unwrap());
    }
    assert!(matches!(results[0], Err(WriterError::Failed(_))));
    assert!(!results[1].as_ref().unwrap().durable, "acknowledged");
    assert!(matches!(results[2], Err(WriterError::Failed(_))));
    assert_eq!(texts(dir.path(), "audit"), ["kept"]);
    assert_eq!(texts(dir.path(), "one"), ["kept"]);
    assert_eq!(
        texts(dir.path(), "two"),
        Vec::<String>::new(),
        "it followed a lost audit record"
    );
    assert_eq!(texts(dir.path(), "ledger"), Vec::<String>::new());
}

/// Review of #310: a second fault in the failure itself. Another log's
/// write fails; while the writer fails, the audit log's sync fails too,
/// so it goes back to its last sync and loses the audit record of an
/// acknowledged `Batched` transaction. Where the audit log really stops
/// decides what else goes: that transaction's session record goes too.
#[tokio::test]
async fn an_audit_record_lost_to_a_second_fault_takes_what_followed_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path());
    cfg.max_delay = Duration::from_secs(3600);
    cfg.probe_min_free_bytes = u64::MAX;
    let w = start(dir.path(), &["audit", "ledger", "session"], cfg);
    w.write(txn(
        vec![note("audit", "kept"), note("session", "kept")],
        Durability::Sync,
    ))
    .await
    .unwrap();
    let ack = w
        .write(txn(
            vec![note("audit", "lost"), note("session", "follows it")],
            Durability::Batched,
        ))
        .await
        .unwrap();
    assert!(!ack.durable);
    // The ledger's write fails; in the failure, the audit log's sync too.
    w.faults().fail_write_in.store(1, Ordering::SeqCst);
    w.faults().fail_sync.store(true, Ordering::SeqCst);
    assert!(matches!(
        w.write(txn(vec![note("ledger", "fails")], Durability::Batched))
            .await,
        Err(WriterError::Failed(_))
    ));
    assert!(!w.faults().fail_sync.load(Ordering::SeqCst), "it fired");
    assert_eq!(texts(dir.path(), "audit"), ["kept"]);
    assert_eq!(
        texts(dir.path(), "session"),
        ["kept"],
        "it followed a lost audit record"
    );
    assert_eq!(texts(dir.path(), "ledger"), Vec::<String>::new());
}
