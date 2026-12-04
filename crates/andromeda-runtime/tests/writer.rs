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
    let ack = w
        .write(txn(vec![note("audit", "two")], Durability::Batched))
        .await
        .unwrap();
    assert!(!ack.durable);
    assert_eq!(ack.assigned[0].seq, 2);
    // The group commit syncs a lone batched record within max_delay.
    let before = w.stats().syncs.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(w.stats().syncs.load(Ordering::SeqCst), before + 1);
    w.shutdown();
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
    w.shutdown();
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
    w.shutdown();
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
    w.shutdown();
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
    w.shutdown();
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
        matches!(err, WriterError::Failed(ref r) if r.contains("injected write failure")),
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
    w.shutdown();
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
    w.shutdown();
    // The written record is complete: no half line is ever left.
    assert_eq!(reopen(dir.path(), "audit"), (1, Recovery::Clean));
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
    w.shutdown();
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
    w.shutdown();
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
    w.shutdown();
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
