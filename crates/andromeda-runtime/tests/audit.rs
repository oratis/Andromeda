//! T03-5: audit segments, rotation, startup verification, quarantine,
//! retention anchors, full verification and queries.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use andromeda_core::audit::{GENESIS_HASH, previous_line_hash};
use andromeda_core::{AuditRecord, InstallLayout, Paths, Principal};
use andromeda_runtime::audit::{
    ANCHORS, AUDIT_LOG, Anchor, AuditEvent, AuditLog, AuditQuery, AuditSettings, ChainStatus,
    EVENT_KINDS, HeadFile, Marker, OnBrokenChain, PrunedAnchor, QUARANTINE, list_segments,
    mark_verified, open_audit, verify_all,
};
use andromeda_runtime::{AuditError, Durability, LogId, Recovery, Writer, WriterConfig};
use chrono::{DateTime, TimeDelta, Utc};

const CONVENTIONS: &str = include_str!("../../../docs/v0.2/dev/00-conventions.md");

fn now() -> DateTime<Utc> {
    "2026-12-04T00:00:00Z".parse().unwrap()
}

fn settings() -> AuditSettings {
    AuditSettings::default()
}

fn small() -> AuditSettings {
    AuditSettings {
        segment_max_bytes: 1500,
        ..settings()
    }
}

struct Opened {
    active_first_seq: u64,
    status: ChainStatus,
}

fn start_at(dir: &Path, settings: &AuditSettings, at: DateTime<Utc>) -> (AuditLog, Writer, Opened) {
    let opened = open_audit(dir, settings, at).unwrap();
    let info = Opened {
        active_first_seq: opened.active_first_seq,
        status: opened.status,
    };
    let mut cfg = WriterConfig::new(dir.to_owned());
    cfg.probe_min_free_bytes = 0;
    let writer = Writer::start(cfg, vec![(LogId::new(AUDIT_LOG), opened.log)]).unwrap();
    let audit = AuditLog::new(
        writer.clone(),
        dir,
        settings.clone(),
        info.active_first_seq,
        opened.active_opened_at,
    );
    (audit, writer, info)
}

fn start(dir: &Path, settings: &AuditSettings) -> (AuditLog, Writer, Opened) {
    start_at(dir, settings, now())
}

fn event(kind: &'static str, n: usize) -> AuditEvent {
    let mut e = AuditEvent::new(kind, Principal::Kernel, format!("event {n}"));
    e.data = serde_json::json!({"n": n, "pad": "x".repeat(60)});
    e
}

async fn fill(audit: &AuditLog, n: usize) {
    for i in 0..n {
        audit
            .append(event("service.started", i), Durability::Batched, now())
            .await
            .unwrap();
    }
}

/// A closed audit directory with `n` records over several segments.
async fn written(dir: &Path, settings: &AuditSettings, n: usize) {
    let (audit, writer, _) = start(dir, settings);
    fill(&audit, n).await;
    audit.settle().await.unwrap();
    writer.shutdown().unwrap();
}

fn all_records_in(path: &Path) -> Vec<AuditRecord> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<AuditRecord>(l).unwrap())
        .collect()
}

fn all_records(dir: &Path) -> Vec<AuditRecord> {
    list_segments(dir)
        .unwrap()
        .iter()
        .flat_map(|(_, p)| all_records_in(p))
        .collect()
}

fn anchors(dir: &Path) -> Vec<Anchor> {
    fs::read_to_string(dir.join(ANCHORS))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// Every file under `dir` with its bytes.
fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn visit(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit(root, &path, out);
            } else {
                let rel = path.strip_prefix(root).unwrap().display().to_string();
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    visit(dir, dir, &mut out);
    out
}

fn refused(dir: &Path, settings: &AuditSettings) -> u64 {
    let before = snapshot(dir);
    let first_bad = match open_audit(dir, settings, now()) {
        Err(AuditError::ChainBroken { first_bad_seq, .. }) => first_bad_seq,
        other => panic!("{other:?}"),
    };
    assert_eq!(snapshot(dir), before, "refusing changes nothing");
    first_bad
}

fn tamper(path: &Path, line: usize) {
    let text = fs::read_to_string(path).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    lines[line] = lines[line].replace("event", "EVENT");
    fs::write(path, lines.join("\n") + "\n").unwrap();
}

#[test]
fn the_event_registry_matches_the_conventions() {
    let section = CONVENTIONS
        .split("事件名注册表")
        .nth(1)
        .unwrap()
        .split("## 8.")
        .next()
        .unwrap();
    let documented: BTreeSet<String> = section
        .lines()
        .filter(|l| l.starts_with("| `"))
        .flat_map(|l| {
            l.split('|')
                .nth(1)
                .unwrap()
                .split('、')
                .map(|c| c.trim().trim_matches('`').to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    let registered: BTreeSet<String> = EVENT_KINDS.iter().map(|k| (*k).to_owned()).collect();
    assert_eq!(registered, documented);
}

#[test]
fn file_names_follow_the_shared_paths() {
    let paths = Paths::for_layout(&InstallLayout::LinuxFhs).unwrap();
    assert_eq!(paths.audit_anchors(), paths.audit_dir().join(ANCHORS));
    assert_eq!(paths.audit_quarantine(), paths.audit_dir().join(QUARANTINE));
}

/// 00 §8 and T03 §6: the on-disk formats are fixed.
#[test]
fn head_and_anchor_formats_are_golden() {
    let head = HeadFile {
        seq: 5,
        hash: "ab".repeat(32),
        segment: 1,
        offset: 1234,
    };
    assert_eq!(
        serde_json::to_string(&head).unwrap(),
        format!(
            r#"{{"seq":5,"hash":"{}","segment":1,"offset":1234}}"#,
            "ab".repeat(32)
        )
    );
    let lines = [
        (
            Anchor::Pruned(PrunedAnchor {
                pruned_through_seq: 10,
                last_hash: "cd".into(),
                ts: now(),
            }),
            r#"{"pruned_through_seq":10,"last_hash":"cd","ts":"2026-12-04T00:00:00Z"}"#,
        ),
        (
            Anchor::Marker(Marker::Quarantined {
                first_bad_seq: 12,
                after_seq: 10,
                after_hash: "cd".into(),
                resume_seq: 31,
                dir: "quarantine/20261204T000000.000Z".into(),
                segments: vec!["00000000000000000011.jsonl".into()],
                ts: now(),
            }),
            r#"{"type":"quarantined","first_bad_seq":12,"after_seq":10,"after_hash":"cd","resume_seq":31,"dir":"quarantine/20261204T000000.000Z","segments":["00000000000000000011.jsonl"],"ts":"2026-12-04T00:00:00Z"}"#,
        ),
        (
            Anchor::Marker(Marker::Verified {
                through_seq: 40,
                ts: now(),
            }),
            r#"{"type":"verified","through_seq":40,"ts":"2026-12-04T00:00:00Z"}"#,
        ),
    ];
    for (anchor, line) in lines {
        assert_eq!(serde_json::to_string(&anchor).unwrap(), line);
        assert_eq!(serde_json::from_str::<Anchor>(line).unwrap(), anchor);
    }
    // Unknown fields are refused in every form.
    assert!(
        serde_json::from_str::<Anchor>(
            r#"{"pruned_through_seq":10,"last_hash":"cd","ts":"2026-12-04T00:00:00Z","x":1}"#
        )
        .is_err()
    );
}

#[tokio::test]
async fn events_chain_across_rotated_segments_and_reopen_clean() {
    let dir = tempfile::tempdir().unwrap();
    let s = small();
    let (audit, writer, opened) = start(dir.path(), &s);
    assert_eq!(
        (opened.active_first_seq, opened.status),
        (1, ChainStatus::Intact)
    );
    let unknown = AuditEvent::new("made.up", Principal::Kernel, "x");
    assert!(matches!(
        audit.append(unknown, Durability::Sync, now()).await,
        Err(AuditError::UnknownKind(_))
    ));
    fill(&audit, 40).await;
    audit.settle().await.unwrap();
    writer.shutdown().unwrap();
    let segments = list_segments(dir.path()).unwrap();
    assert!(segments.len() > 3, "{segments:?}");
    let records = all_records(dir.path());
    assert_eq!(
        records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        (1..=40).collect::<Vec<_>>()
    );
    for (first, path) in &segments {
        if fs::metadata(path).unwrap().len() == 0 {
            continue; // the fresh active segment after the last rotation
        }
        assert_eq!(
            all_records_in(path)[0].seq,
            *first,
            "segments are named by their first seq"
        );
    }
    let head: HeadFile =
        serde_json::from_slice(&fs::read(dir.path().join("head.json")).unwrap()).unwrap();
    assert_eq!(head.seq, 40);
    let reopened = open_audit(dir.path(), &s, now()).unwrap();
    assert_eq!(
        (reopened.recovery, reopened.status),
        (Recovery::Clean, ChainStatus::Intact)
    );
    assert!(reopened.resumed_from_head);
    assert_eq!(reopened.log.head().seq, 40);
    let report = verify_all(dir.path()).unwrap();
    assert_eq!(
        (report.first_seq, report.last_seq, report.bridges),
        (1, 40, 0)
    );
    assert_eq!(report.segments, segments.len());
}

/// A rotation whose new segment could not be made (the directory not
/// synced) is made by a later append: the file of the failed one is not in
/// its way. Until then records go to the old segment.
#[cfg(unix)]
#[tokio::test]
async fn a_rotation_that_failed_is_made_by_a_later_append() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let audit_dir = dir.path().join("audit");
    fs::create_dir(&audit_dir).unwrap();
    let mode = |m: u32| fs::set_permissions(&audit_dir, fs::Permissions::from_mode(m)).unwrap();
    let (audit, writer, _) = start(&audit_dir, &small());
    fill(&audit, 1).await;
    mode(0o300);
    fill(&audit, 11).await;
    mode(0o700);
    assert_eq!(list_segments(&audit_dir).unwrap().len(), 1);
    fill(&audit, 1).await;
    let segments = list_segments(&audit_dir).unwrap();
    assert_eq!(
        segments.iter().map(|(first, _)| *first).collect::<Vec<_>>(),
        [1, 14]
    );
    fill(&audit, 1).await;
    audit.settle().await.unwrap();
    writer.shutdown().unwrap();
    assert_eq!(verify_all(&audit_dir).unwrap().last_seq, 14);
}

/// Retention reads and verifies whole segments (64 MiB each): never on an
/// async thread. The oldest segment here is a named pipe, which opens only
/// once its other end does; the only async thread is free to open it.
#[cfg(unix)]
#[tokio::test]
async fn retention_leaves_the_async_threads_free() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let s = small();
    written(dir.path(), &s, 12).await;
    let (audit, writer, _) = start(dir.path(), &s);
    let (_, oldest) = list_segments(dir.path()).unwrap().remove(0);
    fs::remove_file(&oldest).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&oldest).status();
    assert!(made.unwrap().success());

    // Without a free async thread nobody opens the other end: end the wait
    // after a while, so the test fails instead of hanging.
    let opened = Arc::new(AtomicBool::new(false));
    let (seen, pipe) = (Arc::clone(&opened), oldest.clone());
    let watch = std::thread::spawn(move || {
        for _ in 0..1000 {
            if seen.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let _ = fs::OpenOptions::new().read(true).write(true).open(pipe);
    });
    let (pruned, ()) = tokio::join!(audit.prune(now()), async {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if !watch.is_finished() {
            opened.store(true, Ordering::SeqCst);
            drop(fs::OpenOptions::new().write(true).open(&oldest).unwrap());
        }
    });
    assert!(
        opened.load(Ordering::SeqCst),
        "nothing else ran while retention read"
    );
    // A pipe is no segment.
    assert!(matches!(pruned, Err(AuditError::Io { .. })), "{pruned:?}");
    watch.join().unwrap();
    writer.shutdown().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_appends_rotate_once_per_crossing() {
    let dir = tempfile::tempdir().unwrap();
    let s = small();
    let (audit, writer, _) = start(dir.path(), &s);
    let mut tasks = Vec::new();
    for t in 0..8 {
        let audit = audit.clone();
        tasks.push(tokio::spawn(async move {
            for i in 0..25 {
                audit
                    .append(
                        event("service.started", t * 100 + i),
                        Durability::Batched,
                        now(),
                    )
                    .await
                    .unwrap();
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    audit.settle().await.unwrap();
    writer.shutdown().unwrap();
    assert_eq!(verify_all(dir.path()).unwrap().last_seq, 200);
    let opened = open_audit(dir.path(), &s, now()).unwrap();
    assert_eq!(
        (opened.status, opened.log.head().seq),
        (ChainStatus::Intact, 200)
    );
}

/// T03-18: concurrent `Sync` appends share the writer's `fdatasync`, and an
/// append that crosses no threshold asks the writer nothing. The writer is
/// held while 16 submitters each append, so all 16 queue: one batch, one
/// sync. Each append then returns without the rotation lock or a `heads()`
/// round trip (`Stats::heads` stays 0); before, every append asked for the
/// heads under the lock, and the next append of each submitter waited its
/// turn behind them (one record per sync under load). Deterministic: it does
/// not depend on how fast the volume syncs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
// The guard pauses the writer's own OS thread, not a task of this runtime.
#[allow(clippy::await_holding_lock)]
async fn concurrent_sync_appends_share_fsyncs() {
    use std::sync::atomic::Ordering::SeqCst;
    let dir = tempfile::tempdir().unwrap();
    let (audit, writer, _) = start(dir.path(), &settings());
    let stats = writer.stats();
    let before = |s: &andromeda_runtime::writer::Stats| {
        (
            s.records.load(SeqCst),
            s.syncs.load(SeqCst),
            s.heads.load(SeqCst),
        )
    };
    let (records0, syncs0, heads0) = before(stats);
    let paused = writer.faults().pause.lock().unwrap();
    let mut tasks = Vec::new();
    for t in 0..16 {
        let audit = audit.clone();
        tasks.push(tokio::spawn(async move {
            audit
                .append(event("service.started", t), Durability::Sync, now())
                .await
                .unwrap()
        }));
    }
    // Every submission queued behind the held writer.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    drop(paused);
    for task in tasks {
        task.await.unwrap();
    }
    let (records, syncs, heads) = before(stats);
    assert_eq!(records - records0, 16);
    assert_eq!(syncs - syncs0, 1, "one sync for the 16");
    assert_eq!(
        heads - heads0,
        0,
        "no append crossed a threshold, none asked the writer"
    );
    audit.settle().await.unwrap();
    writer.shutdown().unwrap();
    assert_eq!(verify_all(dir.path()).unwrap().last_seq, 16);
}

#[tokio::test]
async fn age_rotation_counts_from_the_first_record_not_the_start() {
    let dir = tempfile::tempdir().unwrap();
    written(dir.path(), &settings(), 3).await;
    let later = now() + TimeDelta::days(2);
    let (audit, writer, opened) = start_at(dir.path(), &settings(), later);
    assert_eq!(opened.active_first_seq, 1);
    audit
        .append(event("service.started", 9), Durability::Sync, later)
        .await
        .unwrap();
    writer.shutdown().unwrap();
    // The segment opened two days ago rotated although the daemon just started.
    assert_eq!(list_segments(dir.path()).unwrap().len(), 2);
}

#[tokio::test]
async fn a_stale_head_file_falls_back_to_a_full_walk() {
    let dir = tempfile::tempdir().unwrap();
    written(dir.path(), &settings(), 5).await;
    let head = dir.path().join("head.json");
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&head).unwrap()).unwrap();
    value["hash"] = serde_json::json!("f".repeat(64));
    fs::write(&head, value.to_string()).unwrap();
    let reopened = open_audit(dir.path(), &settings(), now()).unwrap();
    assert!(!reopened.resumed_from_head);
    assert_eq!(
        (reopened.log.head().seq, reopened.status),
        (5, ChainStatus::Intact)
    );
}

#[tokio::test]
async fn a_torn_tail_is_repaired_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let (audit, writer, _) = start(dir.path(), &settings());
    fill(&audit, 3).await;
    writer.flush().await.unwrap();
    writer.shutdown().unwrap();
    let (_, active) = list_segments(dir.path()).unwrap().pop().unwrap();
    let mut bytes = fs::read(&active).unwrap();
    bytes.extend_from_slice(b"{\"v\":1,\"seq\":4,\"ts\":\"2026");
    fs::write(&active, bytes).unwrap();
    let reopened = open_audit(dir.path(), &settings(), now()).unwrap();
    assert!(matches!(reopened.recovery, Recovery::TornTail { .. }));
    assert_eq!(reopened.log.head().seq, 3);
}

#[tokio::test]
async fn a_broken_chain_refuses_to_start_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let (audit, writer, _) = start(dir.path(), &settings());
    fill(&audit, 5).await;
    writer.flush().await.unwrap();
    writer.shutdown().unwrap();
    let (_, active) = list_segments(dir.path()).unwrap().pop().unwrap();
    tamper(&active, 1);
    assert_eq!(refused(dir.path(), &settings()), 3);
}

/// Adversarial changes to sealed segments are refused at start, and
/// refusing changes nothing.
#[tokio::test]
async fn tampered_segments_are_refused_at_start() {
    for case in [
        "sealed boundary",
        "truncated middle",
        "swapped",
        "active deleted",
        "non-utf8",
        "missing middle",
    ] {
        let dir = tempfile::tempdir().unwrap();
        written(dir.path(), &small(), 30).await;
        let segments = list_segments(dir.path()).unwrap();
        match case {
            "sealed boundary" => {
                let last = all_records_in(&segments[1].1).len() - 1;
                tamper(&segments[1].1, last);
            }
            "truncated middle" => {
                let text = fs::read_to_string(&segments[1].1).unwrap();
                let kept: Vec<&str> = text.lines().collect();
                fs::write(&segments[1].1, kept[..kept.len() - 1].join("\n") + "\n").unwrap();
            }
            "swapped" => {
                let tmp = dir.path().join("swap");
                fs::rename(&segments[1].1, &tmp).unwrap();
                fs::rename(&segments[2].1, &segments[1].1).unwrap();
                fs::rename(&tmp, &segments[2].1).unwrap();
            }
            "active deleted" => {
                fs::remove_file(&segments.last().unwrap().1).unwrap();
            }
            "non-utf8" => {
                let mut bytes = b"\xff\xfe not a record\n".to_vec();
                bytes.extend(fs::read(&segments[1].1).unwrap());
                fs::write(&segments[1].1, bytes).unwrap();
            }
            _ => fs::remove_file(&segments[1].1).unwrap(),
        }
        let before = snapshot(dir.path());
        assert!(
            matches!(
                open_audit(dir.path(), &small(), now()),
                Err(AuditError::ChainBroken { .. })
            ),
            "{case}"
        );
        assert_eq!(snapshot(dir.path()), before, "{case}");
    }
}

#[tokio::test]
async fn quarantine_moves_the_broken_segments_and_resumes_without_reusing_numbers() {
    let dir = tempfile::tempdir().unwrap();
    let s = AuditSettings {
        on_broken_chain: OnBrokenChain::Quarantine,
        ..small()
    };
    written(dir.path(), &s, 30).await;
    let segments = list_segments(dir.path()).unwrap();
    // Alter the last record of a sealed segment: the next segment no longer
    // continues it, and neither side of that boundary can be trusted.
    let (_, broken) = segments[2].clone();
    let last = fs::read_to_string(&broken).unwrap().lines().count() - 1;
    tamper(&broken, last);
    let trusted_end = all_records_in(&segments[1].1).last().unwrap().seq;
    let reopened = open_audit(dir.path(), &s, now()).unwrap();
    let ChainStatus::Quarantined {
        last_good_seq,
        moved,
        this_start: true,
        ..
    } = &reopened.status
    else {
        panic!("{:?}", reopened.status);
    };
    assert_eq!(*last_good_seq, trusted_end);
    assert_eq!(moved.len(), segments.len() - 2);
    assert!(moved.iter().all(|p| p.starts_with("quarantine/")));
    assert!(moved.iter().all(|p| dir.path().join(p).exists()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let q = dir.path().join(moved[0].rsplit_once('/').unwrap().0);
        assert_eq!(
            fs::metadata(&q).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    // Past every quarantined record and segment name (the empty active
    // segment after record 30 was named 31).
    assert_eq!(
        reopened.active_first_seq, 32,
        "no sequence number is reused"
    );
    assert!(matches!(
        anchors(dir.path()).last(),
        Some(Anchor::Marker(Marker::Quarantined { resume_seq: 32, .. }))
    ));
    drop(reopened);
    // The chain continues past the bridge; the status stays until a full
    // verification is recorded.
    let (audit, writer, opened) = start(dir.path(), &s);
    assert!(matches!(
        opened.status,
        ChainStatus::Quarantined {
            this_start: false,
            ..
        }
    ));
    fill(&audit, 2).await;
    writer.flush().await.unwrap();
    writer.shutdown().unwrap();
    let report = verify_all(dir.path()).unwrap();
    assert_eq!((report.last_seq, report.bridges), (33, 1));
    let again = open_audit(dir.path(), &s, now()).unwrap();
    assert!(matches!(again.status, ChainStatus::Quarantined { .. }));
    assert_eq!(again.log.head().seq, 33);
    drop(again);
    mark_verified(dir.path(), &report, now()).unwrap();
    let cleared = open_audit(dir.path(), &s, now()).unwrap();
    assert_eq!(cleared.status, ChainStatus::Intact);
}

fn quarantined_volume(dir: &Path, s: &AuditSettings) -> (u64, String, Vec<String>) {
    let segments = list_segments(dir).unwrap();
    let (_, broken) = segments[2].clone();
    let last = fs::read_to_string(&broken).unwrap().lines().count() - 1;
    tamper(&broken, last);
    let opened = open_audit(dir, s, now()).unwrap();
    let ChainStatus::Quarantined { moved, .. } = opened.status else {
        panic!("{:?}", opened.status);
    };
    let resume = opened.active_first_seq;
    (resume, segment_path(resume), moved)
}

fn segment_path(first: u64) -> String {
    format!("{first:020}.jsonl")
}

/// A quarantine writes its anchor first; a start after a crash at any later
/// point finishes it without a second quarantine.
#[tokio::test]
async fn an_interrupted_quarantine_is_finished_at_start() {
    let s = AuditSettings {
        on_broken_chain: OnBrokenChain::Quarantine,
        ..small()
    };
    for crash in ["before moving", "before the resume segment"] {
        let dir = tempfile::tempdir().unwrap();
        written(dir.path(), &s, 30).await;
        let (resume, resume_name, moved) = quarantined_volume(dir.path(), &s);
        fs::remove_file(dir.path().join(&resume_name)).unwrap();
        if crash == "before moving" {
            for rel in &moved {
                let name = rel.rsplit_once('/').unwrap().1;
                fs::rename(dir.path().join(rel), dir.path().join(name)).unwrap();
            }
        }
        let count = anchors(dir.path()).len();
        let opened = open_audit(dir.path(), &s, now()).unwrap();
        assert_eq!(opened.active_first_seq, resume, "{crash}");
        assert!(matches!(
            opened.status,
            ChainStatus::Quarantined {
                this_start: false,
                ..
            }
        ));
        assert_eq!(
            anchors(dir.path()).len(),
            count,
            "{crash}: no second quarantine"
        );
        assert!(moved.iter().all(|p| dir.path().join(p).exists()), "{crash}");
        drop(opened);
        // An empty resume segment is accepted on the next start as well.
        let again = open_audit(dir.path(), &s, now()).unwrap();
        assert_eq!(again.active_first_seq, resume, "{crash}");
        assert_eq!(anchors(dir.path()).len(), count, "{crash}");
    }
}

#[tokio::test]
async fn a_quarantine_that_would_overflow_sequence_numbers_fails_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let s = AuditSettings {
        on_broken_chain: OnBrokenChain::Quarantine,
        ..settings()
    };
    written(dir.path(), &s, 4).await;
    let (_, active) = list_segments(dir.path()).unwrap().pop().unwrap();
    let text = fs::read_to_string(&active)
        .unwrap()
        .replace("\"seq\":3,", &format!("\"seq\":{},", u64::MAX));
    fs::write(&active, text).unwrap();
    assert!(matches!(
        open_audit(dir.path(), &s, now()),
        Err(AuditError::Invalid(_))
    ));
}

/// A complete record line built by hand, chained to `prev`.
fn record_line(seq: u64, prev: &str) -> String {
    let record = AuditRecord {
        v: 1,
        seq,
        ts: now(),
        prev: prev.to_owned(),
        kind: "service.started".into(),
        principal: Principal::Kernel,
        session: None,
        call: None,
        change: None,
        generation: None,
        summary: format!("forged {seq}"),
        data: serde_json::json!({}),
    };
    serde_json::to_string(&record).unwrap()
}

/// A quarantine anchor may only bridge forward, past the next number.
#[tokio::test]
async fn a_bridge_cannot_go_backwards() {
    let dir = tempfile::tempdir().unwrap();
    written(dir.path(), &settings(), 20).await;
    let tail = all_records(dir.path()).last().unwrap().clone();
    let tail_line = fs::read_to_string(&list_segments(dir.path()).unwrap()[0].1)
        .unwrap()
        .lines()
        .last()
        .unwrap()
        .to_owned();
    assert_eq!(tail.seq, 20);
    let hash = previous_line_hash(tail_line.as_bytes());
    // A segment that reuses numbers 15.. after record 20, chained correctly.
    fs::write(
        dir.path().join(segment_path(15)),
        record_line(15, &hash) + "\n",
    )
    .unwrap();
    let forged = Anchor::Marker(Marker::Quarantined {
        first_bad_seq: 21,
        after_seq: 20,
        after_hash: hash,
        resume_seq: 15,
        dir: "quarantine/x".into(),
        segments: vec![],
        ts: now(),
    });
    fs::write(
        dir.path().join(ANCHORS),
        serde_json::to_string(&forged).unwrap() + "\n",
    )
    .unwrap();
    let _ = fs::remove_file(dir.path().join("head.json"));
    assert!(matches!(
        open_audit(dir.path(), &settings(), now()),
        Err(AuditError::ChainBroken { .. })
    ));
}

#[tokio::test]
async fn retention_records_then_anchors_then_deletes() {
    let dir = tempfile::tempdir().unwrap();
    let s = AuditSettings {
        retain_max_bytes: 4000,
        ..small()
    };
    let (audit, writer, _) = start(dir.path(), &s);
    fill(&audit, 40).await;
    let before = list_segments(dir.path()).unwrap();
    let removed = audit.prune(now()).await.unwrap();
    assert_ne!(removed.len(), 0);
    let after = list_segments(dir.path()).unwrap();
    assert_eq!(after.len(), before.len() - removed.len());
    let Some(Anchor::Pruned(anchor)) = anchors(dir.path()).last().cloned() else {
        panic!("no pruning anchor");
    };
    assert_eq!(after[0].0, anchor.pruned_through_seq + 1);
    audit.settle().await.unwrap();
    let records = all_records(dir.path());
    let pruned = records.iter().find(|r| r.kind == "audit.pruned").unwrap();
    assert_eq!(pruned.data["through_seq"], anchor.pruned_through_seq);
    assert_eq!(pruned.data["last_hash"], anchor.last_hash.as_str());
    assert!(pruned.data["bytes"].as_u64().unwrap() > 0);
    writer.shutdown().unwrap();
    let reopened = open_audit(dir.path(), &s, now()).unwrap();
    assert_eq!(reopened.status, ChainStatus::Intact);
    assert_eq!(
        verify_all(dir.path()).unwrap().first_seq,
        anchor.pruned_through_seq + 1
    );
}

/// T03 §6 crash point P1: the anchor is synced, a segment it covers is not
/// deleted yet. The next start deletes it; a leftover that does not end at
/// the anchored record is reported instead.
#[tokio::test]
async fn a_retention_interrupted_after_its_anchor_is_finished_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let s = AuditSettings {
        retain_max_bytes: 4000,
        ..small()
    };
    let (audit, writer, _) = start(dir.path(), &s);
    fill(&audit, 40).await;
    writer.flush().await.unwrap();
    let saved = snapshot(dir.path());
    let removed = audit.prune(now()).await.unwrap();
    audit.settle().await.unwrap();
    writer.shutdown().unwrap();
    let last_removed = removed.last().unwrap();
    let name = last_removed.file_name().unwrap().to_str().unwrap();
    fs::write(last_removed, &saved[name]).unwrap();
    let opened = open_audit(dir.path(), &s, now()).unwrap();
    assert_eq!(
        (opened.pruned_leftovers, opened.status.clone()),
        (1, ChainStatus::Intact)
    );
    assert!(!last_removed.exists());
    drop(opened);
    verify_all(dir.path()).unwrap();
    // A leftover whose last record is not the anchored one is not deleted.
    fs::write(last_removed, &saved[name]).unwrap();
    let lines = fs::read_to_string(last_removed).unwrap().lines().count();
    tamper(last_removed, lines - 1);
    assert!(refused(dir.path(), &s) > 0);
}

/// Appending a forged pruning anchor and deleting the oldest segment passes
/// the boundary check at start, and full verification finds it.
#[tokio::test]
async fn a_forged_pruning_anchor_is_found_by_full_verification() {
    let dir = tempfile::tempdir().unwrap();
    written(dir.path(), &small(), 30).await;
    let segments = list_segments(dir.path()).unwrap();
    let oldest = all_records_in(&segments[0].1);
    let last_line = fs::read_to_string(&segments[0].1)
        .unwrap()
        .lines()
        .last()
        .unwrap()
        .to_owned();
    let forged = Anchor::Pruned(PrunedAnchor {
        pruned_through_seq: oldest.last().unwrap().seq,
        last_hash: previous_line_hash(last_line.as_bytes()),
        ts: now(),
    });
    fs::write(
        dir.path().join(ANCHORS),
        serde_json::to_string(&forged).unwrap() + "\n",
    )
    .unwrap();
    fs::remove_file(&segments[0].1).unwrap();
    open_audit(dir.path(), &small(), now()).unwrap();
    assert!(matches!(
        verify_all(dir.path()),
        Err(AuditError::AnchorUnconfirmed { .. })
    ));
    // An anchor whose hash does not match the next segment fails at start.
    let wrong = Anchor::Pruned(PrunedAnchor {
        pruned_through_seq: oldest.last().unwrap().seq,
        last_hash: GENESIS_HASH.into(),
        ts: now(),
    });
    fs::write(
        dir.path().join(ANCHORS),
        serde_json::to_string(&wrong).unwrap() + "\n",
    )
    .unwrap();
    assert!(refused(dir.path(), &small()) > 0);
}

#[tokio::test]
async fn a_torn_anchor_line_is_dropped_and_a_bad_one_refused() {
    let dir = tempfile::tempdir().unwrap();
    written(dir.path(), &settings(), 3).await;
    fs::write(dir.path().join(ANCHORS), b"{\"pruned_through_seq\":1,\"la").unwrap();
    let opened = open_audit(dir.path(), &settings(), now()).unwrap();
    assert_eq!(opened.status, ChainStatus::Intact);
    assert_eq!(fs::read(dir.path().join(ANCHORS)).unwrap(), b"");
    drop(opened);
    fs::write(dir.path().join(ANCHORS), b"{\"nonsense\":true}\n").unwrap();
    assert!(matches!(
        open_audit(dir.path(), &settings(), now()),
        Err(AuditError::Invalid(_))
    ));
}

#[tokio::test]
async fn retention_by_age_keeps_the_active_segment() {
    let dir = tempfile::tempdir().unwrap();
    let s = AuditSettings {
        retain_days: 1,
        ..small()
    };
    let (audit, writer, _) = start(dir.path(), &s);
    fill(&audit, 20).await;
    let later = now() + TimeDelta::days(3);
    let removed = audit.prune(later).await.unwrap();
    let left = list_segments(dir.path()).unwrap();
    assert_ne!(removed.len(), 0);
    let Some(Anchor::Pruned(anchor)) = anchors(dir.path()).last().cloned() else {
        panic!("no pruning anchor");
    };
    assert_eq!(left[0].0, anchor.pruned_through_seq + 1);
    assert!(left.len() <= 2);
    writer.shutdown().unwrap();
}

#[tokio::test]
async fn retention_refuses_to_delete_a_segment_that_does_not_verify() {
    let dir = tempfile::tempdir().unwrap();
    let s = AuditSettings {
        retain_max_bytes: 4000,
        ..small()
    };
    written(dir.path(), &s, 40).await;
    let segments = list_segments(dir.path()).unwrap();
    tamper(&segments[0].1, 1);
    let (audit, writer, _) = start(dir.path(), &s);
    let before = list_segments(dir.path()).unwrap();
    assert!(matches!(
        audit.prune(now()).await,
        Err(AuditError::ChainBroken { .. })
    ));
    assert_eq!(list_segments(dir.path()).unwrap(), before);
    assert_eq!(anchors(dir.path()), Vec::new());
    writer.shutdown().unwrap();
}

#[tokio::test]
async fn queries_filter_page_and_stop_at_the_scan_bound() {
    let dir = tempfile::tempdir().unwrap();
    let s = AuditSettings {
        query_scan_max_records: 7,
        ..small()
    };
    let (audit, writer, _) = start(dir.path(), &s);
    let session = andromeda_core::SessionId::default();
    for i in 0..20 {
        let mut e = event(
            if i % 2 == 0 {
                "call.authorized"
            } else {
                "call.outcome"
            },
            i,
        );
        if i % 4 == 0 {
            e.session = Some(session);
        }
        audit.append(e, Durability::Batched, now()).await.unwrap();
    }
    let page = audit
        .query(&AuditQuery {
            after_seq: 0,
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.records.len(), 7);
    assert_eq!(page.next_after_seq, Some(7));
    let page = audit
        .query(&AuditQuery {
            after_seq: 14,
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        page.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        (15..=20).collect::<Vec<_>>()
    );
    // At the end: continue after the last record read (#226 review).
    assert_eq!(page.next_after_seq, Some(20));
    let page = audit
        .query(&AuditQuery {
            after_seq: 0,
            limit: 2,
            kinds: vec!["call.outcome".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        page.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        [2, 4]
    );
    let page = audit
        .query(&AuditQuery {
            after_seq: 0,
            limit: 100,
            session: Some(session),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(page.records.iter().all(|r| r.session == Some(session)));
    // A hostile cursor does not overflow.
    let page = audit
        .query(&AuditQuery {
            after_seq: u64::MAX,
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.records.len(), 0);
    writer.shutdown().unwrap();
}

/// T03-11: every filter of `GET /v2/audit`, kind prefixes, and the
/// newest-first pages (`before_seq`), across several segments.
#[tokio::test]
async fn queries_filter_by_every_field_and_page_newest_first() {
    let dir = tempfile::tempdir().unwrap();
    let (audit, writer, _) = start(dir.path(), &small());
    let session = andromeda_core::SessionId::default();
    for i in 0..30_usize {
        let kind = [
            "call.authorized",
            "call.outcome",
            "exec.started",
            "session.created",
        ][i % 4];
        let mut e = event(kind, i);
        if i % 3 == 0 {
            e.session = Some(session);
            e.principal = Principal::Harness;
        }
        let at = now() + chrono::TimeDelta::minutes(i64::try_from(i).unwrap());
        audit.append(e, Durability::Batched, at).await.unwrap();
    }
    assert!(list_segments(dir.path()).unwrap().len() > 2);
    let q = |f: &dyn Fn(&mut AuditQuery)| {
        let mut q = AuditQuery {
            limit: 1000,
            ..Default::default()
        };
        f(&mut q);
        q
    };
    let seqs =
        |p: &andromeda_runtime::AuditPage| p.records.iter().map(|r| r.seq).collect::<Vec<_>>();
    let page = audit
        .query(&q(&|q| q.kinds = vec!["call.*".into()]))
        .await
        .unwrap();
    assert!(page.records.iter().all(|r| r.kind.starts_with("call.")));
    assert_eq!(page.records.len(), 16);
    // `call.*` is a prefix of a dotted name: never `callback.sent`.
    let mut other = page.records[0].clone();
    other.kind = "callback.sent".into();
    assert!(!q(&|q| q.kinds = vec!["call.*".into()]).matches(&other));
    other.kind = "call".into();
    assert!(!q(&|q| q.kinds = vec!["call.*".into()]).matches(&other));
    let page = audit
        .query(&q(&|q| {
            q.principal = Some(Principal::Harness);
            q.session = Some(session);
        }))
        .await
        .unwrap();
    assert_eq!(page.records.len(), 10);
    // `since` included, `until` excluded.
    let page = audit
        .query(&q(&|q| {
            q.since = Some(now() + chrono::TimeDelta::minutes(5));
            q.until = Some(now() + chrono::TimeDelta::minutes(8));
        }))
        .await
        .unwrap();
    assert_eq!(seqs(&page), [6, 7, 8]);
    assert_eq!(page.tail_seq, 30);
    // Newest first, five at a time, to the start.
    let mut before = Some(u64::MAX);
    let mut all = Vec::new();
    while let Some(b) = before {
        let page = audit
            .query(&q(&|q| {
                q.before_seq = Some(b);
                q.limit = 5;
            }))
            .await
            .unwrap();
        assert!(page.records.len() <= 5);
        all.extend(seqs(&page));
        before = page.next_before_seq;
    }
    assert_eq!(all, (1..=30).rev().collect::<Vec<_>>());
    // Newest first with a filter: the newest matches only.
    let page = audit
        .query(&q(&|q| {
            q.before_seq = Some(u64::MAX);
            q.kinds = vec!["session.created".into()];
            q.limit = 2;
        }))
        .await
        .unwrap();
    assert_eq!(seqs(&page), [28, 24]);
    writer.shutdown().unwrap();
}

/// #226 review blocker 1: newest first with a filter, where the scan
/// bound stops inside one segment: every page, an empty one included,
/// gives a cursor, and paging reaches the old matches. Each page
/// considers at most the bound.
#[tokio::test]
async fn newest_first_pages_never_dead_end_at_the_scan_bound() {
    let dir = tempfile::tempdir().unwrap();
    let settings = AuditSettings {
        query_scan_max_records: 8,
        ..settings()
    };
    let (audit, writer, _) = start(dir.path(), &settings);
    // Two old matches, then 40 that do not match, in one segment.
    for i in 0..42_usize {
        let kind = if i < 2 {
            "call.outcome"
        } else {
            "service.started"
        };
        audit
            .append(event(kind, i), Durability::Batched, now())
            .await
            .unwrap();
    }
    assert_eq!(list_segments(dir.path()).unwrap().len(), 1);
    let mut before = Some(u64::MAX);
    let mut found = Vec::new();
    let mut pages = 0;
    while let Some(b) = before {
        let page = audit
            .query(&AuditQuery {
                before_seq: Some(b),
                kinds: vec!["call.outcome".into()],
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        pages += 1;
        assert!(pages < 20, "no progress");
        if page.records.is_empty() && page.scan_limit_hit {
            let next = page.next_before_seq.expect("an empty page still continues");
            assert!(
                b == u64::MAX || b - next <= 8,
                "{b} → {next}: more than the bound"
            );
        }
        found.extend(page.records.iter().map(|r| r.seq));
        before = page.next_before_seq;
    }
    assert_eq!(found, [2, 1]);
    assert!(pages >= 42 / 8, "the bound was not applied: {pages} pages");
    writer.shutdown().unwrap();
}

/// #226 re-review minor 1: a `before_seq` past the tail pages from the
/// tail. Uncapped, the scan window sat above every record, nothing counted
/// against the bound, and the walk passed the segment by as if it had been
/// scanned: every record was skipped and paging ended at once.
#[tokio::test]
async fn a_cursor_past_the_tail_pages_from_the_tail() {
    let dir = tempfile::tempdir().unwrap();
    let settings = AuditSettings {
        query_scan_max_records: 8,
        ..settings()
    };
    let (audit, writer, _) = start(dir.path(), &settings);
    fill(&audit, 42).await;
    let tail = audit.tail_seq().await.unwrap();
    assert_eq!(tail, 42);
    let mut before = Some(tail + 30);
    let mut all = Vec::new();
    let mut pages = 0;
    while let Some(b) = before {
        let page = audit
            .query(&AuditQuery {
                before_seq: Some(b),
                limit: 5,
                ..Default::default()
            })
            .await
            .unwrap();
        pages += 1;
        assert!(pages < 30, "no progress");
        all.extend(page.records.iter().map(|r| r.seq));
        before = page.next_before_seq;
    }
    assert_eq!(all, (1..=42).rev().collect::<Vec<_>>());
    writer.shutdown().unwrap();
}

/// #226 review blocker 2: an ascending page that reaches the end without a
/// match still continues after the last record read, so a filtered
/// follower never reads the same unmatched records again.
#[tokio::test]
async fn an_ascending_follower_moves_past_unmatched_records() {
    let dir = tempfile::tempdir().unwrap();
    let (audit, writer, _) = start(dir.path(), &settings());
    fill(&audit, 5).await;
    let page = audit
        .query(&AuditQuery {
            after_seq: 0,
            kinds: vec!["call.outcome".into()],
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.records.len(), 0);
    assert_eq!(page.next_after_seq, Some(5));
    audit
        .append(event("call.outcome", 6), Durability::Batched, now())
        .await
        .unwrap();
    let page = audit
        .query(&AuditQuery {
            after_seq: 5,
            kinds: vec!["call.outcome".into()],
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.records.iter().map(|r| r.seq).collect::<Vec<_>>(), [6]);
    // Nothing after the tail: no cursor to move to.
    let page = audit
        .query(&AuditQuery {
            after_seq: 6,
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.next_after_seq, None);
    writer.shutdown().unwrap();
}

// --- T03-14: POST /v2/audit/export ------------------------------------------

async fn exported(
    audit: &AuditLog,
    by: Principal,
    body: &str,
) -> Result<(String, Vec<u8>), (u16, String)> {
    let mut e = andromeda_runtime::audit_export::export(by, body.as_bytes(), audit, now())
        .await
        .map_err(|e| (e.status, e.code.to_owned()))?;
    let mut out = Vec::new();
    while let Some(chunk) = e.chunks.recv().await {
        out.extend(chunk.unwrap());
    }
    Ok((e.content_type.to_owned(), out))
}

/// The stored record lines, in order, without their LF.
fn stored_lines(dir: &Path) -> Vec<Vec<u8>> {
    list_segments(dir)
        .unwrap()
        .iter()
        .flat_map(|(_, p)| {
            fs::read(p)
                .unwrap()
                .split(|b| *b == b'\n')
                .filter(|l| !l.is_empty())
                .map(<[u8]>::to_vec)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// T03 §4.8: an NDJSON export copies the stored lines byte for byte
/// between a header and an end line, after recording `audit.exported`;
/// without a `kinds` filter it verifies offline: the anchor, each `prev`,
/// `last_hash`, and the `sha256` of everything before the end line.
#[tokio::test]
async fn an_ndjson_export_copies_the_chain_and_verifies_offline() {
    use sha2::Digest as _;
    let dir = tempfile::tempdir().unwrap();
    let (audit, writer, _) = start(dir.path(), &small());
    fill(&audit, 20).await;
    assert!(list_segments(dir.path()).unwrap().len() > 2);
    let (ctype, body) = exported(&audit, Principal::Operator, r#"{"format":"ndjson"}"#)
        .await
        .unwrap();
    assert_eq!(ctype, "application/x-ndjson");
    let lines: Vec<&[u8]> = body
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .collect();
    let header: serde_json::Value = serde_json::from_slice(lines[0]).unwrap();
    let end: serde_json::Value = serde_json::from_slice(lines[lines.len() - 1]).unwrap();
    let records = &lines[1..lines.len() - 1];
    // Byte for byte, the exported record included (it was written first).
    let stored = stored_lines(dir.path());
    assert_eq!(
        records.iter().map(|l| l.to_vec()).collect::<Vec<_>>(),
        stored
    );
    let last: AuditRecord = serde_json::from_slice(records[records.len() - 1]).unwrap();
    assert_eq!(last.kind, "audit.exported");
    assert_eq!(last.data["format"], "ndjson");
    assert_eq!(last.data["by"], "operator");
    // Offline verification.
    let h = &header["export"];
    assert_eq!(h["v"], 1);
    assert_eq!(h["chain_verifiable"], true);
    assert_eq!(h["first_seq"], 1);
    assert_eq!(h["anchor_prev"], GENESIS_HASH);
    let mut prev = h["anchor_prev"].as_str().unwrap().to_owned();
    for line in records {
        let r: AuditRecord = serde_json::from_slice(line).unwrap();
        assert_eq!(r.prev, prev, "seq {}", r.seq);
        prev = previous_line_hash(line);
    }
    let e = &end["export_end"];
    assert_eq!(e["records"], records.len());
    assert_eq!(e["last_seq"], last.seq);
    assert_eq!(e["last_hash"], prev);
    let before_end = &body[..body.len() - lines[lines.len() - 1].len() - 1];
    assert_eq!(
        e["sha256"],
        andromeda_core::encoding::hex::encode(&sha2::Sha256::digest(before_end))
    );
    writer.shutdown().unwrap();
}

/// T03 §4.8: `kinds` leaves gaps (`chain_verifiable: false`); `from_seq`
/// and `to_seq` bound the run; `since` and `until` select a contiguous
/// run, so a record whose clock went back inside it stays in.
#[tokio::test]
async fn export_filters_select_runs_and_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let (audit, writer, _) = start(dir.path(), &settings());
    for i in 0..10_usize {
        let kind = if i % 2 == 0 {
            "call.outcome"
        } else {
            "service.started"
        };
        // Record 6 (i = 5) has a clock set back by an hour.
        let minutes = if i == 5 {
            -60
        } else {
            i64::try_from(i).unwrap()
        };
        let at = now() + TimeDelta::minutes(minutes);
        audit
            .append(event(kind, i), Durability::Batched, at)
            .await
            .unwrap();
    }
    let seqs = |body: &[u8]| -> (serde_json::Value, Vec<u64>) {
        let lines: Vec<&[u8]> = body
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .collect();
        let header: serde_json::Value = serde_json::from_slice(lines[0]).unwrap();
        let seqs = lines[1..lines.len() - 1]
            .iter()
            .map(|l| serde_json::from_slice::<AuditRecord>(l).unwrap().seq)
            .collect();
        (header, seqs)
    };
    let (_, body) = exported(
        &audit,
        Principal::Host,
        r#"{"format":"ndjson","kinds":["call.*"]}"#,
    )
    .await
    .unwrap();
    let (header, got) = seqs(&body);
    assert_eq!(header["export"]["chain_verifiable"], false);
    assert_eq!(got, [1, 3, 5, 7, 9]);
    let (_, body) = exported(
        &audit,
        Principal::Operator,
        r#"{"format":"ndjson","from_seq":3,"to_seq":6}"#,
    )
    .await
    .unwrap();
    assert_eq!(seqs(&body).1, [3, 4, 5, 6]);
    let (_, body) = exported(
        &audit,
        Principal::Operator,
        r#"{"format":"ndjson","since":"2026-12-04T00:03:00Z","until":"2026-12-04T00:08:00Z"}"#,
    )
    .await
    .unwrap();
    let (header, got) = seqs(&body);
    assert_eq!(
        got,
        [4, 5, 6, 7, 8],
        "a contiguous run, the set-back record included"
    );
    assert_eq!(header["export"]["chain_verifiable"], true);
    // Nothing selected: a header and an end line, no records.
    let (_, body) = exported(
        &audit,
        Principal::Operator,
        r#"{"format":"ndjson","from_seq":500}"#,
    )
    .await
    .unwrap();
    let (header, got) = seqs(&body);
    assert_eq!(got, Vec::<u64>::new());
    assert_eq!(header["export"]["first_seq"], serde_json::Value::Null);
    writer.shutdown().unwrap();
}

/// T03 §4.8: CSV with the documented columns, RFC 4180 quoting, and a
/// summary that a spreadsheet would run as a formula defused with `'`.
#[tokio::test]
async fn a_csv_export_quotes_and_defuses_formulas() {
    let dir = tempfile::tempdir().unwrap();
    let (audit, writer, _) = start(dir.path(), &settings());
    let hostile = "=HYPERLINK(\"http://x.test\",\"a, b\")";
    let mut e = AuditEvent::new("service.started", Principal::Harness, hostile);
    e.data = serde_json::json!({"note": "line\nbreak"});
    audit.append(e, Durability::Sync, now()).await.unwrap();
    let (ctype, body) = exported(
        &audit,
        Principal::Operator,
        r#"{"format":"csv","to_seq":1}"#,
    )
    .await
    .unwrap();
    assert_eq!(ctype, "text/csv");
    let text = String::from_utf8(body).unwrap();
    let mut rows = text.split("\r\n");
    assert_eq!(
        rows.next().unwrap(),
        "seq,ts,kind,principal,session,call,change,generation,summary,data_json"
    );
    let row = rows.next().unwrap();
    assert!(
        row.starts_with("1,2026-12-04T00:00:00Z,service.started,harness,,,,,"),
        "{row}"
    );
    assert!(
        row.contains(r#","'=HYPERLINK(""http://x.test"",""a, b"")","#),
        "the formula is defused and quoted: {row}"
    );
    assert!(row.ends_with(r#""{""note"":""line\nbreak""}""#), "{row}");
    // The end row (#272 review): without it a CSV is incomplete. Its
    // `sha256` covers every byte before it.
    let end = rows.next().unwrap();
    let lead = ",2026-12-04T00:00:00Z,export_end,,,,,,,\"";
    assert!(end.starts_with(lead), "{end}");
    let data: serde_json::Value =
        serde_json::from_str(&end[lead.len()..end.len() - 1].replace("\"\"", "\"")).unwrap();
    assert_eq!(data["records"], 1);
    assert_eq!(data["last_seq"], 1);
    let before_end = &text[..text.len() - end.len() - 2];
    assert_eq!(
        data["sha256"],
        andromeda_core::encoding::hex::encode(&<sha2::Sha256 as sha2::Digest>::digest(
            before_end.as_bytes()
        ))
    );
    assert_eq!(rows.next(), Some(""));
    assert_eq!(rows.next(), None);
    writer.shutdown().unwrap();
}

/// T03 §4.8: only the operator and the host export; a bad body is 400;
/// neither writes `audit.exported`. An `audit.exported` that cannot be
/// written means no export (503): nothing leaves unrecorded.
#[tokio::test]
async fn only_operators_export_and_never_unrecorded() {
    use std::sync::atomic::Ordering;
    let dir = tempfile::tempdir().unwrap();
    let (audit, writer, _) = start(dir.path(), &settings());
    fill(&audit, 3).await;
    for by in [
        Principal::Harness,
        Principal::Viewer,
        Principal::Tool,
        Principal::Kernel,
    ] {
        assert_eq!(
            exported(&audit, by, r#"{"format":"ndjson"}"#)
                .await
                .unwrap_err(),
            (403, "forbidden".into())
        );
    }
    let many = serde_json::json!({"format": "csv",
        "kinds": (0..33).map(|i| format!("a{}", "x".repeat(i))).collect::<Vec<_>>()});
    for bad in [
        r#"{"format":"xml"}"#.to_owned(),
        r#"{"format":"csv","color":"red"}"#.to_owned(),
        r#"{"format":"csv","kinds":["Call"]}"#.to_owned(),
        r#"{"format":"csv","since":"2026-12-05T00:00:00Z","until":"2026-12-04T00:00:00Z"}"#
            .to_owned(),
        r#"{"format":"csv","from_seq":9,"to_seq":2}"#.to_owned(),
        many.to_string(),
    ] {
        assert_eq!(
            exported(&audit, Principal::Operator, &bad)
                .await
                .unwrap_err()
                .0,
            400,
            "{bad}"
        );
    }
    writer.faults().fail_write_in.store(1, Ordering::SeqCst);
    assert_eq!(
        exported(&audit, Principal::Operator, r#"{"format":"ndjson"}"#)
            .await
            .unwrap_err(),
        (503, "storage_unavailable".into())
    );
    let kinds: Vec<String> = stored_lines(dir.path())
        .iter()
        .filter_map(|l| serde_json::from_slice::<AuditRecord>(l).ok())
        .map(|r| r.kind)
        .collect();
    assert!(!kinds.iter().any(|k| k == "audit.exported"), "{kinds:?}");
    // The injected fault failed the writer on purpose.
    let _ = writer.shutdown();
}

/// An export read to its end: the bytes, and the error it ended with.
async fn export_ending(audit: &AuditLog, body: &str) -> (Vec<u8>, Option<String>) {
    let mut e =
        andromeda_runtime::audit_export::export(Principal::Operator, body.as_bytes(), audit, now())
            .await
            .unwrap();
    let mut out = Vec::new();
    while let Some(chunk) = e.chunks.recv().await {
        match chunk {
            Ok(bytes) => out.extend(bytes),
            Err(message) => {
                assert!(e.chunks.recv().await.is_none(), "nothing after the error");
                return (out, Some(message));
            }
        }
    }
    (out, None)
}

/// #272 review minor 1: a stored line in the range that is not a readable
/// record is never skipped. The export ends with an error and no end line,
/// in either format and through a `kinds` filter, after the records before
/// it. Each case defeats one guard: not JSON; no record behind the `seq`,
/// or one that does not validate; no LF; longer than a record may be.
#[tokio::test]
async fn an_unreadable_line_ends_the_export_without_its_end_line() {
    let dir = tempfile::tempdir().unwrap();
    let (audit, writer, _) = start(dir.path(), &small());
    fill(&audit, 20).await;
    let segments = list_segments(dir.path()).unwrap();
    assert!(segments.len() > 2);
    // The last line of a sealed segment, so nothing after it in the
    // segment could reveal the gap.
    let (_, sealed) = segments[1].clone();
    let original = fs::read(&sealed).unwrap();
    let text = String::from_utf8(original.clone()).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    let last = lines.pop().unwrap();
    let record: serde_json::Value = serde_json::from_str(last).unwrap();
    let seq = record["seq"].as_u64().unwrap();
    let with = |key: &str, value: serde_json::Value| {
        let mut r = record.clone();
        r[key] = value;
        r.to_string()
    };
    let huge = with(
        "data",
        serde_json::json!({"pad": "x".repeat(andromeda_runtime::chain::MAX_RECORD_BYTES)}),
    );
    assert!(
        serde_json::from_str::<AuditRecord>(&huge)
            .unwrap()
            .validate()
            .is_ok()
    );
    let cases = [
        ("not json", format!("{}\nnot json\n", lines.join("\n"))),
        (
            "only a seq",
            format!("{}\n{{\"seq\":{seq}}}\n", lines.join("\n")),
        ),
        (
            "invalid",
            format!("{}\n{}\n", lines.join("\n"), with("v", 2.into())),
        ),
        ("no LF", text.trim_end_matches('\n').to_owned()),
        ("over-long", format!("{}\n{huge}\n", lines.join("\n"))),
    ];
    for (case, bytes) in cases {
        fs::write(&sealed, bytes).unwrap();
        for body in [
            r#"{"format":"ndjson"}"#,
            r#"{"format":"csv"}"#,
            r#"{"format":"csv","kinds":["call.*"]}"#,
        ] {
            let (out, error) = export_ending(&audit, body).await;
            let error = error.unwrap_or_else(|| panic!("{case}, {body}: the export completed"));
            assert!(
                error.contains(&format!("seq {seq}")),
                "{case}, {body}: {error}"
            );
            let out = String::from_utf8_lossy(&out);
            assert!(!out.contains("export_end"), "{case}, {body}: an end line");
            if body.contains("ndjson") {
                // The records before it were sent.
                assert!(out.contains(&format!("\"seq\":{},", seq - 1)), "{case}");
            }
        }
    }
    fs::write(&sealed, &original).unwrap();
    let (out, error) = export_ending(&audit, r#"{"format":"csv"}"#).await;
    assert_eq!(error, None);
    assert!(String::from_utf8(out).unwrap().contains(",export_end,"));
    writer.shutdown().unwrap();
}

/// #272 review NOTE: a run that crosses a quarantine skips sequence
/// numbers, which the online `audit verify` reads as a break, so the
/// header does not claim it verifies; a run that stops before the
/// quarantine, or starts after it, still does.
#[tokio::test]
async fn an_export_across_a_quarantine_does_not_claim_to_verify() {
    let dir = tempfile::tempdir().unwrap();
    let s = AuditSettings {
        on_broken_chain: OnBrokenChain::Quarantine,
        ..small()
    };
    written(dir.path(), &s, 30).await;
    let (resume, _, _) = quarantined_volume(dir.path(), &s);
    let (audit, writer, _) = start(dir.path(), &s);
    fill(&audit, 2).await;
    let verifiable = |body: Vec<u8>| {
        let first = body.split(|b| *b == b'\n').next().unwrap().to_vec();
        serde_json::from_slice::<serde_json::Value>(&first).unwrap()["export"]["chain_verifiable"]
            .clone()
    };
    for (body, expected) in [
        (r#"{"format":"ndjson"}"#.to_owned(), false),
        (format!(r#"{{"format":"ndjson","to_seq":{resume}}}"#), false),
        (r#"{"format":"ndjson","to_seq":5}"#.to_owned(), true),
        (
            format!(r#"{{"format":"ndjson","from_seq":{resume}}}"#),
            true,
        ),
    ] {
        let (_, out) = exported(&audit, Principal::Operator, &body).await.unwrap();
        assert_eq!(verifiable(out), expected, "{body}");
    }
    writer.shutdown().unwrap();
}

/// Track C's request (the `/v2/audit` long poll): `wait_after` wakes when
/// a record after the given sequence is published, through `append` or
/// written inside another transaction (`AuditLog::op`), and gives up at
/// its deadline; it answers at once when the tail is already past.
#[tokio::test]
async fn wait_after_wakes_on_a_new_record_without_polling() {
    use std::time::Duration;
    use tokio::time::Instant;
    let dir = tempfile::tempdir().unwrap();
    let (audit, writer, _) = start(dir.path(), &settings());
    fill(&audit, 3).await;
    assert!(audit.wait_after(2, Instant::now()).await.unwrap());
    let at = Instant::now();
    assert!(
        !audit
            .wait_after(3, at + Duration::from_millis(300))
            .await
            .unwrap()
    );
    assert!(at.elapsed() >= Duration::from_millis(300));
    // Through append.
    let (a, b) = (audit.clone(), Instant::now());
    let late = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        a.append(event("service.started", 9), Durability::Batched, now())
            .await
            .unwrap();
    });
    assert!(
        audit
            .wait_after(3, b + Duration::from_secs(10))
            .await
            .unwrap()
    );
    assert!(b.elapsed() < Duration::from_secs(5));
    late.await.unwrap();
    // Inside another transaction.
    let (w, b) = (writer.clone(), Instant::now());
    let late = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let op = AuditLog::op(event("service.started", 10), now()).unwrap();
        w.write(andromeda_runtime::Txn {
            appends: vec![op],
            durability: Durability::Batched,
        })
        .await
        .unwrap();
    });
    assert!(
        audit
            .wait_after(4, b + Duration::from_secs(10))
            .await
            .unwrap()
    );
    assert!(b.elapsed() < Duration::from_secs(5));
    late.await.unwrap();
    writer.shutdown().unwrap();
}
