//! T03-5: audit segments, rotation, startup verification, quarantine,
//! retention anchors and queries.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use andromeda_core::{AuditRecord, Principal};
use andromeda_runtime::audit::{
    AUDIT_LOG, Anchor, AuditEvent, AuditLog, AuditQuery, AuditSettings, ChainStatus, EVENT_KINDS,
    OnBrokenChain, list_segments, open_audit,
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

struct Opened {
    active_first_seq: u64,
    status: ChainStatus,
}

fn start(dir: &Path, settings: &AuditSettings) -> (AuditLog, Writer, Opened) {
    let opened = open_audit(dir, settings, now()).unwrap();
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
        now(),
    );
    (audit, writer, info)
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
        .flat_map(|(_, p)| {
            fs::read_to_string(p)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str::<AuditRecord>(l).unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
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

#[tokio::test]
async fn events_chain_across_rotated_segments_and_reopen_clean() {
    let dir = tempfile::tempdir().unwrap();
    let s = AuditSettings {
        segment_max_bytes: 1500,
        ..settings()
    };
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
    writer.shutdown();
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
        let head: AuditRecord =
            serde_json::from_str(fs::read_to_string(path).unwrap().lines().next().unwrap())
                .unwrap();
        assert_eq!(head.seq, *first, "segments are named by their first seq");
    }
    let reopened = open_audit(dir.path(), &s, now()).unwrap();
    assert_eq!(
        (reopened.recovery, reopened.status),
        (Recovery::Clean, ChainStatus::Intact)
    );
    assert!(reopened.resumed_from_head);
    assert_eq!(reopened.log.head().seq, 40);
}

#[tokio::test]
async fn a_stale_head_file_falls_back_to_a_full_walk() {
    let dir = tempfile::tempdir().unwrap();
    let (audit, writer, _) = start(dir.path(), &settings());
    fill(&audit, 5).await;
    audit.settle().await.unwrap();
    writer.shutdown();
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
    writer.shutdown();
    let (_, active) = list_segments(dir.path()).unwrap().pop().unwrap();
    let mut bytes = fs::read(&active).unwrap();
    bytes.extend_from_slice(b"{\"v\":1,\"seq\":4,\"ts\":\"2026");
    fs::write(&active, bytes).unwrap();
    let reopened = open_audit(dir.path(), &settings(), now()).unwrap();
    assert!(matches!(reopened.recovery, Recovery::TornTail { .. }));
    assert_eq!(reopened.log.head().seq, 3);
}

fn tamper(path: &Path, line: usize) {
    let text = fs::read_to_string(path).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    lines[line] = lines[line].replace("event", "EVENT");
    fs::write(path, lines.join("\n") + "\n").unwrap();
}

#[tokio::test]
async fn a_broken_chain_refuses_to_start_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let (audit, writer, _) = start(dir.path(), &settings());
    fill(&audit, 5).await;
    writer.flush().await.unwrap();
    writer.shutdown();
    let (_, active) = list_segments(dir.path()).unwrap().pop().unwrap();
    tamper(&active, 1);
    let _ = fs::remove_file(dir.path().join("head.json"));
    let before = fs::read(&active).unwrap();
    match open_audit(dir.path(), &settings(), now()) {
        Err(AuditError::ChainBroken { first_bad_seq, .. }) => assert_eq!(first_bad_seq, 3),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        fs::read(&active).unwrap(),
        before,
        "refusing changes nothing"
    );
}

#[tokio::test]
async fn quarantine_moves_the_broken_segments_and_resumes_without_reusing_numbers() {
    let dir = tempfile::tempdir().unwrap();
    let s = AuditSettings {
        segment_max_bytes: 1500,
        on_broken_chain: OnBrokenChain::Quarantine,
        ..settings()
    };
    let (audit, writer, _) = start(dir.path(), &s);
    fill(&audit, 30).await;
    writer.flush().await.unwrap();
    writer.shutdown();
    let segments = list_segments(dir.path()).unwrap();
    // Alter the last record of a sealed segment: the next segment no longer
    // continues it, and neither side of that boundary can be trusted.
    let (_, broken) = segments[2].clone();
    let last = fs::read_to_string(&broken).unwrap().lines().count() - 1;
    tamper(&broken, last);
    let trusted_end = all_records_in(&segments[1].1).last().unwrap().seq;
    let _ = fs::remove_file(dir.path().join("head.json"));
    let reopened = open_audit(dir.path(), &s, now()).unwrap();
    let ChainStatus::Quarantined {
        last_good_seq,
        moved,
        ..
    } = &reopened.status
    else {
        panic!("{:?}", reopened.status);
    };
    assert_eq!(*last_good_seq, trusted_end);
    assert_eq!(moved.len(), segments.len() - 2);
    assert!(
        moved
            .iter()
            .all(|p| p.starts_with(dir.path().join("quarantine")))
    );
    assert_eq!(
        reopened.active_first_seq, 31,
        "no sequence number is reused"
    );
    let anchors = fs::read_to_string(dir.path().join("anchors.jsonl")).unwrap();
    let anchor: Anchor = serde_json::from_str(anchors.lines().last().unwrap()).unwrap();
    assert!(matches!(anchor, Anchor::Quarantined { resume_seq: 31, .. }));
    drop(reopened);
    // The chain continues past the bridge, and the next start is intact.
    let (audit, writer, _) = start(dir.path(), &s);
    fill(&audit, 2).await;
    writer.flush().await.unwrap();
    writer.shutdown();
    let again = open_audit(dir.path(), &s, now()).unwrap();
    assert_eq!(
        (again.status, again.log.head().seq),
        (ChainStatus::Intact, 32)
    );
}

#[tokio::test]
async fn a_missing_middle_segment_is_a_broken_chain() {
    let dir = tempfile::tempdir().unwrap();
    let s = AuditSettings {
        segment_max_bytes: 1500,
        ..settings()
    };
    let (audit, writer, _) = start(dir.path(), &s);
    fill(&audit, 30).await;
    writer.flush().await.unwrap();
    writer.shutdown();
    let segments = list_segments(dir.path()).unwrap();
    fs::remove_file(&segments[1].1).unwrap();
    assert!(matches!(
        open_audit(dir.path(), &s, now()),
        Err(AuditError::ChainBroken { .. })
    ));
}

#[tokio::test]
async fn retention_anchors_before_it_deletes() {
    let dir = tempfile::tempdir().unwrap();
    let s = AuditSettings {
        segment_max_bytes: 1500,
        retain_max_bytes: 4000,
        ..settings()
    };
    let (audit, writer, _) = start(dir.path(), &s);
    fill(&audit, 40).await;
    let before = list_segments(dir.path()).unwrap();
    let removed = audit.prune(now()).await.unwrap();
    assert_ne!(removed.len(), 0);
    let after = list_segments(dir.path()).unwrap();
    assert!(after.len() < before.len() + 1);
    let anchors = fs::read_to_string(dir.path().join("anchors.jsonl")).unwrap();
    let Some(Anchor::Pruned {
        pruned_through_seq, ..
    }) = anchors
        .lines()
        .last()
        .map(|l| serde_json::from_str(l).unwrap())
    else {
        panic!("{anchors}");
    };
    assert_eq!(after[0].0, pruned_through_seq + 1);
    // `audit.pruned` itself is the last record.
    writer.flush().await.unwrap();
    let records = all_records(dir.path());
    assert_eq!(records.last().unwrap().kind, "audit.pruned");
    writer.shutdown();
    let reopened = open_audit(dir.path(), &s, now()).unwrap();
    assert_eq!(reopened.status, ChainStatus::Intact);
}

#[tokio::test]
async fn retention_by_age_keeps_the_active_segment() {
    let dir = tempfile::tempdir().unwrap();
    let s = AuditSettings {
        segment_max_bytes: 1500,
        retain_days: 1,
        ..settings()
    };
    let (audit, writer, _) = start(dir.path(), &s);
    fill(&audit, 20).await;
    let later = now() + TimeDelta::days(3);
    let removed = audit.prune(later).await.unwrap();
    let left = list_segments(dir.path()).unwrap();
    assert_ne!(removed.len(), 0);
    // Every sealed segment went; what is left starts right after the anchor
    // (the active one, plus a rotation the three-day jump caused).
    let anchors = fs::read_to_string(dir.path().join("anchors.jsonl")).unwrap();
    let Some(Anchor::Pruned {
        pruned_through_seq, ..
    }) = anchors
        .lines()
        .last()
        .map(|l| serde_json::from_str(l).unwrap())
    else {
        panic!("{anchors}");
    };
    assert_eq!(left[0].0, pruned_through_seq + 1);
    assert!(left.len() <= 2);
    writer.shutdown();
}

#[tokio::test]
async fn queries_filter_page_and_stop_at_the_scan_bound() {
    let dir = tempfile::tempdir().unwrap();
    let s = AuditSettings {
        segment_max_bytes: 1500,
        query_scan_max_records: 7,
        ..settings()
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
    assert_eq!(page.next_after_seq, None);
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
    writer.shutdown();
}
