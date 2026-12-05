//! T03-6: session logs, folding, checkpoints, `open/` and `closed/`,
//! startup recovery and the cache (T03 §4.3, §4.9.1).
#![cfg(unix)]
#![allow(clippy::needless_pass_by_value)] // JSON fixtures read better by value

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::{Duration, Instant};

use andromeda_core::{InstallLayout, Paths, PathsConfig, SessionId};
use andromeda_runtime::sessions::{
    CallRec, ChargeRec, CloseReason, ClosedRec, OpenedRec, OutcomeRec, RECENT_CALLS,
    RecordDurability, ResignReason, ResignedRec, SessionCache, SessionDirs, SessionRec,
    SessionState, TaintedRec, UsageCarry, children_of, log_id, op,
};
use andromeda_runtime::{Durability, Recovery, Txn, Writer, WriterConfig};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

const SESSION: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";
const CHILD: &str = "7979a783-3202-4c37-81e0-5504bb5f6050";

fn now() -> DateTime<Utc> {
    "2026-12-03T15:21:07Z".parse().unwrap()
}

fn grant_id(n: u32) -> String {
    format!("7979a783-3202-4c37-81e0-{n:012x}")
}

fn call_id(n: u32) -> String {
    format!("7979a783-3202-4c37-8100-{n:012x}")
}

fn envelope(session: &str, id_suffix: u32) -> Value {
    json!({"id":format!("7979a783-3202-4c37-8200-{id_suffix:012x}"),"session":session,"issued_to":"harness",
      "generation":1,"mode":"auto","origin":{"origin":"interactive"},"grants":[],"budget":{"uses":100},
      "posture_digest":"a".repeat(64),"issued_at":"2026-12-03T00:00:00Z","expires_at":"2026-12-03T23:00:00Z",
      "signature":{"key_id":"fixture","sig":"00".repeat(64)}})
}

fn opened(session: &str, parent: Option<&str>, audit_seq: u64) -> SessionRec {
    SessionRec::Opened(Box::new(OpenedRec {
        session: session.parse().unwrap(),
        origin: serde_json::from_value(json!({"origin":"interactive"})).unwrap(),
        requested_mode: None,
        parent: parent.map(|p| p.parse().unwrap()),
        created_by: andromeda_core::Principal::Harness,
        client_ref: Some("lisa-1".into()),
        rules_digest: "b".repeat(64),
        inherited_taint: vec![],
        envelope: serde_json::from_value(envelope(session, 1)).unwrap(),
        audit_seq,
    }))
}

fn call(n: u32, effect: &str, audit_seq: u64) -> SessionRec {
    SessionRec::Call(Box::new(CallRec {
        tool: "bash".into(),
        request_digest: format!("{n:064x}"),
        input_digest: "e".repeat(64),
        durability: RecordDurability::Batched,
        charges: vec![
            ChargeRec { grant: Some(grant_id(1).parse().unwrap()), usage: uses(1) },
            ChargeRec { grant: None, usage: uses(1) },
        ],
        newly_confirmed: vec![grant_id(1).parse().unwrap()],
        decision: serde_json::from_value(json!({"call":call_id(n),"effect":effect,
            "risk":"l1_sandboxed","reasons":[],"approval":null,"constraints":null,"audit_seq":audit_seq}))
        .unwrap(),
    }))
}

fn uses(n: u64) -> andromeda_core::Usage {
    andromeda_core::Usage {
        uses: n,
        ..andromeda_core::Usage::default()
    }
}

fn outcome(n: u32, audit_seq: u64) -> SessionRec {
    SessionRec::Outcome(Box::new(OutcomeRec {
        call: call_id(n).parse().unwrap(),
        status: andromeda_core::OutcomeStatus::Succeeded,
        authorized: true,
        started_at: Some(now()),
        finished_at: Some(now()),
        exec: None,
        exit_code: Some(0),
        output_bytes: Some(5),
        output_digest: None,
        evidence: vec![],
        error: None,
        audit_seq,
    }))
}

fn tainted(audit_seq: u64) -> SessionRec {
    SessionRec::Tainted(TaintedRec {
        sources: vec![
            serde_json::from_value(
                json!({"kind":"web","reference":"https://example.com/x","call":null,"at":now()}),
            )
            .unwrap(),
        ],
        via_child: None,
        dropped_total: 0,
        audit_seq,
    })
}

fn resigned(audit_seq: u64) -> SessionRec {
    SessionRec::Resigned(Box::new(ResignedRec {
        reason: ResignReason::Generation,
        envelope: serde_json::from_value(envelope(SESSION, 2)).unwrap(),
        usage_carry: vec![UsageCarry {
            from: grant_id(1).parse().unwrap(),
            to: grant_id(2).parse().unwrap(),
        }],
        audit_seq,
    }))
}

fn closed(audit_seq: u64) -> SessionRec {
    SessionRec::Closed(ClosedRec {
        reason: CloseReason::Harness,
        by: andromeda_core::Principal::Harness,
        message: Some("done".into()),
        cascade: vec![],
        audit_seq,
    })
}

struct Volume {
    _dir: tempfile::TempDir,
    paths: Paths,
    dirs: SessionDirs,
}

fn volume() -> Volume {
    let dir = tempfile::tempdir().unwrap();
    let cfg = PathsConfig {
        home: Some(dir.path().join("home")),
        ..PathsConfig::default()
    };
    let paths = Paths::resolve(&InstallLayout::LinuxFhs, &cfg).unwrap();
    fs::create_dir_all(paths.open_sessions()).unwrap();
    fs::create_dir_all(paths.closed_sessions()).unwrap();
    let dirs = SessionDirs::new(&paths);
    Volume {
        _dir: dir,
        paths,
        dirs,
    }
}

fn writer(v: &Volume) -> Writer {
    let mut cfg = WriterConfig::new(v.paths.home().to_owned());
    cfg.probe_min_free_bytes = 0;
    Writer::start(cfg, vec![]).unwrap()
}

/// Create a session log and write `records` to it, one transaction each.
async fn written(v: &Volume, w: &Writer, id: &str, records: Vec<SessionRec>) {
    let id: SessionId = id.parse().unwrap();
    w.add_log(log_id(id), v.dirs.create(id).unwrap())
        .await
        .unwrap();
    for rec in records {
        w.write(Txn {
            appends: vec![op(id, rec, now())],
            durability: Durability::Sync,
        })
        .await
        .unwrap();
    }
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn the_call_record_has_the_documented_shape() {
    let line = serde_json::to_value(call(1, "allow", 48236)).unwrap();
    assert_eq!(line["type"], "call");
    let keys: Vec<&str> = line
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "charges",
            "decision",
            "durability",
            "input_digest",
            "newly_confirmed",
            "request_digest",
            "tool",
            "type"
        ]
    );
    assert_eq!(line["decision"]["audit_seq"], 48236);
    assert_eq!(
        line["charges"][1],
        json!({"grant":null,"usage":uses_json(1)})
    );
    // Unknown fields anywhere in a record make the line invalid.
    let mut bad = line.clone();
    bad["extra"] = json!(1);
    let full = json!({"v":1,"seq":1,"ts":now(),"prev":"0".repeat(64),"rec":bad});
    assert!(!andromeda_runtime::sessions::record::valid_line(
        &serde_json::to_vec(&full).unwrap()
    ));
    let full = json!({"v":1,"seq":1,"ts":now(),"prev":"0".repeat(64),"rec":line});
    assert!(andromeda_runtime::sessions::record::valid_line(
        &serde_json::to_vec(&full).unwrap()
    ));
}

fn uses_json(n: u64) -> Value {
    serde_json::to_value(uses(n)).unwrap()
}

#[test]
fn every_record_folds_into_the_state() {
    let SessionRec::Opened(o) = opened(SESSION, None, 1) else {
        unreachable!()
    };
    let mut state = SessionState::opened(&o, now()).unwrap();
    for rec in [call(1, "allow", 2), outcome(1, 3), tainted(4), resigned(5)] {
        state.apply(&rec, now()).unwrap();
    }
    assert_eq!(state.calls_total, 1);
    assert_eq!(state.usage, uses(1));
    // The carry moved the grant's usage and confirmation to the new grant.
    let new_grant = grant_id(2).parse().unwrap();
    assert_eq!(state.grant_usage.get(&new_grant), Some(&uses(1)));
    assert!(state.confirmed.contains(&new_grant));
    assert!(state.taint.is_tainted());
    assert_eq!(
        state.envelope.id.to_string(),
        "7979a783-3202-4c37-8200-000000000002"
    );
    let entry = state.recent.get(call_id(1).parse().unwrap()).unwrap();
    assert!(entry.outcome.is_some());
    state.apply(&closed(6), now()).unwrap();
    assert_eq!(state.closed.as_ref().unwrap().reason, CloseReason::Harness);
    assert!(
        state.apply(&call(2, "allow", 7), now()).is_err(),
        "nothing follows `closed`"
    );
    assert!(state.apply(&opened(SESSION, None, 8), now()).is_err());
}

#[test]
fn recent_calls_keep_the_newest_and_move_a_redecided_call() {
    let SessionRec::Opened(o) = opened(SESSION, None, 1) else {
        unreachable!()
    };
    let mut state = SessionState::opened(&o, now()).unwrap();
    let extra = 6;
    for n in 0..u32::try_from(RECENT_CALLS).unwrap() + extra {
        state.apply(&call(n, "allow", 2), now()).unwrap();
    }
    assert_eq!(state.recent.len(), RECENT_CALLS);
    assert!(state.recent.get(call_id(0).parse().unwrap()).is_none());
    // A call asked and later allowed moves to the newest place.
    state.apply(&call(extra + 1, "allow", 3), now()).unwrap();
    let newest = state.recent.newest(1).next().unwrap();
    assert_eq!(newest.decision.call.to_string(), call_id(extra + 1));
}

#[tokio::test]
async fn a_session_loads_by_replay_and_from_its_checkpoint() {
    let v = volume();
    let w = writer(&v);
    let id: SessionId = SESSION.parse().unwrap();
    written(
        &v,
        &w,
        SESSION,
        vec![opened(SESSION, None, 1), call(1, "allow", 2)],
    )
    .await;
    let head = w.heads().await.unwrap()[&log_id(id)].clone();
    let loaded = {
        let LoadedState { state, .. } = load_state(&v, id);
        state
    };
    v.dirs.write_checkpoint(&loaded, &head).unwrap();
    for rec in [outcome(1, 3), tainted(4)] {
        w.write(Txn {
            appends: vec![op(id, rec, now())],
            durability: Durability::Sync,
        })
        .await
        .unwrap();
    }
    w.shutdown().unwrap();
    let dir = v.dirs.open_dir(id);
    assert_eq!(mode(&dir), 0o700);
    for file in ["events.jsonl", "checkpoint.json"] {
        assert_eq!(mode(&dir.join(file)), 0o600, "{file}");
    }
    let from_checkpoint = v.dirs.load(id).unwrap();
    assert!(from_checkpoint.from_checkpoint);
    assert_eq!(from_checkpoint.replayed, 2);
    drop(from_checkpoint.log);
    // A broken checkpoint, or one for another record, is ignored.
    let checkpoint = dir.join("checkpoint.json");
    let mut value: Value = serde_json::from_slice(&fs::read(&checkpoint).unwrap()).unwrap();
    value["through_hash"] = json!("f".repeat(64));
    fs::write(&checkpoint, value.to_string()).unwrap();
    let replayed = v.dirs.load(id).unwrap();
    assert!(!replayed.from_checkpoint);
    assert_eq!(replayed.state, from_checkpoint.state);
    drop(replayed.log);
    fs::write(&checkpoint, b"{ not json").unwrap();
    assert_eq!(v.dirs.load(id).unwrap().state, from_checkpoint.state);
}

struct LoadedState {
    state: SessionState,
}

fn load_state(v: &Volume, id: SessionId) -> LoadedState {
    let loaded = v.dirs.load(id).unwrap();
    LoadedState {
        state: loaded.state,
    }
}

/// T03 §4.9.1: records whose audit record is past the audit tail go, a torn
/// tail is repaired, a closed session moves to `closed/`, a broken log is
/// kept as evidence, and a session whose `opened` never reached the audit
/// log disappears.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one scenario with every recovery case
async fn recovery_follows_the_audit_tail() {
    let v = volume();
    let w = writer(&v);
    written(
        &v,
        &w,
        SESSION,
        vec![
            opened(SESSION, None, 1),
            call(1, "allow", 2),
            call(2, "allow", 7),
            outcome(2, 8),
        ],
    )
    .await;
    written(
        &v,
        &w,
        CHILD,
        vec![
            opened(CHILD, Some(SESSION), 3),
            call(3, "allow", 4),
            closed(5),
        ],
    )
    .await;
    let broken = "7979a783-3202-4c37-81e0-5504bb5f6060";
    written(
        &v,
        &w,
        broken,
        vec![
            opened(broken, None, 1),
            call(4, "allow", 2),
            call(5, "allow", 3),
        ],
    )
    .await;
    let ghost = "7979a783-3202-4c37-81e0-5504bb5f6070";
    written(&v, &w, ghost, vec![opened(ghost, None, 9)]).await;
    w.shutdown().unwrap();

    // A torn tail on the first session, a tampered middle line on another.
    let first = v
        .dirs
        .open_dir(SESSION.parse().unwrap())
        .join("events.jsonl");
    let mut bytes = fs::read(&first).unwrap();
    bytes.extend_from_slice(b"{\"v\":1,\"seq\":5,");
    fs::write(&first, bytes).unwrap();
    let tampered = v
        .dirs
        .open_dir(broken.parse().unwrap())
        .join("events.jsonl");
    let text = fs::read_to_string(&tampered)
        .unwrap()
        .replacen("bash", "BASH", 1);
    fs::write(&tampered, text).unwrap();

    let (index, report) = v.dirs.recover(6).unwrap();
    assert_eq!(
        index.iter().map(|e| e.id.to_string()).collect::<Vec<_>>(),
        [SESSION]
    );
    assert_eq!(
        report.session_records_dropped,
        2 + 1,
        "two past the tail here, the ghost's opened"
    );
    assert_eq!(report.torn_tails, 1);
    assert_eq!(
        report
            .moved_to_closed
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [CHILD]
    );
    assert_eq!(
        report
            .sessions_corrupt
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [broken]
    );

    let state = v.dirs.load(SESSION.parse().unwrap()).unwrap().state;
    assert_eq!(state.calls_total, 1);
    assert!(
        v.dirs
            .closed_dir(CHILD.parse().unwrap())
            .join("events.jsonl")
            .exists()
    );
    assert_eq!(
        v.dirs
            .load_closed(CHILD.parse().unwrap())
            .unwrap()
            .calls_total,
        1
    );
    assert!(v.dirs.is_corrupt(broken.parse().unwrap()));
    assert!(!v.dirs.open_dir(ghost.parse().unwrap()).exists());
    assert_eq!(
        index[0].expires_at,
        "2026-12-03T23:00:00Z".parse::<DateTime<Utc>>().unwrap()
    );
    assert_eq!(index[0].created_by, andromeda_core::Principal::Harness);

    // A second recovery finds nothing more to do.
    let (again, report) = v.dirs.recover(6).unwrap();
    assert_eq!(again, index);
    assert_eq!((report.session_records_dropped, report.torn_tails), (0, 0));
    assert!(matches!(
        v.dirs.load(SESSION.parse().unwrap()).unwrap().recovery,
        Recovery::Clean
    ));
}

#[test]
fn children_are_grouped_by_parent() {
    let parent: SessionId = SESSION.parse().unwrap();
    let index = vec![andromeda_runtime::sessions::IndexEntry {
        id: CHILD.parse().unwrap(),
        created_by: andromeda_core::Principal::Harness,
        parent: Some(parent),
        expires_at: now(),
    }];
    assert_eq!(
        children_of(&index)[&parent],
        [CHILD.parse::<SessionId>().unwrap()]
    );
}

#[test]
fn the_cache_evicts_idle_then_least_recently_used() {
    let mut cache = SessionCache::default();
    let start = Instant::now();
    let ids: Vec<SessionId> = (0..5)
        .map(|n| format!("7979a783-3202-4c37-81e0-{n:012x}").parse().unwrap())
        .collect();
    for (n, id) in ids.iter().enumerate() {
        cache.insert(
            *id,
            n,
            start + Duration::from_secs(u64::try_from(n).unwrap() * 100),
        );
    }
    let later = start + Duration::from_secs(1000);
    // Idle for at least 650 s: inserted at 0, 100, 200 and 300 s.
    assert_eq!(
        cache.to_evict(later, Duration::from_secs(650), 10),
        ids[..4]
    );
    // Using one keeps it; a limit of 2 evicts the least recently used.
    assert_eq!(cache.get(ids[0], later), Some(0));
    let over = cache.to_evict(later, Duration::from_secs(3600), 2);
    assert_eq!(over, [ids[1], ids[2], ids[3]]);
    assert_eq!(cache.remove(ids[1]), Some(1));
    assert_eq!(cache.len(), 4);
}
