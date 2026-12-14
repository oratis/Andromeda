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
    RecordDurability, ResignReason, ResignedRec, SessionCache, SessionDirs, SessionLine,
    SessionRec, SessionState, SessionStoreError, TaintedRec, UsageCarry, children_of, log_id, op,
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
        inherited_dropped: 0,
        predecessor: None,
        envelope: serde_json::from_value(envelope(session, 1)).unwrap(),
        audit_seq,
        call_key: Some(CALL_KEY.into()),
    }))
}

/// A fixed key for the filter of calls that left the window, so two folds
/// of one log compare equal.
const CALL_KEY: &str = "00112233445566778899aabbccddeeff";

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
        newly_confirmed: vec![grant_key(1, "/workspace/a")],
        decision: serde_json::from_value(json!({"call":call_id(n),"effect":effect,
            "risk":"l1_sandboxed","reasons":[],"approval":null,"constraints":null,"audit_seq":audit_seq}))
        .unwrap(),
        execute: None,
        used_approval: None,
        session_grants: vec![],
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
        via_predecessor: None,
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
        kept_rules: vec!["mode_ask_mutating".into()],
        audit_seq,
    }))
}

/// A confirmation under grant `n` (T02 §9 item 12).
fn grant_key(n: u32, path: &str) -> andromeda_policy::ConfirmKey {
    andromeda_policy::ConfirmKey {
        origin: andromeda_policy::ConfirmOrigin::Grant(grant_id(n).parse().unwrap()),
        kind: "write_file".into(),
        target: path.into(),
    }
}

/// A confirmation under rule `id`.
fn rule_key(id: &str, path: &str) -> andromeda_policy::ConfirmKey {
    andromeda_policy::ConfirmKey {
        origin: andromeda_policy::ConfirmOrigin::Rule(id.into()),
        kind: "write_file".into(),
        target: path.into(),
    }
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
            "execute",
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

fn line(seq: u64, rec: SessionRec) -> SessionLine {
    SessionLine {
        v: 1,
        seq,
        ts: now(),
        prev: "0".repeat(64),
        rec,
    }
}

/// Fold records as consecutive lines from seq 1.
fn fold(records: Vec<SessionRec>) -> Result<SessionState, String> {
    let mut lines = records
        .into_iter()
        .zip(1..)
        .map(|(rec, seq)| line(seq, rec));
    let mut state = SessionState::first(&lines.next().unwrap())?;
    for l in lines {
        state.apply(&l)?;
    }
    Ok(state)
}

#[test]
fn every_record_folds_into_the_state() {
    let mut state = fold(vec![
        opened(SESSION, None, 1),
        call(1, "allow", 2),
        outcome(1, 3),
        tainted(4),
        resigned(5),
    ])
    .unwrap();
    assert_eq!(state.seq, 5);
    assert_eq!(state.calls_total, 1);
    assert_eq!(state.usage, uses(1));
    // The carry moved the grant's usage and confirmation to the new grant.
    let new_grant = grant_id(2).parse().unwrap();
    assert_eq!(state.grant_usage.get(&new_grant), Some(&uses(1)));
    assert!(state.confirmed.contains(&grant_key(2, "/workspace/a")));
    assert!(state.taint.is_tainted());
    assert_eq!(
        state.envelope.id.to_string(),
        "7979a783-3202-4c37-8200-000000000002"
    );
    let entry = state.recent.get(call_id(1).parse().unwrap()).unwrap();
    assert!(entry.outcome.is_some());
    state.apply(&line(6, closed(6))).unwrap();
    assert_eq!(state.closed.as_ref().unwrap().reason, CloseReason::Harness);
    for rec in [
        call(2, "allow", 7),
        resigned(7),
        closed(7),
        opened(SESSION, None, 7),
    ] {
        assert!(state.apply(&line(7, rec)).is_err(), "after `closed`");
    }
    // Lines must come in order: a skipped or repeated seq does not fold.
    assert!(state.apply(&line(8, tainted(8))).is_err());
    assert!(state.apply(&line(6, tainted(8))).is_err());
    assert_eq!(state.seq, 6);
    // The first line must be `opened` at seq 1.
    assert!(SessionState::first(&line(2, opened(SESSION, None, 1))).is_err());
    assert!(SessionState::first(&line(1, tainted(1))).is_err());
}

/// Review blocker 2 on #165: taint and outcomes are accepted for a closed
/// session (T03 §4.8), so a log with them after `closed` folds.
#[test]
fn taint_and_outcomes_may_follow_closed() {
    let state = fold(vec![
        opened(SESSION, None, 1),
        call(1, "allow", 2),
        closed(3),
        outcome(1, 4),
        tainted(5),
    ])
    .unwrap();
    assert!(state.closed.is_some());
    assert!(state.taint.is_tainted());
    assert!(
        state
            .recent
            .get(call_id(1).parse().unwrap())
            .unwrap()
            .outcome
            .is_some()
    );
}

#[test]
fn recent_calls_keep_the_newest_and_move_a_redecided_call() {
    let mut state = fold(vec![opened(SESSION, None, 1)]).unwrap();
    let extra = 6;
    for n in 0..u32::try_from(RECENT_CALLS).unwrap() + extra {
        state
            .apply(&line(state.seq + 1, call(n, "allow", 2)))
            .unwrap();
    }
    assert_eq!(state.recent.len(), RECENT_CALLS);
    assert!(state.recent.get(call_id(0).parse().unwrap()).is_none());
    // The calls that left are held by the filter, for the cold path; the
    // window's own calls were never put in.
    for n in 0..extra {
        assert!(state.recent.may_be_older(call_id(n).parse().unwrap()));
    }
    assert!(!state.recent.may_be_older(call_id(extra).parse().unwrap()));
    // A call asked and later allowed moves to the newest place.
    state
        .apply(&line(state.seq + 1, call(extra + 1, "allow", 3)))
        .unwrap();
    let newest = state.recent.newest(1).next().unwrap();
    assert_eq!(newest.decision.call.to_string(), call_id(extra + 1));
    // An older call decided again is back in the window.
    state
        .apply(&line(state.seq + 1, call(0, "allow", 3)))
        .unwrap();
    // The filter cannot forget it, which only means a lookup that missed
    // the window would read the log: the window answers first.
    assert!(state.recent.get(call_id(0).parse().unwrap()).is_some());
    assert!(state.recent.may_be_older(call_id(1).parse().unwrap()));
}

/// T03-17 (T03 §4.7.2): at the largest factory `uses` budget, every call
/// that left the window is still held by the filter (no false negatives,
/// so a lookup never answers "unknown" for a real call), an ID never issued
/// is held only rarely (false positives, each one log read, under 0.2 %),
/// its size stays fixed, and it survives a checkpoint unchanged.
#[test]
fn the_older_filter_never_misses_a_call_at_the_uses_budget() {
    use andromeda_runtime::sessions::OLDER_CAPACITY;
    let mut state = fold(vec![opened(SESSION, None, 1)]).unwrap();
    let total = u32::try_from(OLDER_CAPACITY).unwrap() + u32::try_from(RECENT_CALLS).unwrap();
    let id = |n: u32| -> andromeda_core::CallId { call_id(n).parse().unwrap() };
    for n in 0..total {
        state
            .apply(&line(state.seq + 1, call(n, "allow", 2)))
            .unwrap();
    }
    let size = state.recent.older_bytes();
    assert_eq!(state.recent.older_count(), OLDER_CAPACITY);
    assert_eq!(state.recent.len(), RECENT_CALLS);
    let left = u32::try_from(OLDER_CAPACITY).unwrap();
    for n in 0..left {
        assert!(state.recent.get(id(n)).is_none());
        assert!(state.recent.may_be_older(id(n)), "call {n} was missed");
    }
    for n in left..total {
        assert!(state.recent.get(id(n)).is_some());
    }
    let strangers = 100_000;
    let held = (0..strangers)
        .filter(|_| state.recent.may_be_older(andromeda_core::CallId::new()))
        .count();
    assert!(
        held * 500 < strangers,
        "{held} of {strangers} IDs never issued are held"
    );
    // Fixed size: more calls do not grow it.
    for n in total..total + 1_000 {
        state
            .apply(&line(state.seq + 1, call(n, "allow", 2)))
            .unwrap();
    }
    assert_eq!(state.recent.older_bytes(), size);
    assert!(size < 40 * 1024, "{size}");
    // A checkpoint keeps it exactly.
    let back: andromeda_runtime::sessions::SessionState =
        serde_json::from_value(serde_json::to_value(&state).unwrap()).unwrap();
    assert_eq!(back, state);
    assert!((0..left).all(|n| back.recent.may_be_older(id(n))));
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
        report
            .ghosts
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [ghost]
    );
    // The torn tail and two records past the tail here; the ghost's `opened`.
    assert_eq!(
        report
            .trimmed
            .iter()
            .map(|(id, _)| id.to_string())
            .collect::<Vec<_>>(),
        [SESSION, ghost]
    );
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
        client_ref: None,
        active_at: now(),
        calls: None,
        rewritten: andromeda_runtime::sessions::callindex::Rewritten::default(),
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

// Review of #165: recovery verifies from genesis, checkpoints never resume
// a state that does not fit, sessions that never existed are deleted, and
// an unreadable log stops the start.

fn events(v: &Volume, id: &str) -> std::path::PathBuf {
    v.dirs.open_dir(id.parse().unwrap()).join("events.jsonl")
}

/// Leave a checkpoint at the current head of a session the writer holds.
async fn checkpoint_now(v: &Volume, w: &Writer, id: &str) {
    let id: SessionId = id.parse().unwrap();
    let head = w.heads().await.unwrap()[&log_id(id)].clone();
    let (state, at) = v.dirs.read_open(id).unwrap();
    assert_eq!(at, head);
    v.dirs.write_checkpoint(&state, &head).unwrap();
}

/// Blocker 1: with a checkpoint on disk, a changed line before it is still
/// found at start, and a line that no longer parses marks the session
/// corrupt instead of stopping the start.
#[tokio::test]
async fn a_tampered_line_before_the_checkpoint_is_found_at_start() {
    let v = volume();
    let w = writer(&v);
    let edited = "7979a783-3202-4c37-81e0-5504bb5f6081";
    let garbled = "7979a783-3202-4c37-81e0-5504bb5f6082";
    for id in [edited, garbled] {
        written(
            &v,
            &w,
            id,
            vec![
                opened(id, None, 1),
                call(1, "allow", 2),
                call(2, "allow", 3),
                tainted(4),
            ],
        )
        .await;
        checkpoint_now(&v, &w, id).await;
    }
    w.shutdown().unwrap();
    // Still valid JSON, so only the chain can tell: the first line feeds
    // the startup index.
    let path = events(&v, edited);
    let text = fs::read_to_string(&path).unwrap();
    fs::write(&path, text.replacen("\"lisa-1\"", "\"lisa-2\"", 1)).unwrap();
    // No longer JSON at all.
    let path = events(&v, garbled);
    let mut lines: Vec<String> = fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    lines[1] = lines[1].replacen('{', "<", 1);
    fs::write(&path, lines.join("\n") + "\n").unwrap();

    let (index, report) = v.dirs.recover(100).unwrap();
    assert!(index.is_empty(), "{index:?}");
    assert_eq!(
        report
            .sessions_corrupt
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [edited, garbled]
    );
    for id in [edited, garbled] {
        assert!(v.dirs.is_corrupt(id.parse().unwrap()));
    }
}

/// Minor 1: a checkpoint is resumed only when it is for this session and
/// its state is at its own head; a state that lags (it would drop a taint)
/// or runs ahead, one for another session, or one that cannot take the
/// next record makes `load` replay the whole log.
#[tokio::test]
async fn a_checkpoint_that_does_not_fit_its_log_is_never_resumed() {
    let v = volume();
    let w = writer(&v);
    let id: SessionId = SESSION.parse().unwrap();
    written(&v, &w, SESSION, vec![opened(SESSION, None, 1)]).await;
    let first = w.heads().await.unwrap()[&log_id(id)].clone();
    let (fresh, _) = v.dirs.read_open(id).unwrap();
    w.write(Txn {
        appends: vec![op(id, call(1, "allow", 2), now())],
        durability: Durability::Sync,
    })
    .await
    .unwrap();
    let before = w.heads().await.unwrap()[&log_id(id)].clone();
    let (untainted, _) = v.dirs.read_open(id).unwrap();
    w.write(Txn {
        appends: vec![op(id, tainted(3), now())],
        durability: Durability::Sync,
    })
    .await
    .unwrap();
    let after = w.heads().await.unwrap()[&log_id(id)].clone();
    let (truth, _) = v.dirs.read_open(id).unwrap();
    assert!(truth.taint.is_tainted());
    // The service cannot save a state under another record's head.
    assert!(matches!(
        v.dirs.write_checkpoint(&untainted, &after),
        Err(SessionStoreError::StateNotAtHead {
            state: 2,
            head: 3,
            ..
        })
    ));
    v.dirs.write_checkpoint(&truth, &after).unwrap();
    w.shutdown().unwrap();
    let checkpoint = v.dirs.open_dir(id).join("checkpoint.json");
    let good: Value = serde_json::from_slice(&fs::read(&checkpoint).unwrap()).unwrap();
    let head_json = |h: &andromeda_runtime::ChainHead| json!({"through_seq":h.seq,"through_offset":h.offset,"through_hash":h.hash});
    let with = |state: &SessionState, head: &andromeda_runtime::ChainHead| {
        let mut cp = good.clone();
        cp["state"] = serde_json::to_value(state).unwrap();
        for (k, val) in head_json(head).as_object().unwrap() {
            cp[k] = val.clone();
        }
        cp
    };
    let mut other = truth.clone();
    other.id = CHILD.parse().unwrap();
    // Closed at seq 1, so the `call` at seq 2 cannot follow it.
    let mut shut = fresh.clone();
    shut.closed = Some(andromeda_runtime::sessions::ClosedInfo {
        reason: CloseReason::Operator,
        by: andromeda_core::Principal::Operator,
        at: now(),
        message: None,
        cascade: vec![],
    });
    for (name, cp) in [
        ("lags", with(&untainted, &after)),
        ("runs ahead", with(&truth, &before)),
        ("another session", with(&other, &after)),
        ("cannot take the next record", with(&shut, &first)),
    ] {
        fs::write(&checkpoint, cp.to_string()).unwrap();
        let loaded = v.dirs.load(id).unwrap();
        assert!(!loaded.from_checkpoint, "{name}");
        assert_eq!(loaded.state, truth, "{name}");
    }
    // The real one is resumed.
    fs::write(&checkpoint, good.to_string()).unwrap();
    let loaded = v.dirs.load(id).unwrap();
    assert!(loaded.from_checkpoint);
    assert_eq!(loaded.state, truth);
}

/// Minor 2: an empty log, a log holding only a torn `opened`, and a
/// directory without a log are sessions that never existed: deleted and
/// listed, not corrupt. A log set aside before a crash finishes its move.
#[tokio::test]
async fn sessions_that_never_existed_are_deleted_not_corrupt() {
    let v = volume();
    let empty: SessionId = "7979a783-3202-4c37-81e0-5504bb5f6091".parse().unwrap();
    let torn: SessionId = "7979a783-3202-4c37-81e0-5504bb5f6092".parse().unwrap();
    let bare: SessionId = "7979a783-3202-4c37-81e0-5504bb5f6093".parse().unwrap();
    let aside: SessionId = "7979a783-3202-4c37-81e0-5504bb5f6094".parse().unwrap();
    let lost: SessionId = "7979a783-3202-4c37-81e0-5504bb5f6095".parse().unwrap();
    drop(v.dirs.create(empty).unwrap());
    drop(v.dirs.create(torn).unwrap());
    let full = serde_json::to_string(&line(1, opened(&torn.to_string(), None, 1))).unwrap();
    fs::write(
        v.dirs.open_dir(torn).join("events.jsonl"),
        &full[..full.len() / 2],
    )
    .unwrap();
    fs::create_dir(v.dirs.open_dir(bare)).unwrap();
    fs::write(v.dirs.open_dir(bare).join(".checkpoint.x.tmp"), b"{").unwrap();
    fs::create_dir(v.dirs.open_dir(aside)).unwrap();
    fs::write(v.dirs.open_dir(aside).join("events.corrupt.jsonl"), b"x\n").unwrap();
    // A checkpoint is only written after records: without its log this
    // session existed and lost its log, so it is corrupt, not a ghost.
    fs::create_dir(v.dirs.open_dir(lost)).unwrap();
    fs::write(v.dirs.open_dir(lost).join("checkpoint.json"), b"{}").unwrap();

    let (index, report) = v.dirs.recover(100).unwrap();
    assert_eq!(index, vec![]);
    assert_eq!(report.ghosts, [empty, torn, bare]);
    assert_eq!(report.sessions_corrupt, [aside, lost]);
    for id in [empty, torn, bare, aside, lost] {
        assert!(!v.dirs.open_dir(id).exists(), "{id}");
    }
    assert!(v.dirs.is_corrupt(aside));
    assert!(v.dirs.is_corrupt(lost));
}

/// Minor 3: a log that cannot be read now stops the start; it is never
/// declared corrupt for a transient error.
#[tokio::test]
async fn an_unreadable_log_stops_the_start_instead_of_being_declared_corrupt() {
    let v = volume();
    let w = writer(&v);
    written(&v, &w, SESSION, vec![opened(SESSION, None, 1)]).await;
    w.shutdown().unwrap();
    let path = events(&v, SESSION);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&path).is_ok() {
        // Running as root: permissions do not stop reads.
        return;
    }
    assert!(matches!(
        v.dirs.recover(100),
        Err(SessionStoreError::Chain(_) | SessionStoreError::Io { .. })
    ));
    assert!(v.dirs.open_dir(SESSION.parse().unwrap()).exists());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let (index, report) = v.dirs.recover(100).unwrap();
    assert_eq!(index.len(), 1);
    assert_eq!(report.sessions_corrupt, vec![]);
}

/// Blocker 2 on disk: after `closed`, late records go to the log in
/// `open/`, and once the directory moved, to the log in `closed/`.
#[tokio::test]
async fn late_records_of_a_closed_session_are_kept() {
    let v = volume();
    let w = writer(&v);
    let id: SessionId = SESSION.parse().unwrap();
    written(
        &v,
        &w,
        SESSION,
        vec![
            opened(SESSION, None, 1),
            call(1, "allow", 2),
            closed(3),
            outcome(1, 4),
        ],
    )
    .await;
    w.remove_log(log_id(id)).await.unwrap();
    let (index, report) = v.dirs.recover(100).unwrap();
    assert_eq!(index, vec![]);
    assert_eq!(report.moved_to_closed, [id]);
    w.add_log(log_id(id), v.dirs.reopen_closed(id).unwrap())
        .await
        .unwrap();
    w.write(Txn {
        appends: vec![op(id, tainted(5), now())],
        durability: Durability::Sync,
    })
    .await
    .unwrap();
    w.remove_log(log_id(id)).await.unwrap();
    w.shutdown().unwrap();
    let state = v.dirs.load_closed(id).unwrap();
    assert!(state.closed.is_some());
    assert!(state.taint.is_tainted());
    assert_eq!(state.seq, 5);
}

/// Review blocker (#165, re-review): a closed session's log takes late
/// records, so startup checks it like an open one. A late record whose
/// audit record is past the audit tail is cut; a record that cannot follow
/// `closed` sets the log aside as corrupt.
#[tokio::test]
async fn closed_logs_are_checked_at_start() {
    let v = volume();
    let w = writer(&v);
    let id: SessionId = SESSION.parse().unwrap();
    written(
        &v,
        &w,
        SESSION,
        vec![opened(SESSION, None, 1), call(1, "allow", 2), closed(3)],
    )
    .await;
    w.remove_log(log_id(id)).await.unwrap();
    let (_, report) = v.dirs.recover(100).unwrap();
    assert_eq!(report.moved_to_closed, [id]);
    // A late taint whose audit record (seq 5) never reached the disk.
    w.add_log(log_id(id), v.dirs.reopen_closed(id).unwrap())
        .await
        .unwrap();
    w.write(Txn {
        appends: vec![op(id, tainted(5), now())],
        durability: Durability::Sync,
    })
    .await
    .unwrap();
    w.remove_log(log_id(id)).await.unwrap();
    let (index, report) = v.dirs.recover(4).unwrap();
    assert_eq!(index, vec![]);
    assert_eq!(report.session_records_dropped, 1);
    assert_eq!(report.closed_trimmed.len(), 1);
    assert_eq!(report.closed_trimmed[0].0, id);
    let state = v.dirs.load_closed(id).unwrap();
    assert_eq!(state.seq, 3);
    assert!(!state.taint.is_tainted());
    // Nothing more to cut on the next start.
    let (_, report) = v.dirs.recover(100).unwrap();
    assert_eq!(report.closed_trimmed, vec![]);
    assert_eq!(report.sessions_corrupt, vec![]);

    // A record that may not follow `closed` sets the log aside.
    w.add_log(log_id(id), v.dirs.reopen_closed(id).unwrap())
        .await
        .unwrap();
    w.write(Txn {
        appends: vec![op(id, call(2, "allow", 6), now())],
        durability: Durability::Sync,
    })
    .await
    .unwrap();
    w.remove_log(log_id(id)).await.unwrap();
    w.shutdown().unwrap();
    let (_, report) = v.dirs.recover(100).unwrap();
    assert_eq!(report.sessions_corrupt, [id]);
    assert!(v.dirs.is_corrupt(id));
    assert!(v.dirs.closed_dir(id).exists());
}

/// The fold only ever adds taint, whatever follows.
#[test]
fn taint_is_never_removed() {
    let other = SessionRec::Tainted(TaintedRec {
        sources: vec![
            serde_json::from_value(
                json!({"kind":"file","reference":"/tmp/x","call":null,"at":now()}),
            )
            .unwrap(),
        ],
        via_child: Some(CHILD.parse().unwrap()),
        via_predecessor: None,
        dropped_total: 0,
        audit_seq: 6,
    });
    let records = vec![
        opened(SESSION, None, 1),
        tainted(2),
        resigned(3),
        call(1, "allow", 4),
        outcome(1, 5),
        other,
        tainted(7),
        closed(8),
        tainted(9),
    ];
    let mut lines = records.into_iter().zip(1..).map(|(r, seq)| line(seq, r));
    let mut state = SessionState::first(&lines.next().unwrap()).unwrap();
    let mut seen = 0;
    for l in lines {
        state.apply(&l).unwrap();
        let now_seen = state.taint.sources().len();
        assert!(
            now_seen >= seen && state.taint.is_tainted(),
            "seq {}",
            l.seq
        );
        seen = now_seen;
    }
    assert_eq!(seen, 2);
}

fn confirming(n: u32, grant: u32, audit_seq: u64) -> SessionRec {
    let SessionRec::Call(mut c) = call(n, "allow", audit_seq) else {
        unreachable!()
    };
    c.newly_confirmed = vec![grant_key(grant, "/workspace/a")];
    SessionRec::Call(c)
}

/// A re-issue moves each grant's confirmations to the new grant and keeps
/// the other grants'; a carry from an unconfirmed grant confirms nothing.
/// A rule's confirmations stay only for the rules it keeps (T02 §9 item
/// 12: a rule changed by the new generation asks again).
#[test]
fn usage_carry_never_drops_a_confirmation() {
    let carry = |pairs: &[(u32, u32)], kept: &[&str]| {
        SessionRec::Resigned(Box::new(ResignedRec {
            reason: ResignReason::Generation,
            envelope: serde_json::from_value(envelope(SESSION, 2)).unwrap(),
            usage_carry: pairs
                .iter()
                .map(|(from, to)| UsageCarry {
                    from: grant_id(*from).parse().unwrap(),
                    to: grant_id(*to).parse().unwrap(),
                })
                .collect(),
            kept_rules: kept.iter().map(|r| (*r).to_owned()).collect(),
            audit_seq: 4,
        }))
    };
    let by_rules = |n: u32, audit_seq: u64| {
        let SessionRec::Call(mut c) = call(n, "allow", audit_seq) else {
            unreachable!()
        };
        c.newly_confirmed = vec![
            rule_key("mode_ask_mutating", "/workspace/a"),
            rule_key("git_hooks", "/workspace/.git/hooks/x"),
        ];
        SessionRec::Call(c)
    };
    let state = fold(vec![
        opened(SESSION, None, 1),
        confirming(1, 1, 2),
        confirming(2, 5, 3),
        by_rules(3, 4),
        carry(&[(1, 2), (3, 4)], &["mode_ask_mutating"]),
    ])
    .unwrap();
    let confirmed: Vec<_> = state.confirmed.iter().cloned().collect();
    assert_eq!(
        confirmed,
        [
            grant_key(2, "/workspace/a"),
            grant_key(5, "/workspace/a"),
            rule_key("mode_ask_mutating", "/workspace/a"),
        ]
    );
}

/// Minor 5: the six records, a line and a checkpoint keep their documented
/// shape; nested T01 values use their own (separately pinned) form.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one golden per record reads better in one place
async fn records_lines_and_checkpoints_are_golden() {
    let t = |v: &str| v.to_owned();
    let env1 = serde_json::to_value(
        serde_json::from_value::<andromeda_core::Envelope>(envelope(SESSION, 1)).unwrap(),
    )
    .unwrap();
    let env2 = serde_json::to_value(
        serde_json::from_value::<andromeda_core::Envelope>(envelope(SESSION, 2)).unwrap(),
    )
    .unwrap();
    let SessionRec::Call(c) = call(1, "allow", 2) else {
        unreachable!()
    };
    let decision = serde_json::to_value(&c.decision).unwrap();
    let SessionRec::Tainted(tr) = tainted(4) else {
        unreachable!()
    };
    let source = serde_json::to_value(&tr.sources[0]).unwrap();
    let ts = t("2026-12-03T15:21:07Z");
    let golden = [
        (
            opened(SESSION, None, 1),
            json!({"type":"opened","session":SESSION,"origin":{"origin":"interactive"},
                   "requested_mode":null,"parent":null,"created_by":"harness","client_ref":"lisa-1",
                   "rules_digest":"b".repeat(64),"inherited_taint":[],"envelope":env1,"audit_seq":1,
                   "call_key":CALL_KEY}),
        ),
        (
            // Review (#208): a successor's `opened` names its predecessor
            // and carries the dropped count (both omitted otherwise).
            {
                let mut rec = opened(SESSION, None, 1);
                if let SessionRec::Opened(o) = &mut rec {
                    o.predecessor = Some(CHILD.parse().unwrap());
                    o.inherited_dropped = 3;
                }
                rec
            },
            json!({"type":"opened","session":SESSION,"origin":{"origin":"interactive"},
                   "requested_mode":null,"parent":null,"created_by":"harness","client_ref":"lisa-1",
                   "rules_digest":"b".repeat(64),"inherited_taint":[],"inherited_dropped":3,
                   "predecessor":CHILD,"envelope":env1,"audit_seq":1,"call_key":CALL_KEY}),
        ),
        (
            call(1, "allow", 2),
            json!({"type":"call","tool":"bash","request_digest":format!("{:064x}", 1),
                   "input_digest":"e".repeat(64),"durability":"batched",
                   "charges":[{"grant":grant_id(1),"usage":uses_json(1)},{"grant":null,"usage":uses_json(1)}],
                   "newly_confirmed":[{"origin":{"grant":grant_id(1)},"kind":"write_file",
                                       "target":"/workspace/a"}],
                   "decision":decision,"execute":null}),
        ),
        (
            outcome(1, 3),
            json!({"type":"outcome","call":call_id(1),"status":"succeeded","authorized":true,
                   "started_at":ts,"finished_at":ts,"exec":null,"exit_code":0,"output_bytes":5,
                   "output_digest":null,"evidence":[],"error":null,"audit_seq":3}),
        ),
        (
            tainted(4),
            json!({"type":"tainted","sources":[source],"via_child":null,"dropped_total":0,"audit_seq":4}),
        ),
        (
            {
                let mut rec = tainted(4);
                if let SessionRec::Tainted(t) = &mut rec {
                    t.via_predecessor = Some(CHILD.parse().unwrap());
                }
                rec
            },
            json!({"type":"tainted","sources":[source],"via_child":null,"via_predecessor":CHILD,
                   "dropped_total":0,"audit_seq":4}),
        ),
        (
            resigned(5),
            json!({"type":"resigned","reason":"generation","envelope":env2,
                   "usage_carry":[{"from":grant_id(1),"to":grant_id(2)}],
                   "kept_rules":["mode_ask_mutating"],"audit_seq":5}),
        ),
        (
            closed(6),
            json!({"type":"closed","reason":"harness","by":"harness","message":"done","cascade":[],"audit_seq":6}),
        ),
        (
            SessionRec::Executed(andromeda_runtime::sessions::ExecutedRec {
                call: call_id(1).parse().unwrap(),
                exec: "exec-1".into(),
            }),
            json!({"type":"executed","call":call_id(1),"exec":"exec-1"}),
        ),
    ];
    for (rec, expected) in &golden {
        assert_eq!(&serde_json::to_value(rec).unwrap(), expected);
        // Every record rejects an unknown field.
        let mut extra = expected.clone();
        extra["extra"] = json!(1);
        let bad = json!({"v":1,"seq":1,"ts":now(),"prev":"0".repeat(64),"rec":extra});
        assert!(
            !andromeda_runtime::sessions::record::valid_line(&serde_json::to_vec(&bad).unwrap()),
            "{}",
            expected["type"]
        );
    }
    // An unknown type, and an unknown field on the line itself.
    for bad in [
        json!({"v":1,"seq":1,"ts":now(),"prev":"0".repeat(64),"rec":{"type":"renamed","audit_seq":1}}),
        json!({"v":1,"seq":1,"ts":now(),"prev":"0".repeat(64),"rec":golden[5].1,"note":"x"}),
    ] {
        assert!(!andromeda_runtime::sessions::record::valid_line(
            &serde_json::to_vec(&bad).unwrap()
        ));
    }

    // A line and a checkpoint on disk.
    let v = volume();
    let w = writer(&v);
    written(
        &v,
        &w,
        SESSION,
        vec![opened(SESSION, None, 1), call(1, "allow", 2)],
    )
    .await;
    checkpoint_now(&v, &w, SESSION).await;
    w.shutdown().unwrap();
    let first: Value = serde_json::from_str(
        fs::read_to_string(events(&v, SESSION))
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        first,
        json!({"v":1,"seq":1,"ts":ts,"prev":"0".repeat(64),"rec":golden[0].1})
    );
    let dir = v.dirs.open_dir(SESSION.parse().unwrap());
    let cp: Value =
        serde_json::from_slice(&fs::read(dir.join("checkpoint.json")).unwrap()).unwrap();
    let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(
        keys(&cp),
        [
            "session",
            "state",
            "through_hash",
            "through_offset",
            "through_seq",
            "v"
        ]
    );
    assert_eq!(
        (&cp["v"], &cp["session"], &cp["through_seq"]),
        (&json!(1), &json!(SESSION), &json!(2))
    );
    assert_eq!(
        keys(&cp["state"]),
        [
            "active_at",
            "calls_total",
            "children",
            "client_ref",
            "closed",
            "confirmed",
            "created_at",
            "created_by",
            "envelope",
            "grant_usage",
            "id",
            "origin",
            "parent",
            "recent",
            "requested_mode",
            "rules_digest",
            "seq",
            "taint",
            "usage"
        ]
    );
    assert_eq!(cp["state"]["seq"], 2);
}

/// Two checkpoint writers at once each use a temporary file of their own.
#[tokio::test]
async fn concurrent_checkpoints_do_not_collide() {
    let v = volume();
    let w = writer(&v);
    written(&v, &w, SESSION, vec![opened(SESSION, None, 1)]).await;
    let id: SessionId = SESSION.parse().unwrap();
    let head = w.heads().await.unwrap()[&log_id(id)].clone();
    w.shutdown().unwrap();
    let (state, _) = v.dirs.read_open(id).unwrap();
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| v.dirs.write_checkpoint(&state, &head).unwrap());
        }
    });
    let leftovers = fs::read_dir(v.dirs.open_dir(id))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .count();
    assert_eq!(leftovers, 0);
    assert!(v.dirs.load(id).unwrap().from_checkpoint);
}

/// Re-review (#165): the closed-log check from the checkpoint written at
/// close (the session service's path) cuts a late record past the audit
/// tail and repairs a torn tail; without the checkpoint it starts from
/// genesis.
#[tokio::test]
async fn a_closed_log_is_checked_from_its_checkpoint() {
    let v = volume();
    let w = writer(&v);
    let id: SessionId = SESSION.parse().unwrap();
    written(
        &v,
        &w,
        SESSION,
        vec![opened(SESSION, None, 1), call(1, "allow", 2), closed(3)],
    )
    .await;
    // As the service closes: release the log, checkpoint at its head, move.
    let head = w.remove_log(log_id(id)).await.unwrap();
    let (state, _) = v.dirs.read_open(id).unwrap();
    v.dirs.write_checkpoint(&state, &head).unwrap();
    v.dirs.move_to_closed(id).unwrap();
    w.add_log(log_id(id), v.dirs.reopen_closed(id).unwrap())
        .await
        .unwrap();
    w.write(Txn {
        appends: vec![op(id, tainted(5), now())],
        durability: Durability::Sync,
    })
    .await
    .unwrap();
    w.remove_log(log_id(id)).await.unwrap();
    w.shutdown().unwrap();
    // A torn tail after the late record.
    let log = v.dirs.closed_dir(id).join("events.jsonl");
    let mut bytes = fs::read(&log).unwrap();
    bytes.extend_from_slice(b"{\"v\":1,\"seq\":5");
    fs::write(&log, bytes).unwrap();
    let (_, report) = v.dirs.recover(4).unwrap();
    assert_eq!(report.torn_tails, 1);
    assert_eq!(report.session_records_dropped, 1);
    assert_eq!(report.closed_trimmed.len(), 1);
    let state = v.dirs.load_closed(id).unwrap();
    assert_eq!(state.seq, 3);
    assert!(!state.taint.is_tainted());
    // A closed directory whose log is gone but whose checkpoint is not.
    fs::remove_file(&log).unwrap();
    let (_, report) = v.dirs.recover(100).unwrap();
    assert_eq!(report.sessions_corrupt, [id]);
    assert!(v.dirs.is_corrupt(id));
}

/// Re-review (#165): a session directory that cannot be inspected stops the
/// start; it is never taken for a ghost and deleted.
#[tokio::test]
async fn an_unreadable_session_directory_stops_the_start() {
    let v = volume();
    let w = writer(&v);
    written(&v, &w, SESSION, vec![opened(SESSION, None, 1)]).await;
    w.shutdown().unwrap();
    let dir = v.dirs.open_dir(SESSION.parse().unwrap());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::symlink_metadata(dir.join("events.jsonl")).is_ok() {
        // Running as root: permissions do not stop it.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }
    assert!(matches!(
        v.dirs.recover(100),
        Err(SessionStoreError::Io { .. } | SessionStoreError::Chain(_))
    ));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(dir.join("events.jsonl").exists());
    let (index, report) = v.dirs.recover(100).unwrap();
    assert_eq!(index.len(), 1);
    assert_eq!(report.ghosts, vec![]);
}

/// Review (#208): the link file of a `client_ref` is locked: its path is
/// `sessions/links/<sha256 hex of the reference>.json`, written 0600 in a
/// 0700 directory, and its fields are exactly these.
#[test]
fn the_link_file_is_golden() {
    use andromeda_runtime::sessions::RefLink;
    use sha2::Digest as _;
    let v = volume();
    let mut taint = andromeda_core::TaintState::default();
    taint
        .record(andromeda_core::TaintSource {
            kind: andromeda_core::TaintKind::Web,
            reference: "https://a.test/".into(),
            call: None,
            at: "2026-12-03T15:21:07Z".parse().unwrap(),
        })
        .unwrap();
    let link = RefLink {
        v: 1,
        client_ref: "lisa:sess_1".into(),
        predecessor: Some(SESSION.parse().unwrap()),
        closed_at: Some("2026-12-03T16:00:00Z".parse().unwrap()),
        taint,
        successor: Some(CHILD.parse().unwrap()),
    };
    v.dirs.write_link(&link).unwrap();
    let dir = v.paths.sessions_dir().join("links");
    let hex = |text: &[u8]| andromeda_core::encoding::hex::encode(&sha2::Sha256::digest(text));
    let name = format!("{}.json", hex(b"lisa:sess_1"));
    let path = dir.join(&name);
    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let stored: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        stored,
        json!({"v":1,"client_ref":"lisa:sess_1","predecessor":SESSION,
               "closed_at":"2026-12-03T16:00:00Z",
               "taint":{"sources":[{"kind":"web","reference":"https://a.test/","call":null,
                                    "at":"2026-12-03T15:21:07Z"}],"dropped":0},
               "successor":CHILD})
    );
    assert_eq!(v.dirs.read_link("lisa:sess_1").unwrap(), Some(link));
    // The holder marker before the first close under a reference.
    let marker = RefLink::first("lisa:sess_2", CHILD.parse().unwrap());
    v.dirs.write_link(&marker).unwrap();
    let path2 = dir.join(format!("{}.json", hex(b"lisa:sess_2")));
    let stored: Value = serde_json::from_slice(&fs::read(&path2).unwrap()).unwrap();
    assert_eq!(
        stored,
        json!({"v":1,"client_ref":"lisa:sess_2","predecessor":null,"closed_at":null,
               "taint":{"sources":[],"dropped":0},"successor":CHILD})
    );
    assert_eq!(marker.lost_holder(), Some(CHILD.parse().unwrap()));
    // Another reference's link under this name is refused (fail closed).
    fs::rename(&path, dir.join(format!("{}.json", hex(b"other")))).unwrap();
    assert!(v.dirs.read_link("other").is_err());
}

// `parse_line` (#406 review follow-up): a session line read straight into
// its record when `type` comes first, the derived (internally tagged)
// `Deserialize` deciding everything else. The two must accept and reject
// exactly the same lines: checked against the derived read, kept here as
// the oracle, over real lines of every record kind and a fixed-seed
// corpus of their corruptions.

/// A deterministic generator for the corpus (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
}

/// An object as its ordered fields, keys and values as JSON text, so the
/// corpus can reorder, repeat and drop fields (which `Value` cannot hold).
fn fields_of(object: &Value) -> Vec<(String, String)> {
    object
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (Value::from(k.as_str()).to_string(), v.to_string()))
        .collect()
}

fn object_of(fields: &[(String, String)]) -> String {
    let inner: Vec<String> = fields.iter().map(|(k, v)| format!("{k}:{v}")).collect();
    format!("{{{}}}", inner.join(","))
}

/// `line` with its own fields in written order and `rec` as given.
fn with_rec(line: &Value, rec: &str) -> String {
    format!(
        r#"{{"v":{},"seq":{},"ts":{},"prev":{},"rec":{rec}}}"#,
        line["v"], line["seq"], line["ts"], line["prev"]
    )
}

/// The corpus for one real line: the line, truncations, byte changes, and
/// structural changes to its record and to the line around it.
#[allow(clippy::too_many_lines)] // one list of cases
fn corpus_of(real: &str, rng: &mut Rng) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![real.as_bytes().to_vec()];
    let bytes = real.as_bytes();
    let step = (bytes.len() / 48).max(1);
    for cut in (0..bytes.len()).step_by(step).chain([bytes.len() - 1]) {
        out.push(bytes[..cut].to_vec());
    }
    let noise = [
        b'{', b'}', b'"', b',', b':', b'0', b'a', b' ', b'\\', b'[', 0xff,
    ];
    for _ in 0..48 {
        let mut changed = bytes.to_vec();
        let at = rng.below(changed.len());
        changed[at] = noise[rng.below(noise.len())];
        out.push(changed);
    }
    let line: Value = serde_json::from_str(real).unwrap();
    let all = fields_of(&line["rec"]);
    let ty = all.iter().find(|(k, _)| k == r#""type""#).unwrap().clone();
    let rest: Vec<(String, String)> = all
        .iter()
        .filter(|(k, _)| k != r#""type""#)
        .cloned()
        .collect();
    let first = |fields: &[(String, String)]| {
        let mut f = vec![ty.clone()];
        f.extend_from_slice(fields);
        f
    };
    let mut recs: Vec<String> = Vec::new();
    // `type` at every position, repeated, missing, with other values.
    for k in 0..=rest.len() {
        let mut f = rest.clone();
        f.insert(k, ty.clone());
        recs.push(object_of(&f));
    }
    let mut twice = first(&rest);
    twice.push(ty.clone());
    recs.push(object_of(&twice));
    let mut other = first(&rest);
    other.push((ty.0.clone(), r#""closed""#.into()));
    recs.push(object_of(&other));
    recs.push(object_of(&rest));
    for value in [
        r#""Call""#,
        r#""unknown""#,
        r#""call ""#,
        "0",
        "1",
        "6",
        "7",
        "null",
        "{}",
        "[]",
        "true",
    ] {
        recs.push(object_of(&first_with(&ty, value, &rest)));
    }
    // Unknown fields before `type`, after it, at the end.
    let unknown = (r#""unknown""#.to_owned(), "1".to_owned());
    let mut f = vec![unknown.clone()];
    f.extend(first(&rest));
    recs.push(object_of(&f));
    let mut f = first(&rest);
    f.insert(1, unknown.clone());
    recs.push(object_of(&f));
    let mut f = first(&rest);
    f.push(unknown.clone());
    recs.push(object_of(&f));
    // Each field missing, repeated, or of another type.
    for i in 0..rest.len() {
        let mut f = rest.clone();
        f.remove(i);
        recs.push(object_of(&first(&f)));
        let mut f = rest.clone();
        f.push(rest[i].clone());
        recs.push(object_of(&first(&f)));
        for value in [
            r#""x""#,
            "0",
            "-1",
            "1.5",
            "null",
            "[]",
            "{}",
            "true",
            "18446744073709551616",
        ] {
            let mut f = rest.clone();
            value.clone_into(&mut f[i].1);
            recs.push(object_of(&first(&f)));
        }
        // An unknown field inside an object value (the envelope, a grant
        // list's first grant, the decision, ...).
        if rest[i].1.starts_with('{') && rest[i].1.len() > 2 {
            let mut f = rest.clone();
            f[i].1 = format!(r#"{{"unknown":1,{}"#, &rest[i].1[1..]);
            recs.push(object_of(&first(&f)));
        }
        if let Some(grants) = rest[i].1.find(r#""grants":[{"#) {
            let mut f = rest.clone();
            let at = grants + r#""grants":[{"#.len();
            f[i].1 = format!(r#"{}"unknown":1,{}"#, &rest[i].1[..at], &rest[i].1[at..]);
            recs.push(object_of(&first(&f)));
        }
    }
    // An escaped key, and whitespace.
    let mut f = first(&rest);
    f[0].0 = r#""type""#.into();
    recs.push(object_of(&f));
    let spaced: Vec<String> = first(&rest)
        .iter()
        .map(|(k, v)| format!(" {k} : {v} "))
        .collect();
    recs.push(format!("{{ {} }}", spaced.join(" , ")));
    out.extend(recs.iter().map(|r| with_rec(&line, r).into_bytes()));
    // The line around the record.
    let rec = object_of(&first(&rest));
    for text in [
        format!(
            r#"{{"v":{},"seq":{},"ts":{},"prev":{},"rec":{rec},"unknown":1}}"#,
            line["v"], line["seq"], line["ts"], line["prev"]
        ),
        format!(
            r#"{{"rec":{rec},"v":{},"seq":{},"ts":{},"prev":{}}}"#,
            line["v"], line["seq"], line["ts"], line["prev"]
        ),
        format!(
            r#"{{"v":{},"seq":{},"seq":{},"ts":{},"prev":{},"rec":{rec}}}"#,
            line["v"], line["seq"], line["seq"], line["ts"], line["prev"]
        ),
        format!(
            r#"{{"v":{},"seq":{},"ts":{},"prev":{}}}"#,
            line["v"], line["seq"], line["ts"], line["prev"]
        ),
        format!(
            r#"{{"v":2,"seq":{},"ts":{},"prev":{},"rec":{rec}}}"#,
            line["seq"], line["ts"], line["prev"]
        ),
        format!(
            r#"{{"v":{},"seq":"1","ts":{},"prev":{},"rec":{rec}}}"#,
            line["v"], line["ts"], line["prev"]
        ),
        format!(
            r#"{{"v":{},"seq":{},"ts":{},"prev":{},"rec":[]}}"#,
            line["v"], line["seq"], line["ts"], line["prev"]
        ),
        format!(
            r#"{{"v":{},"seq":{},"ts":{},"prev":{},"rec":null}}"#,
            line["v"], line["seq"], line["ts"], line["prev"]
        ),
        format!(
            r#"{{"v":{},"seq":{},"ts":{},"prev":{},"rec":{rec}}} trailing"#,
            line["v"], line["seq"], line["ts"], line["prev"]
        ),
    ] {
        out.push(text.into_bytes());
    }
    out
}

fn first_with(
    ty: &(String, String),
    value: &str,
    rest: &[(String, String)],
) -> Vec<(String, String)> {
    let mut f = vec![(ty.0.clone(), value.to_owned())];
    f.extend_from_slice(rest);
    f
}

/// Real lines of every record kind, as the writer writes them: a session
/// with each record (an envelope of 256 grants, calls allowed, denied and
/// asked, a confirmation, an outcome, an execution, a taint, a re-issue,
/// the close); then the session records of the golden files (re-encoded,
/// so their fields are in another order). How many were written.
async fn real_lines() -> (Vec<String>, usize) {
    let v = volume();
    let w = writer(&v);
    let id = "7979a783-3202-4c37-81e0-5504bb5f00c8".to_owned();
    let SessionRec::Opened(mut first) = opened(&id, None, 1) else {
        unreachable!()
    };
    first.envelope.grants = (0..256)
        .map(|n| {
            serde_json::from_value(json!({
                "id": format!("7979a783-3202-4c37-8300-{n:012x}"),
                "resource": {"type": "files", "root": "/workspace", "access": "read"},
                "issued_to": "harness", "session": id,
                "issued_at": "2026-12-03T00:00:00Z", "expires_at": null,
                "confirmation": "never", "budget": null,
                "source": {"from": "generation", "generation": 1},
                "signature": {"key_id": "kernel", "sig": "ab".repeat(64)}}))
            .unwrap()
        })
        .collect();
    let executed = SessionRec::Executed(
        serde_json::from_value(
            json!({"call": call_id(1), "exec": "7979a783-3202-4c37-8400-000000000001"}),
        )
        .unwrap(),
    );
    written(
        &v,
        &w,
        &id,
        vec![
            SessionRec::Opened(first),
            call(1, "allow", 2),
            decided(2, "deny", 3),
            decided(3, "ask", 4),
            confirming(4, 1, 5),
            outcome(1, 6),
            executed,
            tainted(7),
            resigned(8),
            closed(9),
        ],
    )
    .await;
    w.shutdown().unwrap();
    let mut lines: Vec<String> = fs::read_to_string(events(&v, &id))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let written_lines = lines.len();
    let golden = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden");
    for entry in fs::read_dir(golden).unwrap() {
        for text in fs::read_to_string(entry.unwrap().path()).unwrap().lines() {
            let Ok(value) = serde_json::from_str::<Value>(text) else {
                continue;
            };
            collect_session_lines(&value, &mut lines);
        }
    }
    (lines, written_lines)
}

/// `call` with a denying or asking decision, which carries a reason.
fn decided(n: u32, effect: &str, audit_seq: u64) -> SessionRec {
    let SessionRec::Call(mut rec) = call(n, "allow", audit_seq) else {
        unreachable!()
    };
    rec.charges.clear();
    rec.newly_confirmed.clear();
    rec.decision = serde_json::from_value(json!({"call": call_id(n), "effect": effect,
        "risk": "l3_external_side_effect",
        "reasons": [{"code": if effect == "deny" { "no_grant" } else { "mode_ask_mutating" },
                     "message": "the reason"}],
        "approval": (effect == "ask").then_some("7979a783-3202-4c37-8500-000000000001"),
        "constraints": null, "audit_seq": audit_seq}))
    .unwrap();
    SessionRec::Call(rec)
}

/// Every object in `value` shaped as a session line.
fn collect_session_lines(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(o) => {
            if ["v", "seq", "ts", "prev", "rec"]
                .iter()
                .all(|k| o.contains_key(*k))
            {
                out.push(value.to_string());
            }
            o.values().for_each(|v| collect_session_lines(v, out));
        }
        Value::Array(a) => a.iter().for_each(|v| collect_session_lines(v, out)),
        _ => {}
    }
}

/// `parse_line` accepts and rejects exactly what the derived read does,
/// with the same value or the same error, over real lines of every record
/// kind and their corruptions; whatever its direct read takes, the derived
/// read takes too, the same; and it takes every line the crate writes.
#[tokio::test]
async fn the_direct_line_parse_is_the_derived_one() {
    use andromeda_runtime::sessions::{parse_line, parse_line_direct};
    let (real, written_lines) = real_lines().await;
    assert_eq!(written_lines, 10);
    assert!(real.len() > written_lines, "the golden records too");
    for line in &real[..written_lines] {
        assert!(
            parse_line_direct(line.as_bytes()).is_ok(),
            "the direct read takes every written line: {}",
            &line[..line.len().min(200)]
        );
    }
    let mut rng = Rng(0x00c0_ffee_1234_5678);
    let (mut inputs, mut direct, mut accepted) = (0, 0, 0);
    for line in &real {
        for input in corpus_of(line, &mut rng) {
            inputs += 1;
            let oracle = serde_json::from_slice::<SessionLine>(&input);
            let parsed = parse_line(&input);
            let shown = || String::from_utf8_lossy(&input[..input.len().min(300)]).into_owned();
            match (&oracle, &parsed) {
                (Ok(a), Ok(b)) => {
                    accepted += 1;
                    assert_eq!(a, b, "{}", shown());
                }
                (Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string(), "{}", shown()),
                _ => panic!("oracle {oracle:?} parsed {parsed:?}: {}", shown()),
            }
            if let Ok(d) = parse_line_direct(&input) {
                direct += 1;
                assert_eq!(
                    oracle.as_ref().ok(),
                    Some(&d),
                    "taken directly: {}",
                    shown()
                );
            }
        }
    }
    // The corpus reaches both sides: lines the direct read takes beyond the
    // real ones (whitespace, the escaped key), and many it leaves.
    assert!(inputs > 2_000, "{inputs}");
    assert!(direct > written_lines, "{direct}");
    assert!(accepted > direct, "{accepted} {direct}");
}

/// #441 review: `find_newest` (`GET ?calls=n` past the window) shows a
/// call decided again once, at the newest place, as a new entry: without
/// the outcome its earlier decision had, with the one reported after it.
/// Call 4 (reported) is decided again 45 calls later, after it left a
/// window of 40; call 46 (reported) while still in it, and reported
/// again. For each `n` the answer is what a fold whose window kept `n`
/// shows (`keep_newest`, the read it replaced), and for `n` = 40 the order
/// is spelled out.
#[tokio::test]
async fn find_newest_shows_a_call_decided_again_once_at_the_newest_place() {
    use andromeda_runtime::sessions::RecentCallView;
    let v = volume();
    let w = writer(&v);
    let mut records = vec![opened(SESSION, None, 1)];
    let mut audit_seq = 1;
    let mut next = || {
        audit_seq += 1;
        audit_seq
    };
    for n in 0..50 {
        records.push(call(n, "allow", next()));
        if n % 2 == 0 {
            records.push(outcome(n, next()));
        }
    }
    records.push(call(4, "allow", next()));
    records.push(call(46, "allow", next()));
    records.push(outcome(46, next()));
    for n in 50..53 {
        records.push(call(n, "allow", next()));
    }
    let seq = u64::try_from(records.len()).unwrap();
    written(&v, &w, SESSION, records.clone()).await;
    w.shutdown().unwrap();
    let id: SessionId = SESSION.parse().unwrap();
    for n in [RECENT_CALLS, 40, 200] {
        let mut state = SessionState::first(&line(1, records[0].clone())).unwrap();
        state.keep_newest(n);
        for (rec, at) in records[1..].iter().zip(2..) {
            state.apply(&line(at, rec.clone())).unwrap();
        }
        let folded: Vec<RecentCallView> = state.recent.newest(n).map(RecentCallView::of).collect();
        assert_eq!(v.dirs.find_newest(id, n, seq).unwrap(), folded, "n = {n}");
    }
    let read = v.dirs.find_newest(id, 40, seq).unwrap();
    let shown: Vec<(String, bool)> = read
        .iter()
        .map(|c| (c.call.to_string(), c.outcome.is_some()))
        .collect();
    let want: Vec<(String, bool)> = [52, 51, 50, 46, 4]
        .into_iter()
        .chain((14..50).rev().filter(|n| *n != 46))
        // Reported: the even calls before 50, but call 4's report was
        // for its earlier decision.
        .map(|n| (call_id(n), n < 50 && n != 4 && n % 2 == 0))
        .collect();
    assert_eq!(shown, want);
}

/// #406 review follow-up: the whole-log lookups fold only what their answer
/// needs (the envelope in force and the one call, or the newest calls),
/// not the session's state; they still refuse a log that is no session: a
/// second `opened`, or a first line that is not `opened` (each as the full
/// fold refused it), so the log is corrupt there as before.
#[tokio::test]
async fn whole_log_lookups_still_refuse_a_log_that_is_no_session() {
    let v = volume();
    let w = writer(&v);
    let (twice, headless) = (
        "7979a783-3202-4c37-81e0-5504bb5f00d1".to_owned(),
        "7979a783-3202-4c37-81e0-5504bb5f00d2".to_owned(),
    );
    written(
        &v,
        &w,
        &twice,
        vec![
            opened(&twice, None, 1),
            call(1, "allow", 2),
            opened(&twice, None, 3),
        ],
    )
    .await;
    written(
        &v,
        &w,
        &headless,
        vec![opened(&headless, None, 4), call(2, "allow", 5)],
    )
    .await;
    w.shutdown().unwrap();
    // `headless` without its `opened` line, re-chained from genesis.
    let path = events(&v, &headless);
    let lines: Vec<String> = fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let mut rest: Value = serde_json::from_str(&lines[1]).unwrap();
    rest["seq"] = json!(1);
    rest["prev"] = json!("0".repeat(64));
    fs::write(&path, rest.to_string() + "\n").unwrap();
    let corrupt =
        |r: Result<(), SessionStoreError>| matches!(r, Err(SessionStoreError::Corrupt { .. }));
    let id = |s: &str| -> SessionId { s.parse().unwrap() };
    let call_of = |n: u32| -> andromeda_core::CallId { call_id(n).parse().unwrap() };
    assert!(corrupt(
        v.dirs.find_call(id(&twice), call_of(1), 3).map(|_| ())
    ));
    assert!(corrupt(v.dirs.find_newest(id(&twice), 200, 3).map(|_| ())));
    assert!(corrupt(
        v.dirs
            .find_call_building(id(&twice), call_of(1), 3)
            .map(|_| ())
    ));
    assert!(corrupt(
        v.dirs.find_call(id(&headless), call_of(2), 1).map(|_| ())
    ));
    assert!(corrupt(
        v.dirs.find_newest(id(&headless), 200, 1).map(|_| ())
    ));
}
