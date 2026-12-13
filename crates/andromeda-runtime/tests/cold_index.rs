//! The per-session call index (T03 §4.4.6, release item 18): a lookup of a
//! call that left the memory window reads only the blocks that name it and
//! the unsealed tail, each checked against hashes the kernel holds; the
//! sidecar of call IDs is a cache that never decides on its own.
//!
//! Blocks of 16 records here (1 024 in production), so 100 calls make six
//! sealed blocks and a tail.

mod support;

use std::path::{Path, PathBuf};

use andromeda_core::audit::previous_line_hash;
use andromeda_core::{CallId, CallRequest, Decision, Principal, SessionId, SessionOrigin};
use andromeda_runtime::sessions::callindex::Lookup;
use andromeda_runtime::sessions::{SessionError, SessionView};
use serde_json::Value;
use support::kernel::{Boot, Kernel, now, paths, run_tests};

const BLOCK: u64 = 16;
const CALLS: usize = 100;

fn boot() -> Boot {
    Boot {
        call_block: BLOCK,
        ..Boot::default()
    }
}

async fn start(home: &Path) -> Kernel {
    Kernel::start(&paths(home), &boot()).await.unwrap()
}

/// A session with `n` allowed calls: its id and each call's request and
/// decision, oldest first.
async fn session(k: &Kernel, n: usize) -> (SessionId, Vec<(CallRequest, Decision)>) {
    let id = k.create(SessionOrigin::Interactive).await;
    let mut calls = Vec::new();
    for _ in 0..n {
        let req = run_tests(CallId::new());
        let d = k
            .svc
            .authorize(Principal::Harness, id, req.clone(), now())
            .await
            .unwrap();
        calls.push((req, d));
    }
    (id, calls)
}

fn events(k: &Kernel, id: SessionId) -> PathBuf {
    k.dirs.open_dir(id).join("events.jsonl")
}

fn block_file(k: &Kernel, id: SessionId, n: usize) -> PathBuf {
    k.dirs
        .open_dir(id)
        .join("calls")
        .join(format!("{n:06}.idx"))
}

fn read_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn write_lines(path: &Path, lines: &[String]) {
    std::fs::write(path, lines.join("\n") + "\n").unwrap();
}

/// The index (0-based) of the line holding `call`'s `call` record.
fn line_of(lines: &[String], call: CallId) -> usize {
    let needle = format!("\"call\":\"{call}\"");
    lines
        .iter()
        .position(|l| l.contains("\"type\":\"call\"") && l.contains(&needle))
        .expect("the call's record")
}

/// One character of the line's `request_digest` changed: still a valid
/// record of the same length, not the bytes the kernel wrote.
fn tampered(line: &str) -> String {
    let at = line.find("\"request_digest\":\"").unwrap() + "\"request_digest\":\"".len();
    let mut bytes = line.as_bytes().to_vec();
    bytes[at] = if bytes[at] == b'a' { b'b' } else { b'a' };
    String::from_utf8(bytes).unwrap()
}

/// Asked again, a call long out of the window gets its own decision back.
async fn replays(k: &Kernel, id: SessionId, call: &(CallRequest, Decision)) {
    let again = k
        .svc
        .authorize(Principal::Harness, id, call.0.clone(), now())
        .await
        .unwrap();
    assert_eq!(again, call.1, "the stored decision, from the log");
}

async fn is_corrupt(k: &Kernel, id: SessionId, call: &(CallRequest, Decision)) {
    let asked = k
        .svc
        .authorize(Principal::Harness, id, call.0.clone(), now())
        .await;
    assert!(
        matches!(asked, Err(SessionError::NotFound(s)) if s == id),
        "set aside: {asked:?}"
    );
    assert_eq!(
        k.svc.get(Principal::Operator, id, 20).await.unwrap(),
        SessionView::Corrupt { id }
    );
}

/// The `session.index_rebuilt` records so far, oldest first.
async fn rebuilt_records(k: &Kernel) -> Vec<Value> {
    k.writer.flush().await.unwrap();
    let mut records = Vec::new();
    for entry in std::fs::read_dir(k.paths.audit_dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "jsonl") {
            for line in read_lines(&path) {
                let r: Value = serde_json::from_str(&line).unwrap();
                if r["kind"] == "session.index_rebuilt" {
                    records.push(r);
                }
            }
        }
    }
    records.sort_by_key(|r| r["seq"].as_u64());
    records
}

/// Lookups through the index answer exactly as the full genesis scan does:
/// for calls long out of the window (in sealed blocks and in the tail), and
/// for IDs the log never had (what a filter false positive asks).
#[tokio::test]
async fn the_index_answers_as_the_full_scan() {
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (id, calls) = session(&k, CALLS).await;
    // opened + 100 calls = 101 records: six sealed blocks, a tail of 5.
    for n in 0..6 {
        assert!(block_file(&k, id, n).is_file(), "block {n} sealed");
    }
    assert!(!block_file(&k, id, 6).exists());
    let (_, builder) = k.dirs.find_call_building(id, CallId::new()).unwrap();
    let index = builder.index().unwrap();
    let session_dir = k.dirs.open_dir(id);
    let asked: Vec<CallId> = calls
        .iter()
        .map(|(r, _)| r.call)
        .chain((0..20).map(|_| CallId::new()))
        .collect();
    for call in asked {
        assert_eq!(
            index.lookup(&session_dir, call).unwrap(),
            Lookup::Answer(k.dirs.find_call(id, call).unwrap().map(Box::new)),
            "{call}"
        );
    }
    for call in &calls[..CALLS - 32] {
        replays(&k, id, call).await;
    }
    k.stop().await;
}

/// A missing sidecar (what a crash before its rename leaves) gives no
/// answer on its own: the verified full scan answers, the sidecar is
/// written again, and nothing is audited.
#[tokio::test]
async fn a_missing_sidecar_is_rebuilt_from_the_verified_log_silently() {
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (id, calls) = session(&k, CALLS).await;
    std::fs::remove_dir_all(k.dirs.open_dir(id).join("calls")).unwrap();
    replays(&k, id, &calls[0]).await;
    for n in 0..6 {
        assert!(block_file(&k, id, n).is_file(), "block {n} written again");
    }
    replays(&k, id, &calls[40]).await;
    assert_eq!(rebuilt_records(&k).await, Vec::<Value>::new());
    k.stop().await;
}

/// A sidecar block that does not hash to the kernel's value never decides,
/// least of all "unknown": the verified full scan answers (found here; at
/// the index, an ID never issued gets no answer from it, and the scan says
/// unknown), the session keeps serving, and each mismatch is audited with a
/// running count for the session.
#[tokio::test]
async fn a_mismatched_sidecar_never_decides_and_is_counted() {
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (id, calls) = session(&k, CALLS).await;
    let session_dir = k.dirs.open_dir(id);
    let (_, builder) = k.dirs.find_call_building(id, CallId::new()).unwrap();
    let index = builder.index().unwrap();

    // Block 0 without the first call's ID: a valid-looking list that would
    // say "unknown" if it were believed.
    let first = calls[0].0.call;
    let key = uuid::Uuid::parse_str(&first.to_string())
        .unwrap()
        .into_bytes();
    let held = std::fs::read(block_file(&k, id, 0)).unwrap();
    let without: Vec<u8> = held
        .as_chunks::<16>()
        .0
        .iter()
        .filter(|c| **c != key)
        .flatten()
        .copied()
        .collect();
    assert_eq!(without.len() + 16, held.len());
    std::fs::write(block_file(&k, id, 0), &without).unwrap();
    for call in [first, CallId::new()] {
        assert_eq!(
            index.lookup(&session_dir, call).unwrap(),
            Lookup::Sidecar {
                mismatched: 1,
                missing: 0
            },
            "no answer from a mismatched sidecar"
        );
    }
    assert_eq!(k.dirs.find_call(id, CallId::new()).unwrap(), None);

    replays(&k, id, &calls[0]).await;
    assert_eq!(
        std::fs::read(block_file(&k, id, 0)).unwrap(),
        held,
        "rewritten"
    );
    let records = rebuilt_records(&k).await;
    assert_eq!(records.len(), 1, "{records:?}");
    let r = &records[0];
    assert_eq!(r["session"], id.to_string());
    assert_eq!(r["data"]["session"], id.to_string());
    assert_eq!(r["data"]["count"], 1);
    assert_eq!(r["data"]["reason"], "sidecar_mismatch");
    assert_eq!(r["data"]["blocks"], 1);
    assert_eq!(
        r["summary"],
        "index sidecar mismatch #1: rebuilt from the verified log"
    );
    replays(&k, id, &calls[1]).await;
    assert_eq!(rebuilt_records(&k).await.len(), 1, "once rebuilt, believed");
    // Still in service.
    k.svc
        .authorize(Principal::Harness, id, run_tests(CallId::new()), now())
        .await
        .unwrap();

    std::fs::write(block_file(&k, id, 2), b"not a list").unwrap();
    replays(&k, id, &calls[35]).await;
    let records = rebuilt_records(&k).await;
    assert_eq!(records.len(), 2);
    assert_eq!(records[1]["data"]["count"], 2, "the running count");
    k.stop().await;
}

/// A record changed in a block the lookup reads: the log no longer matches
/// the kernel's hashes, so the session is set aside (`Corrupt`), never
/// answered from the changed bytes.
#[tokio::test]
async fn tampering_in_a_block_the_lookup_reads_gives_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (id, calls) = session(&k, CALLS).await;
    let path = events(&k, id);
    let mut lines = read_lines(&path);
    let at = line_of(&lines, calls[0].0.call);
    lines[at] = tampered(&lines[at]);
    write_lines(&path, &lines);
    is_corrupt(&k, id, &calls[0]).await;
    k.stop().await;
}

/// The same block rewritten to be consistent in itself (each `prev` the
/// hash of the changed line before it): only the hash the kernel holds for
/// the block's end catches it, and it does. Nothing about a block is taken
/// from the file.
#[tokio::test]
async fn a_block_rewritten_to_its_own_hashes_is_still_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (id, calls) = session(&k, CALLS).await;
    let path = events(&k, id);
    let mut lines = read_lines(&path);
    let at = line_of(&lines, calls[0].0.call);
    let block_end = usize::try_from(BLOCK).unwrap(); // lines 0..16: block 0
    assert!(at < block_end);
    lines[at] = tampered(&lines[at]);
    for n in at + 1..block_end {
        let old: Value = serde_json::from_str(&lines[n]).unwrap();
        let prev = previous_line_hash(lines[n - 1].as_bytes());
        lines[n] = lines[n].replace(old["prev"].as_str().unwrap(), &prev);
    }
    write_lines(&path, &lines);
    is_corrupt(&k, id, &calls[0]).await;
    k.stop().await;
}

/// The unsealed tail is checked up to the last record the kernel's writer
/// acknowledged: a change to that last line (no line after it to notice)
/// is caught by a lookup, which always reads the tail.
#[tokio::test]
async fn the_tail_ends_at_the_last_record_the_kernel_wrote() {
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (id, calls) = session(&k, CALLS).await;
    let path = events(&k, id);
    let mut lines = read_lines(&path);
    let last = lines.len() - 1;
    lines[last] = tampered(&lines[last]);
    write_lines(&path, &lines);
    is_corrupt(&k, id, &calls[0]).await;
    k.stop().await;
}

/// A record changed in a block the lookup does not read is not its
/// concern: the answer is still right (every byte of it verified). The
/// next full read catches it (`GET ?calls=` past the window folds the log
/// from genesis), and so does startup recovery.
#[tokio::test]
async fn tampering_in_an_unread_block_is_caught_by_a_full_read_and_at_start() {
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (a, a_calls) = session(&k, CALLS).await;
    let (b, b_calls) = session(&k, CALLS).await;
    for (id, calls) in [(a, &a_calls), (b, &b_calls)] {
        let path = events(&k, id);
        let mut lines = read_lines(&path);
        // calls[40] is in block 2 (lines 32..48); calls[0] in block 0.
        let at = line_of(&lines, calls[40].0.call);
        assert!((32..48).contains(&at));
        lines[at] = tampered(&lines[at]);
        write_lines(&path, &lines);
        replays(&k, id, &calls[0]).await;
    }
    let full_read = k.svc.get(Principal::Operator, a, 200).await;
    assert!(
        matches!(full_read, Err(SessionError::NotFound(s)) if s == a),
        "a full read sets it aside: {full_read:?}"
    );
    assert_eq!(
        k.svc.get(Principal::Operator, a, 20).await.unwrap(),
        SessionView::Corrupt { id: a }
    );
    k.stop().await;
    let k = start(dir.path()).await;
    assert_eq!(
        k.svc.get(Principal::Operator, b, 20).await.unwrap(),
        SessionView::Corrupt { id: b },
        "startup recovery"
    );
    k.stop().await;
}

/// After a restart the anchors come from startup recovery's own genesis
/// pass: a lookup uses them (a change made after the start in a block it
/// does not read goes unseen, which a full scan would have caught), and
/// still answers right.
#[tokio::test]
async fn after_a_restart_lookups_use_the_anchors_from_startup() {
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (id, calls) = session(&k, CALLS).await;
    k.stop().await;
    let k = start(dir.path()).await;
    let path = events(&k, id);
    let mut lines = read_lines(&path);
    let at = line_of(&lines, calls[40].0.call);
    lines[at] = tampered(&lines[at]);
    write_lines(&path, &lines);
    replays(&k, id, &calls[0]).await;
    replays(&k, id, &calls[20]).await;
    k.stop().await;
}

/// The whole log rewritten from a changed record to its end, every `prev`
/// recomputed, so a genesis check alone passes; and the sidecar gone, so
/// the lookup falls back to the full scan. The scan's anchors are compared
/// with the ones the kernel holds, which the rewrite cannot match: the
/// session is set aside, never answered from the rewritten log.
#[tokio::test]
async fn a_log_rewritten_to_its_end_fails_the_kernels_anchors_in_the_full_scan() {
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (id, calls) = session(&k, CALLS).await;
    let path = events(&k, id);
    let mut lines = read_lines(&path);
    let at = line_of(&lines, calls[0].0.call);
    lines[at] = tampered(&lines[at]);
    for n in at + 1..lines.len() {
        let old: Value = serde_json::from_str(&lines[n]).unwrap();
        let prev = previous_line_hash(lines[n - 1].as_bytes());
        lines[n] = lines[n].replace(old["prev"].as_str().unwrap(), &prev);
    }
    write_lines(&path, &lines);
    std::fs::remove_dir_all(k.dirs.open_dir(id).join("calls")).unwrap();
    assert!(
        k.dirs.find_call(id, calls[0].0.call).is_ok(),
        "a genesis check alone passes"
    );
    is_corrupt(&k, id, &calls[0]).await;
    k.stop().await;
}
