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

/// The seq the log of `id` ends at (the session's, while nothing is
/// rewritten): what the store's full reads check the log against.
fn head_seq(k: &Kernel, id: SessionId) -> u64 {
    let lines = read_lines(&events(k, id));
    let last: Value = serde_json::from_str(lines.last().unwrap()).unwrap();
    last["seq"].as_u64().unwrap()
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
    let (_, builder) = k
        .dirs
        .find_call_building(id, CallId::new(), head_seq(&k, id))
        .unwrap();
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
            Lookup::Answer(
                k.dirs
                    .find_call(id, call, head_seq(&k, id))
                    .unwrap()
                    .map(Box::new)
            ),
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

/// A sidecar that is not a regular file never hangs or misleads a lookup
/// (#454 review follow-up): a FIFO planted at a block's path is opened
/// non-blocking and counted as a mismatch, a symbolic link is not followed,
/// and the verified full scan answers and writes both blocks back as
/// regular files, leaving the link's target untouched.
#[cfg(unix)]
#[tokio::test]
async fn a_sidecar_that_is_not_a_regular_file_is_a_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (id, calls) = session(&k, CALLS).await;
    let fifo = block_file(&k, id, 0);
    std::fs::remove_file(&fifo).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success(), "mkfifo");
    // A link to a copy of block 1's own list: followed, it would look right.
    let link = block_file(&k, id, 1);
    let target = dir.path().join("elsewhere.idx");
    std::fs::copy(&link, &target).unwrap();
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let before = std::fs::read(&target).unwrap();
    let looked_up = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        replays(&k, id, &calls[0]).await;
        replays(&k, id, &calls[20]).await;
    })
    .await;
    if looked_up.is_err() {
        // A reader stuck opening the FIFO would keep the runtime from
        // shutting down: open the writing end to release it, so a
        // regression fails here instead of hanging the test.
        let _ = std::fs::OpenOptions::new().write(true).open(&fifo);
        panic!("a lookup hung on a non-regular sidecar");
    }
    for n in [0, 1] {
        let meta = std::fs::symlink_metadata(block_file(&k, id, n)).unwrap();
        assert!(meta.is_file(), "block {n} written back as a regular file");
    }
    assert_eq!(
        std::fs::read(&target).unwrap(),
        before,
        "the link's target is untouched"
    );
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
    let (_, builder) = k
        .dirs
        .find_call_building(id, CallId::new(), head_seq(&k, id))
        .unwrap();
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
    assert_eq!(
        k.dirs
            .find_call(id, CallId::new(), head_seq(&k, id))
            .unwrap(),
        None
    );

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
        k.dirs
            .find_call(id, calls[0].0.call, head_seq(&k, id))
            .is_ok(),
        "a genesis check alone passes"
    );
    is_corrupt(&k, id, &calls[0]).await;
    k.stop().await;
}

/// Every line of `lines` after `at` re-chained to the one before it, so
/// the log stays consistent in itself from genesis.
fn rechain(lines: &mut [String], from: usize) {
    for n in from..lines.len() {
        let old: Value = serde_json::from_str(&lines[n]).unwrap();
        let prev = previous_line_hash(lines[n - 1].as_bytes());
        lines[n] = lines[n].replace(old["prev"].as_str().unwrap(), &prev);
    }
}

/// #406 review 1: a session evicted from memory while idle keeps its
/// kernel-held anchors (parked in the index, as startup recovery's are), so
/// the next load looks up through them, not a full scan: a log rewritten to
/// its end after the eviction (a genesis check alone would pass) is caught.
#[tokio::test]
async fn an_evicted_session_reloads_with_its_anchors() {
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (id, calls) = session(&k, CALLS).await;
    let report = k
        .svc
        .maintain(now() + chrono::TimeDelta::hours(1))
        .await
        .unwrap();
    assert!(report.evicted.contains(&id), "{report:?}");
    let path = events(&k, id);
    let mut lines = read_lines(&path);
    let at = line_of(&lines, calls[0].0.call);
    lines[at] = tampered(&lines[at]);
    rechain(&mut lines, at + 1);
    write_lines(&path, &lines);
    assert!(
        k.dirs
            .find_call(id, calls[0].0.call, head_seq(&k, id))
            .is_ok(),
        "a genesis check passes"
    );
    is_corrupt(&k, id, &calls[0]).await;
    k.stop().await;
}

/// #406 review 2: the envelope a block starts under drives a call's
/// generation and posture (what #309's staleness reads). A `resigned`
/// record inside a block, as the last record of one, and as the first of
/// the next: the index's answers, built from a genesis pass and kept by
/// the running kernel (`authorized_execute`), equal the full scan's.
#[tokio::test]
async fn resigned_records_inside_and_at_a_seal_mark_the_envelope() {
    // Calls before the generation changes: the resign is then record
    // `before + 2` (opened, the calls, then `resigned`): 7 (inside block
    // 0), 16 (block 0's last) and 17 (block 1's first).
    for before in [5_usize, 14, 15] {
        let dir = tempfile::tempdir().unwrap();
        let k = start(dir.path()).await;
        let (id, mut calls) = session(&k, before).await;
        k.ctx.activate(2);
        for _ in 0..60 {
            let req = run_tests(CallId::new());
            let d = k
                .svc
                .authorize(Principal::Harness, id, req.clone(), now())
                .await
                .unwrap();
            calls.push((req, d));
        }
        let lines = read_lines(&events(&k, id));
        let resigned = lines
            .iter()
            .position(|l| l.contains("\"type\":\"resigned\""))
            .expect("a resigned record");
        assert_eq!(resigned + 1, before + 2, "where the resign is");

        let (_, builder) = k
            .dirs
            .find_call_building(id, CallId::new(), head_seq(&k, id))
            .unwrap();
        let index = builder.index().unwrap();
        let session_dir = k.dirs.open_dir(id);
        let mut generations = std::collections::BTreeSet::new();
        for (req, _) in &calls {
            let full = k.dirs.find_call(id, req.call, head_seq(&k, id)).unwrap();
            assert_eq!(
                index.lookup(&session_dir, req.call).unwrap(),
                Lookup::Answer(full.clone().map(Box::new)),
                "before = {before}"
            );
            generations.insert(full.unwrap().generation.get());
        }
        assert_eq!(generations.len(), 2, "calls on both sides of the resign");
        for (req, _) in &calls[..calls.len() - 32] {
            let full = k
                .dirs
                .find_call(id, req.call, head_seq(&k, id))
                .unwrap()
                .unwrap();
            let Ok(andromeda_runtime::sessions::ExecLookup::Found(found)) =
                k.svc.authorized_execute(id, req.call, now()).await
            else {
                panic!("an allowed execute");
            };
            assert_eq!(
                (found.generation, &found.posture_digest),
                (full.generation, &full.posture_digest),
                "before = {before}"
            );
        }
        k.stop().await;
    }
}

/// #406 review 2: `Batched` records acknowledged in a block that sealed,
/// then a writer failure that rolls them back (the log reopened at its
/// last sync). The running kernel reloads the session without the index,
/// so no anchor outlives what the writer kept: later lookups are answered,
/// never set aside. Blocks of 64 here, so the lookup comes before the next
/// seal (whose read-back would catch a stale index too).
#[tokio::test]
async fn a_writer_failure_after_a_seal_leaves_no_stale_anchors() {
    let dir = tempfile::tempdir().unwrap();
    let k = Kernel::start(
        &paths(dir.path()),
        &Boot {
            call_block: 64,
            lazy_sync: true,
            writer_max_batch_bytes: 64 << 20,
            writer_max_records: 1 << 20,
            ..Boot::default()
        },
    )
    .await
    .unwrap();
    let (id, _) = session(&k, 70).await;
    assert!(block_file(&k, id, 0).is_file(), "block 0 sealed, unsynced");
    // Nothing synced since the session opened: a failed sync now reopens
    // the logs at their last sync, before the seal.
    k.writer
        .faults()
        .fail_sync
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(k.writer.flush().await.is_err(), "the sync fails");
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while k.writer.flush().await.is_err() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(
        read_lines(&events(&k, id)).len() < 64,
        "the acknowledged Batched records were rolled back past the seal"
    );
    let mut calls = Vec::new();
    for _ in 0..40 {
        let req = run_tests(CallId::new());
        let d = k
            .svc
            .authorize(Principal::Harness, id, req.clone(), now())
            .await
            .unwrap();
        calls.push((req, d));
    }
    assert!(
        read_lines(&events(&k, id)).len() < 64,
        "no seal since the failure: the lookups go through the anchors"
    );
    replays(&k, id, &calls[0]).await;
    replays(&k, id, &calls[5]).await;
    k.stop().await;
}

/// #406 review note: a sidecar block startup recovery finds mismatched is
/// rewritten and audited the same way a lookup's is (count 1 since start).
#[tokio::test]
async fn startup_audits_a_mismatched_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (id, calls) = session(&k, CALLS).await;
    let file = block_file(&k, id, 1);
    let held = std::fs::read(&file).unwrap();
    k.stop().await;
    std::fs::write(&file, b"not a list").unwrap();
    let k = start(dir.path()).await;
    assert_eq!(std::fs::read(&file).unwrap(), held, "rewritten at start");
    let records = rebuilt_records(&k).await;
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["session"], id.to_string());
    assert_eq!(records[0]["data"]["count"], 1);
    assert_eq!(records[0]["data"]["reason"], "sidecar_mismatch");
    assert_eq!(records[0]["data"]["blocks"], 1);
    replays(&k, id, &calls[20]).await;
    k.stop().await;
}

/// #406 review note: a sidecar file larger than any block's list is read
/// no further and is a mismatch: the full scan answers, it is audited and
/// rewritten (here block 1's list, 16 IDs, with 16 bytes more).
#[tokio::test]
async fn an_oversized_sidecar_is_a_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (id, calls) = session(&k, CALLS).await;
    let held = std::fs::read(block_file(&k, id, 1)).unwrap();
    assert_eq!(held.len() as u64, BLOCK * 16, "a full block's list");
    let mut oversized = held.clone();
    oversized.extend_from_slice(&[0; 16]);
    std::fs::write(block_file(&k, id, 1), &oversized).unwrap();
    replays(&k, id, &calls[20]).await;
    assert_eq!(
        std::fs::read(block_file(&k, id, 1)).unwrap(),
        held,
        "rewritten"
    );
    let records = rebuilt_records(&k).await;
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["data"]["count"], 1);
    k.stop().await;
}

/// #406 review note: closed-session retention counts the sidecar files
/// with the log (its byte total covers `calls/`), and deletes them with
/// the session.
#[tokio::test]
async fn retention_counts_and_removes_the_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (id, _) = session(&k, CALLS).await;
    k.svc
        .close(Principal::Harness, id, None, now())
        .await
        .unwrap();
    let closed = k.dirs.closed_dir(id);
    assert!(closed.join("calls").is_dir(), "the sidecar moved with it");
    let size = |d: &Path| -> u64 {
        std::fs::read_dir(d)
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|e| e.metadata().ok())
            .filter(std::fs::Metadata::is_file)
            .map(|m| m.len())
            .sum()
    };
    let expected = size(&closed) + size(&closed.join("calls"));
    let inventory = k.dirs.closed_inventory().unwrap();
    let entry = inventory.iter().find(|e| e.id == id).unwrap();
    assert_eq!(entry.bytes, expected, "the sidecar counted");
    assert!(size(&closed.join("calls")) > 0);
    k.svc
        .maintain(now() + chrono::TimeDelta::days(8))
        .await
        .unwrap();
    assert!(!closed.exists(), "deleted with its sidecar");
    k.stop().await;
}

/// The verifier's between-passes hook is global in this binary: the tests
/// that verify take this while they do.
static VERIFYING: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn verified(
    dirs: &andromeda_runtime::sessions::SessionDirs,
) -> andromeda_runtime::sessions::SessionsVerifyReport {
    let _alone = VERIFYING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    dirs.verify_logs(&kernel_ring()).unwrap()
}

/// What the test kernel's issuer signs envelopes with (`support::kernel`).
fn kernel_ring() -> andromeda_core::Keyring {
    let mut ring = andromeda_core::Keyring::new();
    ring.insert(andromeda_core::SigningKey::from_bytes(&[7; 32]).verifying_key());
    ring
}

/// T03 §4.3.5, the offline check of the sidecars (#406's index, #408's
/// verifier): no anchors in memory, so `verify_session_logs` compares each
/// sealed block's sidecar with what the verified log yields for it. A
/// correct one is no finding; a changed ID, a dropped ID, a truncated file
/// and a file for no sealed block are each `index_mismatch` (session,
/// block and counts) without marking the log broken; a missing one is
/// counted, not flagged.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one case per finding
async fn the_verifier_compares_each_sidecar_with_its_block() {
    use andromeda_runtime::sessions::IndexCode;
    let dir = tempfile::tempdir().unwrap();
    let k = start(dir.path()).await;
    let (id, _) = session(&k, CALLS).await;
    let calls = block_file(&k, id, 0).parent().unwrap().to_owned();
    let file = |n: usize| calls.join(format!("{n:06}.idx"));
    let dirs = k.dirs.clone();
    let kept = std::fs::read(file(1)).unwrap();
    assert_eq!(kept.len() % 16, 0);
    let ids = kept.len() as u64 / 16;
    k.stop().await;
    let check = || verified(&dirs);
    let report = check();
    assert!(report.intact, "{report:?}");
    assert_eq!(report.index_mismatches, vec![], "correct sidecars");
    assert_eq!(report.sidecars_missing, 0);

    let restore = || std::fs::write(file(1), &kept).unwrap();
    let mut changed = kept.clone();
    changed[3] ^= 0x01;
    for (what, bytes, found) in [
        ("a changed ID", changed, Some(ids)),
        ("a dropped ID", kept[16..].to_vec(), Some(ids - 1)),
        ("a truncated file", kept[..kept.len() - 5].to_vec(), None),
    ] {
        std::fs::write(file(1), &bytes).unwrap();
        let report = check();
        assert!(
            report.intact && report.broken.is_empty(),
            "{what}: {report:?}"
        );
        assert_eq!(report.index_mismatches.len(), 1, "{what}: {report:?}");
        let found_one = &report.index_mismatches[0];
        assert_eq!(found_one.session, id, "{what}");
        assert_eq!(found_one.code, IndexCode::IndexMismatch, "{what}");
        assert_eq!(
            (
                found_one.sidecar.block,
                found_one.sidecar.expected,
                found_one.sidecar.found
            ),
            (1, ids, found),
            "{what}"
        );
        // The session, the block and counts: no call ID, no path.
        let wire = serde_json::to_value(&report.index_mismatches[0]).unwrap();
        let keys: Vec<&String> = wire.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["block", "code", "expected", "found", "session"]);
        assert_eq!(wire["code"], "index_mismatch");
        assert!(!wire.to_string().contains(&dir.path().display().to_string()));
        restore();
    }

    // A file for a block past the sealed ones.
    let sealed = std::fs::read_dir(&calls)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".idx")
        })
        .count();
    std::fs::write(file(sealed + 3), &kept[..16]).unwrap();
    let report = check();
    assert!(report.intact, "{report:?}");
    assert_eq!(report.index_mismatches.len(), 1, "{report:?}");
    assert_eq!(
        (
            report.index_mismatches[0].sidecar.block,
            report.index_mismatches[0].sidecar.expected,
            report.index_mismatches[0].sidecar.found
        ),
        ((sealed + 3) as u64, 0, Some(1))
    );
    std::fs::remove_file(file(sealed + 3)).unwrap();

    // A FIFO there neither hangs the check nor counts as IDs (#454).
    std::fs::remove_file(file(1)).unwrap();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(file(1))
            .status()
            .unwrap()
            .success()
    );
    let d = dirs.clone();
    let checking = tokio::task::spawn_blocking(move || verified(&d));
    let Ok(report) = tokio::time::timeout(std::time::Duration::from_secs(20), checking).await
    else {
        // Let the hung open return, then fail.
        let _ = std::fs::OpenOptions::new().write(true).open(file(1));
        panic!("a FIFO in calls/ hung the verifier");
    };
    let report = report.unwrap();
    assert_eq!(report.index_mismatches.len(), 1, "{report:?}");
    assert_eq!(
        (
            report.index_mismatches[0].sidecar.block,
            report.index_mismatches[0].sidecar.found
        ),
        (1, None)
    );
    std::fs::remove_file(file(1)).unwrap();
    restore();

    // A missing one is counted, not flagged.
    std::fs::remove_file(file(2)).unwrap();
    let report = check();
    assert!(report.intact, "{report:?}");
    assert_eq!(report.index_mismatches, vec![]);
    assert_eq!(report.sidecars_missing, 1);

    // A session with no calls/ at all never had sidecars (closed before the
    // call index): not counted.
    std::fs::remove_dir_all(&calls).unwrap();
    let report = check();
    assert!(report.intact, "{report:?}");
    assert_eq!(
        (report.sidecars_missing, report.index_mismatches.len()),
        (0, 0)
    );
}

/// A session with sealed blocks, stopped: its sidecar directory, the number
/// of sealed blocks, and its session directories.
async fn sealed_session(
    home: &Path,
) -> (
    SessionId,
    PathBuf,
    usize,
    andromeda_runtime::sessions::SessionDirs,
) {
    let k = start(home).await;
    let (id, _) = session(&k, CALLS).await;
    let calls = block_file(&k, id, 0).parent().unwrap().to_owned();
    let dirs = k.dirs.clone();
    k.stop().await;
    let sealed = std::fs::read_dir(&calls)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".idx")
        })
        .count();
    (id, calls, sealed, dirs)
}

/// #454 review: a block file past the pass is judged only if the log has
/// not grown since. Between the passes andromedad appends and seals a block
/// (its file appears): no `index_mismatch`.
#[tokio::test]
async fn a_log_that_grew_has_its_extra_block_files_unjudged() {
    use std::io::Write as _;
    let dir = tempfile::tempdir().unwrap();
    let (_, calls, sealed, dirs) = sealed_session(dir.path()).await;
    let planted = calls.join(format!("{sealed:06}.idx"));
    let _alone = VERIFYING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    andromeda_runtime::sessions::on_verify_between_passes(Some(Box::new(move |events: &Path| {
        let mut log = std::fs::OpenOptions::new()
            .append(true)
            .open(events)
            .unwrap();
        log.write_all(b"{\"later\":1}\n").unwrap();
        std::fs::write(&planted, [0_u8; 16]).unwrap();
    })));
    let report = dirs.verify_logs(&kernel_ring());
    andromeda_runtime::sessions::on_verify_between_passes(None);
    let report = report.unwrap();
    assert!(report.intact, "{report:?}");
    assert_eq!(report.index_mismatches, vec![], "the log grew: not judged");
}

/// #454 review: a session closed during the walk (its directory moved to
/// `closed/`) has its sidecars checked where they went.
#[tokio::test]
async fn a_session_closed_mid_walk_has_its_sidecars_checked_where_it_went() {
    let dir = tempfile::tempdir().unwrap();
    let (id, calls, _, dirs) = sealed_session(dir.path()).await;
    let mut changed = std::fs::read(calls.join("000001.idx")).unwrap();
    changed[0] ^= 0x01;
    std::fs::write(calls.join("000001.idx"), &changed).unwrap();
    let (open, closed) = (dirs.open_dir(id), dirs.closed_dir(id));
    let _alone = VERIFYING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    andromeda_runtime::sessions::on_verify_between_passes(Some(Box::new(move |_: &Path| {
        std::fs::create_dir_all(closed.parent().unwrap()).unwrap();
        std::fs::rename(&open, &closed).unwrap();
    })));
    let report = dirs.verify_logs(&kernel_ring());
    andromeda_runtime::sessions::on_verify_between_passes(None);
    let report = report.unwrap();
    assert_eq!(report.index_mismatches.len(), 1, "{report:?}");
    assert_eq!(report.index_mismatches[0].sidecar.block, 1);
}
