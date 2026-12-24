//! T03-3: the chained JSONL primitive, its tail repair and its refusals.
// Offsets in these small test files always fit in usize.
#![allow(clippy::cast_possible_truncation)]

use std::fs;
use std::path::Path;

use andromeda_core::audit::{GENESIS_HASH, previous_line_hash};
use andromeda_runtime::chain::any_record;
use andromeda_runtime::{ChainError, ChainHead, ChainStart, ChainedLog, Recovery};
use serde_json::json;

fn record(seq: u64, prev: &str, payload: &str) -> Vec<u8> {
    serde_json::to_vec(
        &json!({"v":1,"seq":seq,"ts":"2026-12-03T00:00:00Z","prev":prev,
      "rec":{"type":"note","text":payload}}),
    )
    .unwrap()
}

fn append(log: &mut ChainedLog, payload: &str) -> ChainHead {
    let (seq, prev) = log.next();
    let line = record(seq, prev, payload);
    log.append(&line).unwrap()
}

/// A file of `n` records; returns the byte offset after each record.
fn write_log(path: &Path, n: u64) -> Vec<u64> {
    let mut log = ChainedLog::create(path, &ChainStart::genesis(), any_record).unwrap();
    let ends = (0..n)
        .map(|i| append(&mut log, &format!("record {i}\u{2028}\"")).offset)
        .collect();
    log.sync().unwrap();
    ends
}

fn open(path: &Path) -> Result<(ChainedLog, Recovery), ChainError> {
    ChainedLog::open(path, &ChainStart::genesis(), any_record)
}

#[test]
fn appended_records_chain_and_reopen_to_the_same_head() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    let ends = write_log(&path, 5);
    let text = fs::read(&path).unwrap();
    let lines: Vec<&[u8]> = text
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(lines.len(), 5);
    let mut prev = GENESIS_HASH.to_owned();
    for (i, line) in lines.iter().enumerate() {
        let v: serde_json::Value = serde_json::from_slice(line).unwrap();
        assert_eq!(v["seq"], i as u64 + 1);
        assert_eq!(v["prev"], prev.as_str());
        prev = previous_line_hash(line);
    }
    let (mut log, recovery) = open(&path).unwrap();
    assert_eq!(recovery, Recovery::Clean);
    assert_eq!(
        log.head(),
        &ChainHead {
            seq: 5,
            hash: prev.clone(),
            offset: ends[4]
        }
    );
    // Read back, not known to be on disk: see
    // `what_an_open_finds_is_synced_before_it_counts_as_durable`.
    assert!(!log.is_durable());
    let head = append(&mut log, "six");
    assert_eq!(head.seq, 6);
    assert!(!log.is_durable());
    log.sync().unwrap();
    assert!(log.is_durable());
    assert_eq!(open(&path).unwrap().0.head().seq, 6);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    }
}

/// Every possible crash point of an append-only writer recovers to the
/// longest complete prefix, and the chain then continues correctly.
#[test]
fn truncation_at_every_byte_recovers_the_complete_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let full = dir.path().join("full.jsonl");
    // Four records keep this at a few hundred crash points; each repair fsyncs.
    let ends = write_log(&full, 4);
    let bytes = fs::read(&full).unwrap();
    for cut in 0..=bytes.len() {
        let path = dir.path().join(format!("cut-{cut}.jsonl"));
        fs::write(&path, &bytes[..cut]).unwrap();
        let (mut log, recovery) = open(&path).unwrap_or_else(|e| panic!("cut {cut}: {e}"));
        let complete = ends.iter().filter(|end| **end <= cut as u64).count();
        let good = complete.checked_sub(1).map_or(0, |i| ends[i]);
        let kept = complete as u64;
        assert_eq!(log.head().seq, kept, "cut {cut}");
        assert_eq!(log.head().offset, good);
        assert_eq!(
            recovery,
            if good == cut as u64 {
                Recovery::Clean
            } else {
                Recovery::TornTail {
                    from_offset: good,
                    dropped_bytes: cut as u64 - good,
                }
            }
        );
        assert_eq!(
            fs::metadata(&path).unwrap().len(),
            good,
            "the torn tail is cut away"
        );
        // Continuing after the repair is checked at a spread of crash points.
        if cut % 5 == 0 || recovery == Recovery::Clean {
            append(&mut log, "after recovery");
            drop(log);
            assert_eq!(open(&path).unwrap().0.head().seq, kept + 1);
        }
        fs::remove_file(&path).unwrap();
    }
}

#[test]
fn zero_filled_and_garbage_tails_are_torn_writes() {
    let dir = tempfile::tempdir().unwrap();
    for tail in [
        vec![0_u8; 4096],
        [vec![0_u8; 100], b"\n".to_vec(), vec![0_u8; 50]].concat(),
        b"{\"v\":1,\"seq\":4,\"prev\"".to_vec(),
        b"not json at all\n".to_vec(),
        b"{\"v\":2,\"seq\":4,\"prev\":\"x\"}".to_vec(),
    ] {
        let path = dir.path().join("log.jsonl");
        let _ = fs::remove_file(&path);
        let ends = write_log(&path, 3);
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(&tail);
        fs::write(&path, &bytes).unwrap();
        let (log, recovery) = open(&path).unwrap();
        assert_eq!(log.head().seq, 3);
        assert_eq!(
            recovery,
            Recovery::TornTail {
                from_offset: ends[2],
                dropped_bytes: tail.len() as u64
            }
        );
    }
}

fn lines(path: &Path) -> Vec<Vec<u8>> {
    fs::read(path)
        .unwrap()
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

fn rewrite(path: &Path, lines: &[Vec<u8>]) {
    let mut bytes = Vec::new();
    for line in lines {
        bytes.extend_from_slice(line);
        bytes.push(b'\n');
    }
    fs::write(path, bytes).unwrap();
}

fn broken_at(path: &Path) -> (u64, u64) {
    match open(path) {
        Err(ChainError::Broken {
            offset,
            expected_seq,
            ..
        }) => (offset, expected_seq),
        other => panic!("expected a broken chain, got {other:?}"),
    }
}

#[test]
fn tampering_anywhere_is_reported_and_never_repaired() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    let ends = write_log(&path, 5);
    let original = lines(&path);

    // Edit the content of record 3: record 4 no longer chains.
    let mut edited = original.clone();
    edited[2] = String::from_utf8(edited[2].clone())
        .unwrap()
        .replace("record 2", "record X")
        .into_bytes();
    rewrite(&path, &edited);
    assert_eq!(broken_at(&path), (ends[2], 4));
    assert_eq!(lines(&path), edited, "nothing was truncated");

    // Delete a middle record: a sequence gap.
    let mut gap = original.clone();
    gap.remove(1);
    rewrite(&path, &gap);
    assert_eq!(broken_at(&path), (ends[0], 2));

    // Replace the last record with a different, well-formed one: not a torn write.
    let mut last = original.clone();
    last[4] = record(5, "f".repeat(64).as_str(), "forged");
    rewrite(&path, &last);
    assert_eq!(broken_at(&path), (ends[3], 5));
    let mut reseq = original.clone();
    reseq[4] = record(9, &previous_line_hash(&original[3]), "skipped");
    rewrite(&path, &reseq);
    assert_eq!(broken_at(&path), (ends[3], 5));

    // Garbage in the middle followed by good records.
    let mut middle = original.clone();
    middle.insert(2, b"\x00\x00garbage".to_vec());
    rewrite(&path, &middle);
    assert_eq!(broken_at(&path), (ends[1], 3));

    // A record the owner rejects is not a torn write either.
    rewrite(&path, &original);
    let reject_last = |line: &[u8]| !String::from_utf8_lossy(line).contains("record 4");
    assert!(matches!(
        ChainedLog::open(&path, &ChainStart::genesis(), reject_last),
        Err(ChainError::Broken { .. })
    ));
}

#[test]
fn a_chain_must_start_where_it_says() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    write_log(&path, 2);
    let elsewhere = ChainStart {
        first_seq: 1,
        prev: "a".repeat(64),
    };
    assert!(matches!(
        ChainedLog::open(&path, &elsewhere, any_record),
        Err(ChainError::Broken { offset: 0, .. })
    ));
    let later = ChainStart {
        first_seq: 7,
        prev: GENESIS_HASH.to_owned(),
    };
    assert!(ChainedLog::open(&path, &later, any_record).is_err());

    // A continued segment starts after the previous segment's last record.
    let first = lines(&path);
    let next = dir.path().join("next.jsonl");
    let start = ChainStart {
        first_seq: 3,
        prev: previous_line_hash(&first[1]),
    };
    let mut log = ChainedLog::create(&next, &start, any_record).unwrap();
    assert_eq!(log.next(), (3, start.prev.as_str()));
    append(&mut log, "three");
    drop(log);
    assert_eq!(
        ChainedLog::open(&next, &start, any_record)
            .unwrap()
            .0
            .head()
            .seq,
        3
    );
    assert!(
        ChainedLog::create(&next, &start, any_record).is_err(),
        "never overwrites"
    );
}

#[test]
fn resuming_from_a_saved_head_checks_only_what_follows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    write_log(&path, 4);
    let head = open(&path).unwrap().0.head().clone();
    let mut log = open(&path).unwrap().0;
    append(&mut log, "five");
    drop(log);
    let (log, recovery) = ChainedLog::open_from(&path, &head, any_record).unwrap();
    assert_eq!((log.head().seq, recovery), (5, Recovery::Clean));
    let beyond = ChainHead {
        offset: 1 << 40,
        ..head
    };
    assert!(ChainedLog::open_from(&path, &beyond, any_record).is_err());
}

#[test]
fn appends_outside_the_chain_are_refused_without_writing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    let mut log = ChainedLog::create(&path, &ChainStart::genesis(), any_record).unwrap();
    let (seq, prev) = (1, GENESIS_HASH);
    for line in [
        b"{\"v\":1,\"seq\":1,\"prev\":\"0000000000000000000000000000000000000000000000000000000000000000\"}\n{}".to_vec(),
        record(2, prev, "wrong seq"),
        record(seq, &"1".repeat(64), "wrong prev"),
        b"{\"v\":2,\"seq\":1,\"prev\":\"0\"}".to_vec(),
        b"[]".to_vec(),
    ] {
        assert!(matches!(log.append(&line), Err(ChainError::Rejected { .. })));
    }
    assert_eq!(fs::metadata(&path).unwrap().len(), 0);
    let first = append(&mut log, "ok");
    append(&mut log, "second");
    log.truncate_to(&first).unwrap();
    assert_eq!(log.head(), &first);
    assert_eq!(fs::metadata(&path).unwrap().len(), first.offset);
    assert!(
        log.truncate_to(&ChainHead {
            offset: first.offset + 1,
            ..first.clone()
        })
        .is_err()
    );
    append(&mut log, "second again");
    drop(log);
    assert_eq!(open(&path).unwrap().0.head().seq, 2);
}

/// Deterministic pseudo-random garbage after a valid prefix never panics and
/// never loses a good record.
#[test]
fn random_tails_never_cost_a_good_record() {
    let dir = tempfile::tempdir().unwrap();
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..200 {
        let path = dir.path().join(format!("r{round}.jsonl"));
        let ends = write_log(&path, 3);
        let mut bytes = fs::read(&path).unwrap();
        let len = (next() % 300) as usize;
        bytes.extend((0..len).map(|_| {
            let b = (next() & 0xff) as u8;
            if b == b'{' { b'x' } else { b }
        }));
        fs::write(&path, &bytes).unwrap();
        let (log, _) = open(&path).unwrap_or_else(|e| panic!("round {round}: {e}"));
        assert_eq!((log.head().seq, log.head().offset), (3, ends[2]));
    }
}

#[test]
fn an_io_error_poisons_the_handle_until_it_is_reopened() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    write_log(&path, 2);
    let (mut log, _) = open(&path).unwrap();
    let before = log.head().clone();
    log.inject_partial_write();
    let (seq, prev) = log.next();
    let prev = prev.to_owned();
    let line = record(seq, &prev, "torn");
    assert!(matches!(log.append(&line), Err(ChainError::Io { .. })));
    assert!(log.poisoned().is_some());
    // Every later call fails, so nothing can be chained after uncertain bytes.
    let line = record(seq, &prev, "after");
    assert!(matches!(
        log.append(&line),
        Err(ChainError::Poisoned { .. })
    ));
    assert!(matches!(log.sync(), Err(ChainError::Poisoned { .. })));
    assert!(matches!(
        log.truncate_to(&before),
        Err(ChainError::Poisoned { .. })
    ));
    // The partial bytes were cut back; reopening finds the last good record.
    let (mut log, recovery) = log.reopen().unwrap();
    assert_eq!((log.head(), recovery), (&before, Recovery::Clean));
    append(&mut log, "continues");
    drop(log);
    assert_eq!(open(&path).unwrap().0.head().seq, 3);
}

#[test]
fn verify_reports_without_changing_anything() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    let ends = write_log(&path, 3);
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(b"{\"v\":1,\"se");
    fs::write(&path, &bytes).unwrap();
    let (head, recovery) =
        andromeda_runtime::chain::verify(&path, &ChainStart::genesis(), any_record).unwrap();
    assert_eq!(head.seq, 3);
    assert_eq!(
        recovery,
        Recovery::TornTail {
            from_offset: ends[2],
            dropped_bytes: 10
        }
    );
    assert_eq!(fs::read(&path).unwrap(), bytes, "verify never truncates");
}

#[test]
fn the_owners_check_applies_to_appends_too() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    let only_notes = |line: &[u8]| String::from_utf8_lossy(line).contains("\"note\"");
    let mut log = ChainedLog::create(&path, &ChainStart::genesis(), only_notes).unwrap();
    let (seq, prev) = log.next();
    let other =
        serde_json::to_vec(&json!({"v":1,"seq":seq,"prev":prev,"rec":{"type":"other"}})).unwrap();
    assert!(matches!(
        log.append(&other),
        Err(ChainError::Rejected { .. })
    ));
    assert_eq!(fs::metadata(&path).unwrap().len(), 0);
    append(&mut log, "fine");
}

#[test]
fn a_saved_head_must_describe_a_record_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    write_log(&path, 3);
    let good = open(&path).unwrap().0.head().clone();
    for stale in [
        ChainHead {
            offset: good.offset - 5,
            ..good.clone()
        },
        ChainHead {
            hash: "f".repeat(64),
            ..good.clone()
        },
        ChainHead {
            seq: 9,
            ..good.clone()
        },
    ] {
        assert!(matches!(
            ChainedLog::open_from(&path, &stale, any_record),
            Err(ChainError::StaleHead { .. })
        ));
    }
    let (mut log, _) = ChainedLog::open_from(&path, &good, any_record).unwrap();
    let mid = ChainHead {
        seq: 1,
        hash: good.hash.clone(),
        offset: 7,
    };
    assert!(matches!(
        log.truncate_to(&mid),
        Err(ChainError::StaleHead { .. })
    ));
    assert_eq!(log.head(), &good, "a refused truncation changes nothing");
}

#[test]
fn lines_a_crash_cannot_write_are_never_dropped_as_a_tail() {
    let dir = tempfile::tempdir().unwrap();
    for tail in [
        b"[1,1,\"0000000000000000000000000000000000000000000000000000000000000000\"]\n".to_vec(),
        b"{\"v\":2,\"seq\":4,\"prev\":\"x\"}\n".to_vec(),
        b"{\"v\":1}\n".to_vec(),
        b"42\n".to_vec(),
    ] {
        let path = dir.path().join("log.jsonl");
        let _ = fs::remove_file(&path);
        write_log(&path, 3);
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(&tail);
        fs::write(&path, &bytes).unwrap();
        assert!(
            matches!(open(&path), Err(ChainError::Broken { .. })),
            "{}",
            String::from_utf8_lossy(&tail)
        );
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    // Arrays are refused on append as well.
    let path = dir.path().join("arrays.jsonl");
    let mut log = ChainedLog::create(&path, &ChainStart::genesis(), any_record).unwrap();
    let array = format!("[1,1,\"{GENESIS_HASH}\"]");
    assert!(matches!(
        log.append(array.as_bytes()),
        Err(ChainError::Rejected { .. })
    ));
}

/// A page of zeros before the end of the last record (dirty pages reaching
/// the disk out of order) is a torn tail, not a broken chain.
#[test]
fn zeros_before_a_record_end_are_a_torn_tail() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    let ends = write_log(&path, 3);
    let bytes = fs::read(&path).unwrap();
    let mut damaged = bytes[..ends[1] as usize].to_vec();
    let last_len = (ends[2] - ends[1]) as usize;
    damaged.extend(vec![0_u8; last_len / 2]);
    damaged.extend_from_slice(&bytes[ends[1] as usize + last_len / 2..]);
    fs::write(&path, &damaged).unwrap();
    let (log, recovery) = open(&path).unwrap();
    assert_eq!(log.head().seq, 2);
    assert!(matches!(recovery, Recovery::TornTail { .. }));
}

/// §6 P3: any change to any byte of a record that is not the last one is found.
#[test]
fn flipping_any_byte_before_the_last_record_is_detected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    let ends = write_log(&path, 4);
    let bytes = fs::read(&path).unwrap();
    let flipped = dir.path().join("flipped.jsonl");
    for at in 0..ends[2] as usize {
        let mut copy = bytes.clone();
        copy[at] ^= 0x01;
        fs::write(&flipped, &copy).unwrap();
        let result = andromeda_runtime::chain::verify(&flipped, &ChainStart::genesis(), any_record);
        assert!(
            matches!(result, Err(ChainError::Broken { .. })),
            "byte {at}: {result:?}"
        );
    }
    // Removing the line feed between the last two records is found too.
    let mut merged = bytes.clone();
    merged.remove(ends[2] as usize - 1);
    fs::write(&flipped, &merged).unwrap();
    assert!(matches!(
        andromeda_runtime::chain::verify(&flipped, &ChainStart::genesis(), any_record),
        Err(ChainError::Broken { .. })
    ));
}

/// §6: zero padding after every crash point is a torn tail.
#[test]
fn zero_padding_after_every_cut_recovers_the_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let full = dir.path().join("full.jsonl");
    let ends = write_log(&full, 3);
    let bytes = fs::read(&full).unwrap();
    let padded = dir.path().join("padded.jsonl");
    for cut in 0..=bytes.len() {
        let mut copy = bytes[..cut].to_vec();
        copy.extend(vec![0_u8; 512]);
        fs::write(&padded, &copy).unwrap();
        let (head, _) =
            andromeda_runtime::chain::verify(&padded, &ChainStart::genesis(), any_record)
                .unwrap_or_else(|e| panic!("cut {cut}: {e}"));
        let complete = ends.iter().filter(|end| **end <= cut as u64).count();
        assert_eq!(head.seq, complete as u64, "cut {cut}");
    }
}

#[test]
fn an_overlong_tail_is_not_read_into_memory_as_a_record() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    write_log(&path, 2);
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend(vec![b'x'; andromeda_runtime::chain::MAX_RECORD_BYTES + 10]);
    fs::write(&path, &bytes).unwrap();
    let (log, recovery) = open(&path).unwrap();
    assert_eq!(log.head().seq, 2);
    assert!(matches!(recovery, Recovery::TornTail { .. }));
}

/// T03 §4.11: a record can be found at open although its writer died
/// before its sync (read back from the page cache), so what an open finds
/// is durable only after a sync, and that sync is a real one: it can fail.
/// Cutting a torn tail syncs the file, and so does the first `sync`.
#[test]
fn what_an_open_finds_is_synced_before_it_counts_as_durable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    let mut log = ChainedLog::create(&path, &ChainStart::genesis(), any_record).unwrap();
    assert!(log.is_durable(), "new and empty");
    let head = append(&mut log, "written, never synced");
    drop(log);

    let (mut found, recovery) = open(&path).unwrap();
    assert_eq!((found.head(), recovery), (&head, Recovery::Clean));
    assert!(!found.is_durable());
    found.inject_sync_failure();
    assert!(matches!(found.sync(), Err(ChainError::Io { .. })));
    drop(found);

    let (mut resumed, _) = ChainedLog::open_from(&path, &head, any_record).unwrap();
    assert!(!resumed.is_durable());
    let (synced, files) = andromeda_runtime::chain::synced_during(|| resumed.sync());
    synced.unwrap();
    assert_eq!(files, std::slice::from_ref(&path));
    assert!(resumed.is_durable());
    drop(resumed);

    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(b"{\"v\":1,");
    fs::write(&path, bytes).unwrap();
    let (cut, recovery) = open(&path).unwrap();
    assert!(matches!(recovery, Recovery::TornTail { .. }));
    assert!(cut.is_durable());
}

/// A creation whose directory cannot be synced leaves no file, so the next
/// try is not refused because the last one's file exists. Root opens any
/// directory: there is nothing to see as root.
#[cfg(unix)]
#[test]
fn a_creation_that_fails_leaves_no_file() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let logs = dir.path().join("logs");
    fs::create_dir(&logs).unwrap();
    let path = logs.join("log.jsonl");
    let mode = |m: u32| fs::set_permissions(&logs, fs::Permissions::from_mode(m)).unwrap();
    // A file can be made in it, the directory itself cannot be opened.
    mode(0o300);
    let failed = ChainedLog::create(&path, &ChainStart::genesis(), any_record);
    mode(0o700);
    assert!(matches!(failed, Err(ChainError::Io { .. })), "{failed:?}");
    assert!(!path.exists());
    let mut log = ChainedLog::create(&path, &ChainStart::genesis(), any_record).unwrap();
    assert_eq!(append(&mut log, "one").seq, 1);
    // A file that was there is never touched.
    assert!(ChainedLog::create(&path, &ChainStart::genesis(), any_record).is_err());
    assert_eq!(open(&path).unwrap().0.head().seq, 1);
}

#[test]
fn recover_to_discards_everything_after_a_synced_head() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    let mut log = ChainedLog::create(&path, &ChainStart::genesis(), any_record).unwrap();
    append(&mut log, "kept");
    let synced = append(&mut log, "kept too");
    log.sync().unwrap();
    append(&mut log, "unsynced");
    log.inject_sync_failure();
    assert!(matches!(log.sync(), Err(ChainError::Io { .. })));
    assert!(log.poisoned().is_some());
    // A head that is not a record boundary is refused without cutting.
    let wrong = ChainHead {
        offset: synced.offset - 1,
        ..synced.clone()
    };
    assert!(matches!(
        ChainedLog::recover_to(&path, &wrong, any_record),
        Err(ChainError::StaleHead { .. })
    ));
    let mut fresh = ChainedLog::recover_to(&path, &synced, any_record).unwrap();
    assert_eq!(fresh.head(), &synced);
    assert!(fresh.poisoned().is_none());
    assert_eq!(fs::metadata(&path).unwrap().len(), synced.offset);
    assert_eq!(append(&mut fresh, "after").seq, 3);
    fresh.sync().unwrap();
    let (reopened, recovery) = open(&path).unwrap();
    assert_eq!((reopened.head().seq, recovery), (3, Recovery::Clean));
}
