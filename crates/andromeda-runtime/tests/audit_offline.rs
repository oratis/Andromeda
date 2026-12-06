//! T03-15: the audit log while `andromedad` is down (T03 §4.7.4).

use std::fs;
use std::path::Path;

use andromeda_core::{AuditRecord, InstallLayout, Paths, PathsConfig, Principal, SessionId};
use andromeda_runtime::audit::{
    AUDIT_LOG, AuditEvent, AuditLog, AuditSettings, ChainStatus, list_segments, open_audit,
    verify_all,
};
use andromeda_runtime::audit_offline::{OfflineAudit, Where, list_sessions};
use andromeda_runtime::{AuditError, Durability, LogId, Writer, WriterConfig};
use chrono::{DateTime, Utc};

fn now() -> DateTime<Utc> {
    "2026-12-04T00:00:00Z".parse().unwrap()
}

/// A volume under a temporary home, its kernel and audit directories and
/// `kernel/.lock` made (as a daemon that has run leaves them).
fn volume() -> (tempfile::TempDir, Paths) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = PathsConfig {
        home: Some(dir.path().join("home")),
        ..PathsConfig::default()
    };
    let paths = Paths::resolve(&InstallLayout::LinuxFhs, &cfg).unwrap();
    fs::create_dir_all(paths.kernel_dir()).unwrap();
    fs::create_dir_all(paths.audit_dir()).unwrap();
    fs::write(paths.kernel_lock(), "").unwrap();
    (dir, paths)
}

/// `dir` and everything below it.
fn tree(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![dir.to_owned()];
    if dir.is_dir() && !dir.is_symlink() {
        for entry in fs::read_dir(dir).unwrap() {
            out.extend(tree(&entry.unwrap().path()));
        }
    }
    out
}

fn small() -> AuditSettings {
    AuditSettings {
        segment_max_bytes: 1500,
        ..AuditSettings::default()
    }
}

fn event(n: usize) -> AuditEvent {
    let mut e = AuditEvent::new("service.started", Principal::Kernel, format!("event {n}"));
    e.data = serde_json::json!({"n": n, "pad": "x".repeat(60)});
    e
}

/// `n` records written the online way, in segments of about 1500 bytes.
async fn written(dir: &Path, n: usize) {
    let opened = open_audit(dir, &small(), now()).unwrap();
    let mut cfg = WriterConfig::new(dir.to_owned());
    cfg.probe_min_free_bytes = 0;
    let writer = Writer::start(cfg, vec![(LogId::new(AUDIT_LOG), opened.log)]).unwrap();
    let audit = AuditLog::new(
        writer.clone(),
        dir,
        small(),
        opened.active_first_seq,
        opened.active_opened_at,
    );
    for i in 0..n {
        audit
            .append(event(i), Durability::Batched, now())
            .await
            .unwrap();
    }
    audit.settle().await.unwrap();
    writer.shutdown().unwrap();
}

fn records(dir: &Path) -> Vec<AuditRecord> {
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

/// While the daemon holds `kernel/.lock`, an offline tool cannot open the
/// log (`WouldBlock`, naming the holder); once it is free, it can, and holds
/// the lock itself until dropped.
#[test]
fn the_lock_keeps_offline_tools_out_while_the_daemon_runs() {
    let (_tmp, paths) = volume();
    let daemon = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(paths.kernel_lock())
        .unwrap();
    fs4::FileExt::lock(&daemon).unwrap();
    fs::write(paths.kernel_lock(), "4242\n").unwrap();
    let err = OfflineAudit::open(&paths, &AuditSettings::default(), now()).unwrap_err();
    let AuditError::Io { source, .. } = &err else {
        panic!("{err:?}")
    };
    assert_eq!(source.kind(), std::io::ErrorKind::WouldBlock);
    assert!(source.to_string().contains("4242"), "{source}");
    drop(daemon);

    let offline = OfflineAudit::open(&paths, &AuditSettings::default(), now()).unwrap();
    // Held: a second tool (or the daemon) is kept out in turn.
    assert!(OfflineAudit::open(&paths, &AuditSettings::default(), now()).is_err());
    drop(offline);
    assert!(OfflineAudit::open(&paths, &AuditSettings::default(), now()).is_ok());
}

/// `rescue.invoked` and the like continue the chain: each record synced,
/// `head.json` gone so the next start walks to the real tail, and the
/// daemon's own start afterwards finds the chain intact and goes on after
/// them.
#[tokio::test]
async fn offline_records_continue_the_chain() {
    let (_tmp, paths) = volume();
    let dir = paths.audit_dir();
    written(&dir, 5).await;
    let mut offline = OfflineAudit::open(&paths, &AuditSettings::default(), now()).unwrap();
    assert_eq!(offline.tail_seq(), 5);
    let mut rescue = AuditEvent::new("rescue.invoked", Principal::Operator, "rescue status");
    rescue.data = serde_json::json!({"command": "status"});
    assert_eq!(offline.append(rescue, now()).unwrap(), 6);
    assert_eq!(offline.append(event(99), now()).unwrap(), 7);
    assert!(!dir.join("head.json").exists());
    assert!(matches!(
        offline.append(
            AuditEvent::new("no.such_kind", Principal::Kernel, "x"),
            now()
        ),
        Err(AuditError::UnknownKind(_))
    ));
    offline.verify().unwrap();
    drop(offline);

    let all = records(&dir);
    assert_eq!(all.len(), 7);
    assert_eq!(all[5].kind, "rescue.invoked");
    // The daemon's next start: intact, and the next record is number 8.
    let opened = open_audit(&dir, &AuditSettings::default(), now()).unwrap();
    assert_eq!(opened.status, ChainStatus::Intact);
    assert_eq!(opened.log.next().0, 8);
    verify_all(&dir).unwrap();
}

/// `rescue audit-verify --quarantine`: from the segment holding the bad
/// record (or the one before it, when the record opens a segment: both
/// sides of a boundary are suspect), every segment is moved behind an
/// anchor; the chain goes on after the last good record without reusing a
/// number, and verifies across the gap. A record not in the log is refused
/// and nothing moves.
#[tokio::test]
async fn quarantine_moves_the_suspect_segments_and_the_chain_goes_on() {
    let (_tmp, paths) = volume();
    let dir = paths.audit_dir();
    written(&dir, 40).await;
    let segments = list_segments(&dir).unwrap();
    assert!(segments.len() >= 4, "{segments:?}");
    let mut offline = OfflineAudit::open(&paths, &small(), now()).unwrap();
    let tail = offline.tail_seq();
    assert!(matches!(
        offline.quarantine_from(tail + 1, now()),
        Err(AuditError::Invalid(_))
    ));
    assert_eq!(list_segments(&dir).unwrap(), segments, "nothing moved");

    // Inside the third segment: from the third on.
    let (third, _) = segments[2];
    let status = offline.quarantine_from(third + 1, now()).unwrap();
    let ChainStatus::Quarantined {
        first_bad_seq,
        last_good_seq,
        moved,
        ..
    } = status
    else {
        panic!("{status:?}")
    };
    assert_eq!((first_bad_seq, last_good_seq), (third + 1, third - 1));
    assert_eq!(moved.len(), segments.len() - 2);
    let resume = offline.append(event(100), now()).unwrap();
    assert!(resume > tail, "{resume} reuses a number");
    offline.verify().unwrap();
    drop(offline);

    // At a boundary: the segment before goes too.
    let (_tmp, paths) = volume();
    let dir = paths.audit_dir();
    written(&dir, 40).await;
    let segments = list_segments(&dir).unwrap();
    let mut offline = OfflineAudit::open(&paths, &small(), now()).unwrap();
    let (second, _) = segments[1];
    let (third, _) = segments[2];
    let ChainStatus::Quarantined {
        last_good_seq,
        moved,
        ..
    } = offline.quarantine_from(third, now()).unwrap()
    else {
        panic!("not quarantined")
    };
    assert_eq!(last_good_seq, second - 1);
    assert_eq!(moved.len(), segments.len() - 1);
}

/// Which sessions are open, closed or corrupt, from the directories alone.
#[test]
fn sessions_are_listed_offline() {
    let (_tmp, paths) = volume();
    let (open, closed, corrupt) = (SessionId::new(), SessionId::new(), SessionId::new());
    fs::create_dir_all(paths.open_sessions().join(open.to_string())).unwrap();
    fs::create_dir_all(paths.closed_sessions().join(closed.to_string())).unwrap();
    let bad = paths.closed_sessions().join(corrupt.to_string());
    fs::create_dir_all(&bad).unwrap();
    // Set aside as corrupt (T03 §4.3.4): the log renamed, no live log.
    fs::write(bad.join("events.corrupt.jsonl"), b"").unwrap();
    fs::create_dir_all(paths.closed_sessions().join("not-a-session")).unwrap();
    let listed = list_sessions(&paths).unwrap();
    let want = [
        (open, Where::Open),
        (closed, Where::Closed),
        (corrupt, Where::Corrupt),
    ];
    let as_set = |v: &[(SessionId, Where)]| {
        v.iter()
            .map(|(id, w)| (id.to_string(), format!("{w:?}")))
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(as_set(&listed), as_set(&want));
}

/// #319: an offline tool never creates `kernel/.lock` (run as root it would
/// be root's, and the kernel account's daemon could not open it at its
/// next start): without the file the open is refused, and none is made.
#[test]
fn a_missing_lock_is_refused_and_never_created() {
    let (_tmp, paths) = volume();
    fs::remove_file(paths.kernel_lock()).unwrap();
    let err = OfflineAudit::open(&paths, &AuditSettings::default(), now()).unwrap_err();
    let AuditError::Io { source, .. } = &err else {
        panic!("{err:?}")
    };
    assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
    assert!(!paths.kernel_lock().exists());
}

/// #319: run as root (`rescue`), everything an offline tool writes under
/// `audit/` (the segments it rotates into, anchors, `quarantine/`) goes to
/// `kernel/`'s owner and group, so the kernel account's daemon can open it
/// at its next start. Changing owners needs root: this runs in the Linux
/// container (as root) and returns at once elsewhere.
#[tokio::test]
async fn what_an_offline_tool_writes_as_root_is_the_kernel_accounts() {
    use std::os::unix::fs::MetadataExt as _;
    let (tmp, paths) = volume();
    let probe = tmp.path().join("probe");
    fs::write(&probe, "").unwrap();
    if fs::metadata(&probe).unwrap().uid() != 0 {
        return;
    }
    let dir = paths.audit_dir();
    written(&dir, 40).await;
    let kernel = (4242, 4343);
    for path in tree(&paths.kernel_dir()).into_iter().chain(tree(&dir)) {
        std::os::unix::fs::lchown(&path, Some(kernel.0), Some(kernel.1)).unwrap();
    }
    let before = tree(&dir).len();
    let mut offline = OfflineAudit::open(&paths, &small(), now()).unwrap();
    for n in 0..20 {
        offline.append(event(100 + n), now()).unwrap();
    }
    let segments = list_segments(&dir).unwrap();
    let (third, _) = segments[2];
    offline.quarantine_from(third + 1, now()).unwrap();
    drop(offline);
    let after = tree(&dir);
    assert!(after.len() > before, "new segments, anchors, quarantine/");
    for path in after.iter().chain([&paths.kernel_lock()]) {
        let meta = fs::symlink_metadata(path).unwrap();
        assert_eq!((meta.uid(), meta.gid()), kernel, "{}", path.display());
    }
}
