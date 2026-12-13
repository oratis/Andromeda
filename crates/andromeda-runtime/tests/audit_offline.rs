//! T03-15: the audit log while `andromedad` is down (T03 §4.7.4).
//!
//! Run as root (the Linux container), every test works the way `rescue`
//! does: the volume belongs to a kernel account (4242:4343), the lock is
//! taken as root, and the work runs on a thread dropped to that account.
//! The tests that need root return at once elsewhere.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use andromeda_core::{AuditRecord, InstallLayout, Paths, PathsConfig, Principal, SessionId};
use andromeda_runtime::audit::{
    AUDIT_LOG, AuditEvent, AuditLog, AuditSettings, ChainStatus, OnBrokenChain, list_segments,
    open_audit, verify_all,
};
use andromeda_runtime::audit_offline::{LockError, OfflineAudit, VolumeLock, Where, list_sessions};
use andromeda_runtime::{AuditError, Durability, LogId, Recovery, Writer, WriterConfig};
use chrono::{DateTime, Utc};

/// The kernel account the volume belongs to when the tests run as root.
const KERNEL: (u32, u32) = (4242, 4343);

fn now() -> DateTime<Utc> {
    "2026-12-04T00:00:00Z".parse().unwrap()
}

fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

struct Volume {
    tmp: tempfile::TempDir,
    paths: Paths,
}

/// A volume under a temporary home, its kernel and audit directories and
/// `kernel/.lock` made (as a daemon that has run leaves them).
fn volume() -> Volume {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = PathsConfig {
        home: Some(tmp.path().join("home")),
        ..PathsConfig::default()
    };
    let paths = Paths::resolve(&InstallLayout::LinuxFhs, &cfg).unwrap();
    fs::create_dir_all(paths.kernel_dir()).unwrap();
    fs::create_dir_all(paths.audit_dir()).unwrap();
    fs::write(paths.kernel_lock(), "").unwrap();
    Volume { tmp, paths }
}

/// `dir` and everything below it.
fn tree(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![dir.to_owned()];
    if dir.is_dir() && !dir.is_symlink() {
        for entry in fs::read_dir(dir).unwrap() {
            out.extend(tree(&entry.unwrap().path()));
        }
    }
    out
}

/// Every path below `dir` with its owner, mode and bytes (a link's target).
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, (u32, u32, u32, Vec<u8>)> {
    tree(dir)
        .into_iter()
        .map(|path| {
            let meta = fs::symlink_metadata(&path).unwrap();
            let bytes = if meta.is_symlink() {
                fs::read_link(&path)
                    .unwrap()
                    .into_os_string()
                    .into_encoded_bytes()
            } else if meta.is_file() {
                fs::read(&path).unwrap()
            } else {
                Vec::new()
            };
            (path, (meta.uid(), meta.gid(), meta.mode(), bytes))
        })
        .collect()
}

/// As root, hand the volume to the kernel account (and let it through the
/// temporary directory), as a daemon that has run leaves it. Otherwise the
/// user who runs the tests owns it already.
fn kernel_owned(v: &Volume) {
    if !is_root() {
        return;
    }
    fs::set_permissions(v.tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
    for path in tree(v.paths.home()) {
        std::os::unix::fs::lchown(&path, Some(KERNEL.0), Some(KERNEL.1)).unwrap();
    }
}

/// `rescue`'s way: the lock taken once (as root in the container), then
/// the work done as the kernel account.
fn offline<T: Send>(v: &Volume, f: impl FnOnce(&VolumeLock) -> T + Send) -> T {
    kernel_owned(v);
    let lock = VolumeLock::take(&v.paths).unwrap();
    lock.as_owner(|| f(&lock)).unwrap()
}

fn small() -> AuditSettings {
    AuditSettings {
        segment_max_bytes: 1500,
        ..AuditSettings::default()
    }
}

fn quarantining() -> AuditSettings {
    AuditSettings {
        on_broken_chain: OnBrokenChain::Quarantine,
        ..small()
    }
}

fn event(n: usize) -> AuditEvent {
    let mut e = AuditEvent::new("service.started", Principal::Kernel, format!("event {n}"));
    e.data = serde_json::json!({"n": n, "pad": "x".repeat(60)});
    e
}

fn rescue_invoked() -> AuditEvent {
    let mut e = AuditEvent::new("rescue.invoked", Principal::Operator, "rescue audit-verify");
    e.data = serde_json::json!({"mode": "direct", "action": "audit-verify"});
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

/// Alter the summary of the middle record of `segment` (it keeps its own
/// link, the next record's no longer matches); its sequence number.
fn tamper(segment: &Path) -> u64 {
    let text = fs::read_to_string(segment).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    assert!(lines.len() >= 3, "{}", lines.len());
    let middle = lines.len() / 2;
    let seq = serde_json::from_str::<AuditRecord>(&lines[middle])
        .unwrap()
        .seq;
    lines[middle] = lines[middle].replacen("\"event ", "\"Event ", 1);
    fs::write(segment, lines.join("\n") + "\n").unwrap();
    seq
}

/// While the daemon holds `kernel/.lock`, it cannot be taken (`Held`,
/// naming the pid the daemon wrote). Taken, it holds the daemon and other
/// tools out in turn and names this process: its pid is written, not the
/// last daemon's. The audit log opens under the lock taken once (#302 B1).
#[test]
fn the_lock_is_taken_once_and_names_its_holder() {
    let v = volume();
    kernel_owned(&v);
    let daemon = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(v.paths.kernel_lock())
        .unwrap();
    fs4::FileExt::lock(&daemon).unwrap();
    fs::write(v.paths.kernel_lock(), "4242\n").unwrap();
    let err = VolumeLock::take(&v.paths).unwrap_err();
    assert!(
        matches!(
            err,
            LockError::Held {
                holder: Some(4242),
                ..
            }
        ),
        "{err:?}"
    );
    assert!(err.to_string().contains("pid 4242"), "{err}");
    assert!(err.to_string().contains("another rescue"), "{err}");
    drop(daemon);

    let lock = VolumeLock::take(&v.paths).unwrap();
    let me = std::process::id();
    assert_eq!(
        fs::read_to_string(v.paths.kernel_lock()).unwrap(),
        format!("{me}\n")
    );
    let err = VolumeLock::take(&v.paths).unwrap_err();
    assert!(
        matches!(err, LockError::Held { holder: Some(pid), .. } if pid == me),
        "{err:?}"
    );
    // The daemon is kept out as well.
    let daemon = fs::File::open(v.paths.kernel_lock()).unwrap();
    assert!(matches!(
        fs4::FileExt::try_lock(&daemon),
        Err(fs4::TryLockError::WouldBlock)
    ));
    // The log opens under this lock: no second `flock` of its own.
    let tail = lock
        .as_owner(|| {
            OfflineAudit::open(&lock, &AuditSettings::default(), now())
                .unwrap()
                .tail_seq()
        })
        .unwrap();
    assert_eq!(tail, 0);
    drop(lock);
    assert!(VolumeLock::take(&v.paths).is_ok());
}

/// #319: an offline tool never creates `kernel/.lock` (run as root it would
/// be root's, and the kernel account's daemon could not open it at its
/// next start): without the file the lock is refused, and none is made.
#[test]
fn a_missing_lock_is_refused_and_never_created() {
    let v = volume();
    fs::remove_file(v.paths.kernel_lock()).unwrap();
    let err = VolumeLock::take(&v.paths).unwrap_err();
    assert!(matches!(err, LockError::Missing { .. }), "{err:?}");
    assert!(!v.paths.kernel_lock().exists());
}

/// A `.lock` or a `kernel/` that is a link is refused, and what it points
/// to is neither locked nor written; a lock that is not a regular file is
/// refused.
#[test]
fn a_linked_lock_or_kernel_dir_is_refused() {
    let v = volume();
    let elsewhere = v.tmp.path().join("elsewhere");
    fs::write(&elsewhere, "keep").unwrap();
    fs::remove_file(v.paths.kernel_lock()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, v.paths.kernel_lock()).unwrap();
    let err = VolumeLock::take(&v.paths).unwrap_err();
    assert!(matches!(err, LockError::Io { .. }), "{err:?}");
    assert!(err.to_string().contains("symbolic link"), "{err}");
    assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "keep");

    // `kernel/` itself a link to a directory with a `.lock` in it.
    let other = v.tmp.path().join("other");
    fs::create_dir(&other).unwrap();
    fs::write(other.join(".lock"), "keep").unwrap();
    let kernel = v.paths.kernel_dir();
    fs::rename(&kernel, v.tmp.path().join("kernel.real")).unwrap();
    std::os::unix::fs::symlink(&other, &kernel).unwrap();
    let err = VolumeLock::take(&v.paths).unwrap_err();
    assert!(matches!(err, LockError::Io { .. }), "{err:?}");
    assert_eq!(fs::read_to_string(other.join(".lock")).unwrap(), "keep");
    fs::remove_file(&kernel).unwrap();
    fs::rename(v.tmp.path().join("kernel.real"), &kernel).unwrap();

    // A directory is not the daemon's lock file.
    fs::remove_file(v.paths.kernel_lock()).unwrap();
    fs::create_dir(v.paths.kernel_lock()).unwrap();
    assert!(matches!(
        VolumeLock::take(&v.paths),
        Err(LockError::Io { .. })
    ));
}

/// `rescue.invoked` and the like continue the chain: each record synced,
/// `head.json` gone so the next start walks to the real tail, and the
/// daemon's own start afterwards finds the chain intact and goes on after
/// them.
#[tokio::test]
async fn offline_records_continue_the_chain() {
    let v = volume();
    let dir = v.paths.audit_dir();
    written(&dir, 5).await;
    offline(&v, |lock| {
        let mut offline = OfflineAudit::open(lock, &AuditSettings::default(), now()).unwrap();
        assert_eq!(offline.tail_seq(), 5);
        assert_eq!(offline.recovery(), &Recovery::Clean);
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
    });

    let all = records(&dir);
    assert_eq!(all.len(), 7);
    assert_eq!(all[5].kind, "rescue.invoked");
    // The daemon's next start: intact, and the next record is number 8.
    let opened = open_audit(&dir, &AuditSettings::default(), now()).unwrap();
    assert_eq!(opened.status, ChainStatus::Intact);
    assert_eq!(opened.log.next().0, 8);
    verify_all(&dir).unwrap();
}

/// A torn tail is cut off at open, as at startup, and reported (#302 minor
/// 2): the next start sees a clean log, so the caller records it.
#[tokio::test]
async fn a_torn_tail_is_repaired_and_reported() {
    let v = volume();
    let dir = v.paths.audit_dir();
    written(&dir, 5).await;
    let (_, active) = list_segments(&dir).unwrap().pop().unwrap();
    let len = fs::metadata(&active).unwrap().len();
    let mut torn = fs::OpenOptions::new().append(true).open(&active).unwrap();
    std::io::Write::write_all(&mut torn, b"{\"v\":1,\"seq\":6,\"pr").unwrap();
    drop(torn);
    offline(&v, |lock| {
        let mut offline = OfflineAudit::open(lock, &AuditSettings::default(), now()).unwrap();
        assert_eq!(
            offline.recovery(),
            &Recovery::TornTail {
                from_offset: len,
                dropped_bytes: 18
            }
        );
        assert_eq!(offline.pruned_leftovers(), 0);
        assert_eq!(offline.tail_seq(), 5);
        assert_eq!(offline.append(rescue_invoked(), now()).unwrap(), 6);
        offline.verify().unwrap();
    });
}

/// A break that opening finds (here inside the active segment, walked
/// whole because a crash left no `head.json`): under
/// `refuse` the open fails and not a byte of the log changes (#302 minor 1
/// and 4); `verify_all` locates it without the lock. Opened under
/// `quarantine` the suspect segment is quarantined behind its anchor, the
/// chain goes on (`rescue.invoked` is its first record after the gap) and
/// verifies, and the daemon's next start reports the quarantine.
#[tokio::test]
async fn a_break_opening_finds_is_refused_unchanged_or_quarantined() {
    let v = volume();
    let dir = v.paths.audit_dir();
    written(&dir, 40).await;
    // At least three records in the active segment, to break one inside it,
    // and no `head.json` (a crash) so that opening walks all of it.
    written(&dir, 3).await;
    fs::remove_file(dir.join("head.json")).unwrap();
    let segments = list_segments(&dir).unwrap();
    let (active_first, active) = segments.last().unwrap().clone();
    let bad = tamper(&active) + 1;
    kernel_owned(&v);
    let before = snapshot(&dir);
    let refused = offline(&v, |lock| {
        OfflineAudit::open(lock, &small(), now())
            .map(|_| ())
            .unwrap_err()
    });
    assert!(
        matches!(refused, AuditError::ChainBroken { first_bad_seq, .. } if first_bad_seq == bad),
        "{refused:?}"
    );
    assert_eq!(snapshot(&dir), before, "refuse changed the log");
    assert!(matches!(
        verify_all(&dir),
        Err(AuditError::ChainBroken { first_bad_seq, .. }) if first_bad_seq == bad
    ));

    let (status, resumed) = offline(&v, |lock| {
        let mut offline = OfflineAudit::open(lock, &quarantining(), now()).unwrap();
        let status = offline.status().clone();
        let resumed = offline.append(rescue_invoked(), now()).unwrap();
        offline.verify().unwrap();
        (status, resumed)
    });
    let ChainStatus::Quarantined {
        first_bad_seq,
        last_good_seq,
        moved,
        this_start,
    } = status
    else {
        panic!("{status:?}")
    };
    assert_eq!(
        (first_bad_seq, last_good_seq, this_start),
        (bad, active_first - 1, true)
    );
    assert_eq!(moved.len(), 1);
    assert!(resume_never_reuses(&before, resumed));
    let opened = open_audit(&dir, &small(), now()).unwrap();
    assert!(matches!(
        opened.status,
        ChainStatus::Quarantined {
            this_start: false,
            ..
        }
    ));
    assert_eq!(verify_all(&dir).unwrap().bridges, 1);
}

/// The resumed record's number is above every number the log had used.
fn resume_never_reuses(before: &BTreeMap<PathBuf, (u32, u32, u32, Vec<u8>)>, seq: u64) -> bool {
    before
        .values()
        .flat_map(|(_, _, _, bytes)| bytes.split(|b| *b == b'\n'))
        .filter_map(|line| serde_json::from_slice::<AuditRecord>(line).ok())
        .all(|r| r.seq < seq)
}

/// A break inside a sealed segment, which only the full verification finds:
/// the log opens under `refuse`, `rescue.invoked` is written before the
/// change (T10 §4.8), `quarantine_from` moves the segments from the broken
/// one on (that record goes with them, kept under `quarantine/`), the chain
/// goes on and verifies, and the daemon's next start reports the quarantine
/// (#302 minor 1).
#[tokio::test]
async fn a_break_in_a_sealed_segment_is_quarantined_after_rescue_invoked() {
    let v = volume();
    let dir = v.paths.audit_dir();
    written(&dir, 40).await;
    let segments = list_segments(&dir).unwrap();
    assert!(segments.len() >= 4, "{segments:?}");
    let bad = tamper(&segments[1].1) + 1;
    let (status, invoked) = offline(&v, |lock| {
        let mut offline = OfflineAudit::open(lock, &small(), now()).unwrap();
        let Err(AuditError::ChainBroken { first_bad_seq, .. }) = offline.verify() else {
            panic!("the break was not found")
        };
        assert_eq!(first_bad_seq, bad);
        let invoked = offline.append(rescue_invoked(), now()).unwrap();
        let status = offline.quarantine_from(first_bad_seq, now()).unwrap();
        let after = offline.append(rescue_invoked(), now()).unwrap();
        assert!(after > invoked, "{after} reuses a number");
        let report = offline.verify().unwrap();
        assert_eq!((report.last_seq, report.bridges), (after, 1));
        (status, invoked)
    });
    let ChainStatus::Quarantined {
        first_bad_seq,
        last_good_seq,
        moved,
        ..
    } = status
    else {
        panic!("{status:?}")
    };
    assert_eq!((first_bad_seq, last_good_seq), (bad, segments[1].0 - 1));
    assert_eq!(moved.len(), segments.len() - 1);
    // The record written before the change is kept with the moved segments.
    let kept = tree(&dir.join("quarantine"))
        .into_iter()
        .filter(|p| p.is_file())
        .any(|p| {
            fs::read_to_string(p)
                .unwrap()
                .contains(&format!("\"seq\":{invoked},"))
        });
    assert!(kept, "rescue.invoked {invoked} is gone");
    let opened = open_audit(&dir, &small(), now()).unwrap();
    assert!(matches!(
        opened.status,
        ChainStatus::Quarantined {
            this_start: false,
            ..
        }
    ));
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
    let v = volume();
    let dir = v.paths.audit_dir();
    written(&dir, 40).await;
    let segments = list_segments(&dir).unwrap();
    assert!(segments.len() >= 4, "{segments:?}");
    offline(&v, |lock| {
        let mut offline = OfflineAudit::open(lock, &small(), now()).unwrap();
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
    });

    // At a boundary: the segment before goes too.
    let v = volume();
    let dir = v.paths.audit_dir();
    written(&dir, 40).await;
    let segments = list_segments(&dir).unwrap();
    offline(&v, |lock| {
        let mut offline = OfflineAudit::open(lock, &small(), now()).unwrap();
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
    });
}

/// Which sessions are open, closed or corrupt, from the directories alone.
#[test]
fn sessions_are_listed_offline() {
    let v = volume();
    let paths = &v.paths;
    let (open, closed, corrupt) = (SessionId::new(), SessionId::new(), SessionId::new());
    fs::create_dir_all(paths.open_sessions().join(open.to_string())).unwrap();
    fs::create_dir_all(paths.closed_sessions().join(closed.to_string())).unwrap();
    let bad = paths.closed_sessions().join(corrupt.to_string());
    fs::create_dir_all(&bad).unwrap();
    // Set aside as corrupt (T03 §4.3.4): the log renamed, no live log.
    fs::write(bad.join("events.corrupt.jsonl"), b"").unwrap();
    fs::create_dir_all(paths.closed_sessions().join("not-a-session")).unwrap();
    let listed = list_sessions(paths).unwrap();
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

/// #319: run by root (`rescue`), everything an offline tool writes under
/// `audit/` (the segments it rotates into, anchors, `quarantine/`) is the
/// kernel account's, because it is written as that account; and the lock
/// file stays the kernel account's. Needs root (the Linux container).
#[tokio::test]
async fn what_an_offline_tool_writes_as_root_is_the_kernel_accounts() {
    if !is_root() {
        return;
    }
    let v = volume();
    let dir = v.paths.audit_dir();
    written(&dir, 40).await;
    kernel_owned(&v);
    let before = tree(&dir).len();
    offline(&v, |lock| {
        assert_eq!(lock.owner(), KERNEL);
        assert_eq!(rustix::process::geteuid().as_raw(), KERNEL.0);
        assert_eq!(rustix::process::getegid().as_raw(), KERNEL.1);
        let mut offline = OfflineAudit::open(lock, &small(), now()).unwrap();
        for n in 0..20 {
            offline.append(event(100 + n), now()).unwrap();
        }
        let segments = list_segments(&dir).unwrap();
        let (third, _) = segments[2];
        offline.quarantine_from(third + 1, now()).unwrap();
    });
    // The calling thread is still root.
    assert!(is_root());
    let after = tree(&dir);
    assert!(after.len() > before, "new segments, anchors, quarantine/");
    for path in after.iter().chain([&v.paths.kernel_lock()]) {
        let meta = fs::symlink_metadata(path).unwrap();
        assert_eq!((meta.uid(), meta.gid()), KERNEL, "{}", path.display());
    }
}

/// `as_owner_with_groups` (#339's rescue writes LISA-domain files) as the
/// kernel account itself: a group it already has is fine; one it lacks, or
/// group 0, is refused and `f` never runs. As root see the next test.
#[test]
fn the_kernel_account_works_only_with_groups_it_has() {
    if is_root() {
        return;
    }
    let v = volume();
    let lock = VolumeLock::take(&v.paths).unwrap();
    let mine = rustix::process::getegid().as_raw();
    assert_eq!(lock.as_owner_with_groups(&[mine], || 7).unwrap(), 7);
    let have: Vec<u32> = rustix::process::getgroups()
        .unwrap()
        .into_iter()
        .map(rustix::process::Gid::as_raw)
        .collect();
    let lacking = (1..u32::MAX - 1)
        .rev()
        .find(|g| *g != mine && !have.contains(g))
        .unwrap();
    for groups in [vec![lacking], vec![mine, lacking], vec![0]] {
        let ran = std::sync::atomic::AtomicBool::new(false);
        let err = lock
            .as_owner_with_groups(&groups, || {
                ran.store(true, std::sync::atomic::Ordering::SeqCst);
            })
            .unwrap_err();
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{groups:?}"
        );
        assert!(!ran.load(std::sync::atomic::Ordering::SeqCst), "{groups:?}");
        // Group 0 is refused as such, not only because the account lacks it.
        if groups == [0] {
            assert!(err.to_string().contains("root group"), "{err}");
        }
    }
}

/// As root, `as_owner_with_groups` gives the dropped thread exactly the
/// groups asked for (`as_owner`: none), and only groups the kernel account
/// belongs to in the account databases (#343 review); never group 0. The
/// drop cannot be undone: the thread has no capabilities left and cannot
/// become root again. The calling thread stays root. Needs root (the Linux
/// container).
#[cfg(target_os = "linux")]
#[test]
fn as_root_the_dropped_thread_has_exactly_the_groups_asked_for() {
    if !is_root() {
        return;
    }
    let v = volume();
    kernel_owned(&v);
    let passwd = v.tmp.path().join("passwd");
    let group = v.tmp.path().join("group");
    fs::write(
        &passwd,
        format!("kern:x:{}:{}::/:/bin/false\n", KERNEL.0, KERNEL.1),
    )
    .unwrap();
    fs::write(&group, "lisa:x:4545:kern\nother:x:4646:someone\n").unwrap();
    let lock = VolumeLock::take(&v.paths).unwrap();
    let ids = || {
        let groups: Vec<u32> = rustix::process::getgroups()
            .unwrap()
            .into_iter()
            .map(rustix::process::Gid::as_raw)
            .collect();
        let status = fs::read_to_string("/proc/thread-self/status").unwrap();
        let cap_eff = status
            .lines()
            .find_map(|l| l.strip_prefix("CapEff:"))
            .map(|v| v.trim().to_owned());
        let back = rustix::thread::set_thread_res_uid(
            rustix::process::Uid::ROOT,
            rustix::process::Uid::ROOT,
            rustix::process::Uid::ROOT,
        );
        assert_eq!(back, Err(rustix::io::Errno::PERM), "the drop is for good");
        (
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
            groups,
            cap_eff,
        )
    };
    let none = Some("0000000000000000".to_owned());
    assert_eq!(
        lock.as_owner_with_groups_in(&passwd, &group, &[4545], ids)
            .unwrap(),
        (KERNEL.0, KERNEL.1, vec![4545], none.clone())
    );
    assert_eq!(
        lock.as_owner(ids).unwrap(),
        (KERNEL.0, KERNEL.1, vec![], none)
    );
    for refused in [vec![4646], vec![4545, 0]] {
        let err = lock
            .as_owner_with_groups_in(&passwd, &group, &refused, ids)
            .unwrap_err();
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "{refused:?}"
        );
    }
    drop(lock);

    // A `kernel/` whose group is root's: the dropped thread would keep
    // group 0, so neither call works on it.
    std::os::unix::fs::lchown(v.paths.kernel_dir(), Some(KERNEL.0), Some(0)).unwrap();
    let lock = VolumeLock::take(&v.paths).unwrap();
    assert_eq!(
        lock.as_owner(|| ()).unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        lock.as_owner_with_groups_in(&passwd, &group, &[4545], || ())
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert!(is_root());
}

/// Root itself never works on the log (#302 B2): with the lock taken as
/// root, opening the log without dropping to the kernel account is refused
/// and nothing under `audit/` changes; and a volume whose `kernel/` is
/// root's (the daemon never runs as root) is refused even to root.
/// Needs root.
#[tokio::test]
async fn root_itself_never_works_on_the_log() {
    if !is_root() {
        return;
    }
    let v = volume();
    let dir = v.paths.audit_dir();
    written(&dir, 5).await;
    // A torn tail, which a root open would repair.
    let (_, active) = list_segments(&dir).unwrap().pop().unwrap();
    let mut torn = fs::OpenOptions::new().append(true).open(&active).unwrap();
    std::io::Write::write_all(&mut torn, b"{\"v\":1").unwrap();
    drop(torn);
    kernel_owned(&v);
    let before = snapshot(&dir);
    let lock = VolumeLock::take(&v.paths).unwrap();
    let Err(AuditError::Io { source, .. }) = OfflineAudit::open(&lock, &small(), now()) else {
        panic!("root opened the log")
    };
    assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(snapshot(&dir), before);
    drop(lock);

    // `kernel/` root's: nobody works on it until `rescue fix-perms`.
    for path in tree(v.paths.home()) {
        std::os::unix::fs::lchown(&path, Some(0), Some(0)).unwrap();
    }
    let before = snapshot(&dir);
    let lock = VolumeLock::take(&v.paths).unwrap();
    let err = lock.as_owner(|| ()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(OfflineAudit::open(&lock, &small(), now()).is_err());
    assert_eq!(snapshot(&dir), before);
}

/// The kernel account controls `audit/`, so it can make a segment a link
/// to a file of root's (#302 B2). The work is done as that account, so the
/// link reaches nothing: the open fails and root's file, which a root open
/// would cut to nothing as a torn tail, keeps its bytes. Needs root.
#[tokio::test]
async fn a_linked_segment_reaches_nothing_of_roots() {
    if !is_root() {
        return;
    }
    let v = volume();
    let dir = v.paths.audit_dir();
    written(&dir, 5).await;
    let secret = v.tmp.path().join("root-only");
    fs::write(&secret, "root's, no line feed").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    kernel_owned(&v);
    // What the kernel account can do in its own directory.
    std::os::unix::fs::lchown(&secret, Some(0), Some(0)).unwrap();
    let (_, active) = list_segments(&dir).unwrap().pop().unwrap();
    fs::remove_file(&active).unwrap();
    std::os::unix::fs::symlink(&secret, &active).unwrap();
    std::os::unix::fs::lchown(&active, Some(KERNEL.0), Some(KERNEL.1)).unwrap();

    let opened = offline(&v, |lock| {
        OfflineAudit::open(lock, &quarantining(), now()).map(|_| ())
    });
    assert!(opened.is_err(), "the link was followed");
    assert_eq!(fs::read_to_string(&secret).unwrap(), "root's, no line feed");
    let meta = fs::metadata(&secret).unwrap();
    assert_eq!((meta.uid(), meta.mode() & 0o7777), (0, 0o600));
}

/// The kernel account can swap `audit/quarantine` for a link to a directory
/// of root's (#302 B2). A quarantine done as that account cannot create or
/// move anything there, and nothing there changes owner (the old `give_back`
/// would have handed it over). Needs root.
#[tokio::test]
async fn a_swapped_quarantine_dir_reaches_nothing_of_roots() {
    if !is_root() {
        return;
    }
    let v = volume();
    let dir = v.paths.audit_dir();
    written(&dir, 40).await;
    let roots = v.tmp.path().join("roots");
    fs::create_dir(&roots).unwrap();
    fs::write(roots.join("keep"), "root's").unwrap();
    kernel_owned(&v);
    for path in tree(&roots) {
        std::os::unix::fs::lchown(&path, Some(0), Some(0)).unwrap();
    }
    let quarantine = dir.join("quarantine");
    std::os::unix::fs::symlink(&roots, &quarantine).unwrap();
    std::os::unix::fs::lchown(&quarantine, Some(KERNEL.0), Some(KERNEL.1)).unwrap();
    let before = snapshot(&roots);

    let segments = list_segments(&dir).unwrap();
    let quarantined = offline(&v, |lock| {
        let mut offline = OfflineAudit::open(lock, &small(), now()).unwrap();
        offline
            .quarantine_from(segments[2].0 + 1, now())
            .map(|_| ())
    });
    assert!(quarantined.is_err(), "moved into root's directory");
    assert_eq!(snapshot(&roots), before);
    assert_eq!(list_segments(&dir).unwrap(), segments, "nothing moved");
}
