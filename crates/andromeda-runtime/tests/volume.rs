//! T03-2: state volume `VERSION`, first initialization, migrations and undo
//! (T03 §4.2; F07 §3.6, §4.2, §4.5, §5.2; acceptance F07-A9, F07-A10).
#![cfg(unix)]
// Test migrations must match `volume::Prepare` even when they cannot fail.
#![allow(clippy::unnecessary_wraps)]

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use andromeda_core::encoding::hex;
use andromeda_runtime::volume::{
    CURRENT_VOLUME_VERSION, Faults, MIGRATIONS, Migration, MigrationCtx, MigrationError,
    OWNED_DIRS, Options, Phase, Prepare, Prepared, VolumeStatus, clear_pending_audit,
    ensure_volume, ensure_volume_with, list_backups, note_successful_start, pending_audit,
    read_version, restore_backup, restore_backup_with,
};
use chrono::{DateTime, Duration, TimeZone as _, Utc};
use sha2::{Digest as _, Sha256};

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 10, 9, 1, 10).unwrap()
}

fn plenty(_: &Path) -> io::Result<u64> {
    Ok(u64::MAX)
}

fn opts(migrations: &[Migration], current: u32) -> Options<'_> {
    Options {
        migrations,
        current,
        available: &plenty,
        faults: Faults::default(),
    }
}

fn with_faults(migrations: &[Migration], current: u32, faults: Faults) -> Options<'_> {
    Options {
        faults,
        ..opts(migrations, current)
    }
}

fn write(path: &Path, bytes: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(&Sha256::digest(bytes))
}

/// 1 → 2: rewrites the aggregates, adds an index and retires a task file.
fn usage_v2(ctx: &MigrationCtx<'_>) -> Result<Prepared, String> {
    let mut new = b"v2:".to_vec();
    new.extend(read(&ctx.home.join("kernel/usage/aggregates.json"))?);
    write(&ctx.work.join("kernel/usage/aggregates.json"), &new);
    write(&ctx.work.join("kernel/usage/index.json"), b"{}");
    Ok(Prepared {
        remove: vec![PathBuf::from("kernel/tasks/old.json")],
    })
}

/// 2 → 3: renames a session checkpoint.
fn checkpoint_v3(ctx: &MigrationCtx<'_>) -> Result<Prepared, String> {
    let rel = "kernel/sessions/open/s1/checkpoint";
    let bytes = read(&ctx.home.join(format!("{rel}.json")))?;
    write(&ctx.work.join(format!("{rel}.v3.json")), &bytes);
    Ok(Prepared {
        remove: vec![PathBuf::from(format!("{rel}.json"))],
    })
}

static CHAIN: [Migration; 2] = [
    Migration {
        from: 1,
        name: "usage-v2",
        touches: &["kernel/usage", "kernel/tasks"],
        prepare: usage_v2,
    },
    Migration {
        from: 2,
        name: "checkpoint-v3",
        touches: &["kernel/sessions"],
        prepare: checkpoint_v3,
    },
];

const AUDIT: &str = "kernel/audit/00000000000000000001.jsonl";

/// An initialized schema 1 volume with some data.
fn seeded() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    ensure_volume_with(home, now(), &opts(&[], 1)).unwrap();
    write(&home.join("kernel/usage/aggregates.json"), br#"{"days":1}"#);
    write(&home.join("kernel/tasks/old.json"), b"task");
    write(&home.join("kernel/sessions/open/s1/checkpoint.json"), b"cp");
    write(&home.join(AUDIT), b"{\"v\":1,\"seq\":1}\n");
    dir
}

type Snapshot = BTreeMap<String, (Option<Vec<u8>>, u32)>;

/// Every entry under `home` except `skip`, with file bytes and modes.
fn snapshot(home: &Path, skip: &str) -> Snapshot {
    fn visit(dir: &Path, home: &Path, skip: &str, out: &mut Snapshot) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let rel = path
                .strip_prefix(home)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            if rel == skip || rel.starts_with(&format!("{skip}/")) {
                continue;
            }
            let meta = fs::symlink_metadata(&path).unwrap();
            let mode = meta.permissions().mode() & 0o7777;
            if meta.is_dir() {
                out.insert(rel, (None, mode));
                visit(&path, home, skip, out);
            } else {
                out.insert(rel, (Some(fs::read(&path).unwrap()), mode));
            }
        }
    }
    let mut out = Snapshot::new();
    visit(home, home, skip, &mut out);
    out
}

fn mtimes(home: &Path) -> BTreeMap<String, SystemTime> {
    snapshot(home, "\0")
        .into_keys()
        .map(|rel| {
            let time = fs::symlink_metadata(home.join(&rel))
                .unwrap()
                .modified()
                .unwrap();
            (rel, time)
        })
        .collect()
}

fn version(home: &Path) -> String {
    fs::read_to_string(home.join("VERSION")).unwrap()
}

fn journal_phase(home: &Path) -> Option<String> {
    let bytes = fs::read(home.join("kernel/migrations/journal.json")).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    Some(value["phase"].as_str().unwrap().to_owned())
}

#[test]
fn first_start_initializes_the_volume() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    // The daemon already holds kernel/.lock.
    write(&home.join("kernel/.lock"), b"");
    let status = ensure_volume(home, now()).unwrap();
    assert_eq!(
        status,
        VolumeStatus::Initialized {
            version: CURRENT_VOLUME_VERSION
        }
    );
    assert_eq!(version(home), "1\n");
    assert_eq!(mode(&home.join("VERSION")), 0o644);
    for owned in OWNED_DIRS {
        assert_eq!(mode(&home.join("kernel").join(owned)), 0o700, "{owned}");
    }
    assert_eq!(
        ensure_volume(home, now()).unwrap(),
        VolumeStatus::Current { version: 1 }
    );
    assert!(pending_audit(home).unwrap().is_none());
}

#[test]
fn interrupted_first_start_resumes() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    // A crash after some directories, before VERSION.
    fs::create_dir_all(home.join("kernel/sessions/open")).unwrap();
    fs::create_dir_all(home.join("kernel/audit")).unwrap();
    assert_eq!(
        ensure_volume(home, now()).unwrap(),
        VolumeStatus::Initialized { version: 1 }
    );
}

#[test]
fn unversioned_volume_with_content_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    write(&home.join("kernel/tasks/t.json"), b"{}");
    let error = ensure_volume(home, now()).unwrap_err();
    assert_eq!(error.code(), "volume_unversioned");
    assert!(
        error
            .to_string()
            .ends_with("VERSION is missing but kernel/ is not empty; refusing to guess the schema")
    );
    assert!(!home.join("VERSION").exists());
}

#[test]
fn invalid_version_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    for text in [
        &b""[..],
        b"\n",
        b"abc\n",
        b"01\n",
        b"0\n",
        b"1 \n",
        b" 1\n",
        b"1\n\n",
        b"+1\n",
        b"1\r\n",
        b"4294967296\n",
        b"\xff\n",
    ] {
        fs::write(home.join("VERSION"), text).unwrap();
        let error = ensure_volume(home, now()).unwrap_err();
        assert_eq!(error.code(), "volume_version_invalid", "{text:?}");
        assert!(
            error
                .to_string()
                .ends_with("VERSION is not a single integer")
        );
    }
    for text in ["1", "1\n"] {
        fs::write(home.join("VERSION"), text).unwrap();
        assert_eq!(read_version(home).unwrap(), Some(1));
    }
}

/// F07-A9: a volume newer than the program is refused and left untouched.
#[test]
fn newer_volume_is_refused_and_untouched() {
    let dir = seeded();
    let home = dir.path();
    fs::write(home.join("VERSION"), "2\n").unwrap();
    let (before, times) = (snapshot(home, "\0"), mtimes(home));
    let error = ensure_volume(home, now()).unwrap_err();
    assert_eq!(error.code(), "volume_too_new");
    assert_eq!(
        error.to_string(),
        "state volume schema 2 is newer than this andromedad supports (up to 1); refusing to start so the volume is not damaged"
    );
    assert_eq!(snapshot(home, "\0"), before);
    assert_eq!(mtimes(home), times);
}

#[test]
fn release_migrations_form_a_chain() {
    for (i, migration) in MIGRATIONS.iter().enumerate() {
        assert_eq!(migration.from as usize, i + 1, "{}", migration.name);
    }
    assert_eq!(MIGRATIONS.len() + 1, CURRENT_VOLUME_VERSION as usize);

    let dir = seeded();
    for (list, current) in [(&CHAIN[1..], 3), (&CHAIN[..1], 3), (&CHAIN[..], 2)] {
        let error = ensure_volume_with(dir.path(), now(), &opts(list, current)).unwrap_err();
        assert!(matches!(error, MigrationError::Chain { .. }), "{error}");
        assert_eq!(error.code(), "migration_failed");
    }
    assert_eq!(version(dir.path()), "1\n");
}

#[test]
fn migrates_step_by_step_and_keeps_backups() {
    let dir = seeded();
    let home = dir.path();
    let audit = fs::read(home.join(AUDIT)).unwrap();
    let VolumeStatus::Migrated {
        from: 1,
        to: 3,
        steps,
    } = ensure_volume_with(home, now(), &opts(&CHAIN, 3)).unwrap()
    else {
        panic!("not migrated");
    };
    let names: Vec<_> = steps
        .iter()
        .map(|s| (s.name.as_str(), s.from, s.to, s.files))
        .collect();
    assert_eq!(names, [("usage-v2", 1, 2, 3), ("checkpoint-v3", 2, 3, 2)]);

    assert_eq!(version(home), "3\n");
    assert_eq!(
        fs::read(home.join("kernel/usage/aggregates.json")).unwrap(),
        br#"v2:{"days":1}"#
    );
    assert_eq!(
        fs::read(home.join("kernel/usage/index.json")).unwrap(),
        b"{}"
    );
    assert!(!home.join("kernel/tasks/old.json").exists());
    assert!(
        !home
            .join("kernel/sessions/open/s1/checkpoint.json")
            .exists()
    );
    assert_eq!(
        fs::read(home.join("kernel/sessions/open/s1/checkpoint.v3.json")).unwrap(),
        b"cp"
    );
    assert_eq!(fs::read(home.join(AUDIT)).unwrap(), audit);
    let backup = home.join("kernel/migrations/backup");
    assert_eq!(
        fs::read(backup.join("1/kernel/usage/aggregates.json")).unwrap(),
        br#"{"days":1}"#
    );
    assert_eq!(
        fs::read(backup.join("1/kernel/tasks/old.json")).unwrap(),
        b"task"
    );
    assert_eq!(
        fs::read(backup.join("2/kernel/sessions/open/s1/checkpoint.json")).unwrap(),
        b"cp"
    );
    assert!(!home.join("kernel/migrations/work").join("2").exists());
    assert!(!home.join("kernel/migrations/work").join("3").exists());

    let manifests = list_backups(home).unwrap();
    assert_eq!(manifests.len(), 2);
    let first = &manifests[0];
    assert_eq!((first.format_version, first.from, first.to), (1, 1, 2));
    assert_eq!(first.migration, "usage-v2");
    assert_eq!(
        (
            first.prepared_at,
            first.committed_at,
            first.first_started_at
        ),
        (now(), Some(now()), None)
    );
    let moved: Vec<_> = first
        .moved
        .iter()
        .map(|m| (m.path.as_str(), m.sha256.clone()))
        .collect();
    assert_eq!(
        moved,
        [
            ("kernel/usage/aggregates.json", sha256(br#"{"days":1}"#)),
            ("kernel/tasks/old.json", sha256(b"task")),
        ]
    );
    assert!(first.moved.iter().all(|m| m.mode == "0644"));
    assert_eq!(first.created, ["kernel/usage/index.json"]);
    assert_eq!(mode(&backup.join("1/manifest.json")), 0o600);
    assert_eq!(mode(&home.join("kernel/migrations/journal.json")), 0o600);

    let journal = pending_audit(home).unwrap().unwrap();
    assert_eq!(
        (journal.phase, journal.started_from, journal.to),
        (Phase::DonePendingAudit, 1, 3)
    );
    let data = journal.audit_data();
    assert_eq!(
        (data["from"].as_u64(), data["to"].as_u64()),
        (Some(1), Some(3))
    );
    assert_eq!(data["backup"], "kernel/migrations/backup/1");
    assert_eq!(data["steps"][1]["name"], "checkpoint-v3");
    assert_eq!(data["steps"][0]["files"], 3);
    clear_pending_audit(home).unwrap();
    assert!(pending_audit(home).unwrap().is_none());
    assert_eq!(
        ensure_volume_with(home, now(), &opts(&CHAIN, 3)).unwrap(),
        VolumeStatus::Current { version: 3 }
    );
}

#[test]
fn unaudited_steps_carry_into_the_next_release() {
    let dir = seeded();
    let home = dir.path();
    ensure_volume_with(home, now(), &opts(&CHAIN[..1], 2)).unwrap();
    // The daemon stopped before step 6; the next release adds 2 → 3.
    ensure_volume_with(home, now(), &opts(&CHAIN, 3)).unwrap();
    let journal = pending_audit(home).unwrap().unwrap();
    assert_eq!(
        (
            journal.started_from,
            journal.from,
            journal.to,
            journal.steps.len()
        ),
        (1, 2, 3, 2)
    );
}

fn broken(ctx: &MigrationCtx<'_>) -> Result<Prepared, String> {
    write(&ctx.work.join("kernel/usage/stale.json"), b"half");
    Err("boom".to_owned())
}

/// F07-A10: a failing `prepare` leaves `VERSION` and every file outside
/// `kernel/migrations/` byte for byte unchanged, and the next start redoes
/// it from an empty `work/`.
#[test]
fn failed_prepare_leaves_the_volume_unchanged() {
    let dir = seeded();
    let home = dir.path();
    let before = snapshot(home, "kernel/migrations");
    let failing = [Migration {
        from: 1,
        name: "broken",
        touches: &[],
        prepare: broken,
    }];
    let error = ensure_volume_with(home, now(), &opts(&failing, 2)).unwrap_err();
    assert_eq!(error.code(), "migration_failed");
    assert_eq!(
        error.to_string(),
        "migration 1→2 (\"broken\") failed in phase prepare: boom; the volume is unchanged (VERSION 1); details in kernel/migrations/journal.json"
    );
    assert_eq!(snapshot(home, "kernel/migrations"), before);
    assert_eq!(version(home), "1\n");
    assert_eq!(journal_phase(home).as_deref(), Some("prepare"));
    assert_eq!(list_backups(home).unwrap(), Vec::new());

    ensure_volume_with(home, now(), &opts(&CHAIN[..1], 2)).unwrap();
    assert!(!home.join("kernel/usage/stale.json").exists());
    assert_eq!(version(home), "2\n");
}

/// The commit of step 1 → 2 renames four times; a crash before each one
/// resumes to the same volume as an uninterrupted run.
#[test]
fn commit_resumes_after_a_crash_at_every_rename() {
    let reference = seeded();
    ensure_volume_with(reference.path(), now(), &opts(&CHAIN[..1], 2)).unwrap();
    let expected = snapshot(reference.path(), "kernel/migrations/journal.json");
    for n in 0..4 {
        let dir = seeded();
        let home = dir.path();
        let faults = Faults {
            crash_after_renames: Some(n),
            ..Faults::default()
        };
        let error =
            ensure_volume_with(home, now(), &with_faults(&CHAIN[..1], 2, faults)).unwrap_err();
        assert!(error.to_string().contains("injected crash"), "{n}: {error}");
        assert_eq!(version(home), "1\n", "{n}");
        assert_eq!(journal_phase(home).as_deref(), Some("commit"), "{n}");
        let status = ensure_volume_with(home, now(), &opts(&CHAIN[..1], 2)).unwrap();
        assert!(
            matches!(status, VolumeStatus::Migrated { from: 1, to: 2, .. }),
            "{n}"
        );
        assert_eq!(
            snapshot(home, "kernel/migrations/journal.json"),
            expected,
            "{n}"
        );
    }
}

#[test]
fn crash_after_version_is_recorded_on_the_next_start() {
    let dir = seeded();
    let home = dir.path();
    let faults = Faults {
        crash_after_version: true,
        ..Faults::default()
    };
    ensure_volume_with(home, now(), &with_faults(&CHAIN[..1], 2, faults)).unwrap_err();
    assert_eq!(version(home), "2\n");
    assert_eq!(journal_phase(home).as_deref(), Some("commit"));
    assert_eq!(
        ensure_volume_with(home, now(), &opts(&CHAIN[..1], 2)).unwrap(),
        VolumeStatus::Current { version: 2 }
    );
    let journal = pending_audit(home).unwrap().unwrap();
    assert_eq!((journal.from, journal.to, journal.steps.len()), (1, 2, 1));
}

fn stage_audit(ctx: &MigrationCtx<'_>) -> Result<Prepared, String> {
    write(
        &ctx.work.join(AUDIT),
        b"{\"v\":1,\"seq\":1,\"forged\":true}\n",
    );
    Ok(Prepared::default())
}

fn stage_version(ctx: &MigrationCtx<'_>) -> Result<Prepared, String> {
    write(&ctx.work.join("VERSION"), b"9\n");
    Ok(Prepared::default())
}

fn stage_journal(ctx: &MigrationCtx<'_>) -> Result<Prepared, String> {
    write(&ctx.work.join("kernel/migrations/journal.json"), b"{}");
    Ok(Prepared::default())
}

fn stage_symlink(ctx: &MigrationCtx<'_>) -> Result<Prepared, String> {
    fs::create_dir_all(ctx.work.join("kernel")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", ctx.work.join("kernel/link")).unwrap();
    Ok(Prepared::default())
}

fn remove_audit(_: &MigrationCtx<'_>) -> Result<Prepared, String> {
    Ok(Prepared {
        remove: vec![PathBuf::from(AUDIT)],
    })
}

fn remove_parent(_: &MigrationCtx<'_>) -> Result<Prepared, String> {
    Ok(Prepared {
        remove: vec![PathBuf::from("kernel/../../outside")],
    })
}

fn remove_absolute(_: &MigrationCtx<'_>) -> Result<Prepared, String> {
    Ok(Prepared {
        remove: vec![PathBuf::from("/etc/passwd")],
    })
}

/// Migrations never rewrite or remove audit records (F07 §3.6), the
/// framework's files, or anything outside the volume.
#[test]
fn migrations_cannot_touch_audit_or_escape_the_volume() {
    let cases: [(&'static str, Prepare, &str); 7] = [
        ("stage-audit", stage_audit, "is protected"),
        ("stage-version", stage_version, "is protected"),
        ("stage-journal", stage_journal, "is protected"),
        (
            "stage-symlink",
            stage_symlink,
            "not a regular file or directory",
        ),
        ("remove-audit", remove_audit, "is protected"),
        ("remove-parent", remove_parent, "not a plain relative path"),
        (
            "remove-absolute",
            remove_absolute,
            "not a plain relative path",
        ),
    ];
    for (name, prepare, reason) in cases {
        let dir = seeded();
        let home = dir.path();
        let before = snapshot(home, "kernel/migrations");
        let list = [Migration {
            from: 1,
            name,
            touches: &[],
            prepare,
        }];
        let error = ensure_volume_with(home, now(), &opts(&list, 2)).unwrap_err();
        assert_eq!(error.code(), "migration_failed", "{name}");
        assert!(error.to_string().contains(reason), "{name}: {error}");
        assert_eq!(snapshot(home, "kernel/migrations"), before, "{name}");
        assert_eq!(version(home), "1\n", "{name}");
    }
}

#[test]
fn live_symlink_is_not_replaced() {
    let dir = seeded();
    let home = dir.path();
    let outside = tempfile::NamedTempFile::new().unwrap();
    fs::write(outside.path(), br#"{"days":9}"#).unwrap();
    fs::remove_file(home.join("kernel/usage/aggregates.json")).unwrap();
    std::os::unix::fs::symlink(outside.path(), home.join("kernel/usage/aggregates.json")).unwrap();
    let error = ensure_volume_with(home, now(), &opts(&CHAIN[..1], 2)).unwrap_err();
    assert!(
        error.to_string().contains("is not a regular file"),
        "{error}"
    );
    assert_eq!(fs::read(outside.path()).unwrap(), br#"{"days":9}"#);
    assert_eq!(version(home), "1\n");
}

#[test]
fn insufficient_space_is_refused_before_preparing() {
    let dir = seeded();
    let home = dir.path();
    let tiny = |_: &Path| Ok(20);
    let options = Options {
        available: &tiny,
        ..opts(&CHAIN[..1], 2)
    };
    let error = ensure_volume_with(home, now(), &options).unwrap_err();
    assert_eq!(error.code(), "insufficient_space");
    // kernel/usage (10 bytes) + kernel/tasks (4 bytes).
    assert_eq!(
        error.to_string(),
        "migration 1→2 needs 2 × 14 bytes free; 20 bytes available"
    );
    assert_eq!(version(home), "1\n");
    assert_eq!(journal_phase(home), None);
    assert!(!home.join("kernel/migrations/work/2").exists());

    let failing = |_: &Path| Err(io::Error::other("statvfs failed"));
    let options = Options {
        available: &failing,
        ..opts(&CHAIN[..1], 2)
    };
    assert_eq!(
        ensure_volume_with(home, now(), &options)
            .unwrap_err()
            .code(),
        "migration_failed"
    );
}

#[test]
fn restore_backup_undoes_every_step() {
    let dir = seeded();
    let home = dir.path();
    let before = snapshot(home, "kernel/migrations");
    ensure_volume_with(home, now(), &opts(&CHAIN, 3)).unwrap();
    clear_pending_audit(home).unwrap();
    let later = now() + Duration::days(1);
    let restored = restore_backup(home, 1, later).unwrap();
    assert_eq!((restored.from, restored.to), (3, 1));
    assert_eq!(
        restored.undone,
        [
            "kernel/migrations/undone/3-20261211T090110Z",
            "kernel/migrations/undone/2-20261211T090110Z"
        ]
    );
    assert_eq!(version(home), "1\n");
    assert_eq!(snapshot(home, "kernel/migrations"), before);
    let undone = home.join("kernel/migrations/undone");
    assert_eq!(
        fs::read(undone.join("3-20261211T090110Z/kernel/sessions/open/s1/checkpoint.v3.json"))
            .unwrap(),
        b"cp"
    );
    assert_eq!(
        fs::read(undone.join("2-20261211T090110Z/kernel/usage/aggregates.json")).unwrap(),
        br#"v2:{"days":1}"#
    );
    assert!(
        undone
            .join("2-20261211T090110Z/kernel/usage/index.json")
            .exists()
    );
    assert_eq!(list_backups(home).unwrap(), Vec::new());
    assert_eq!(journal_phase(home), None);

    // The newer release migrates again on its next start.
    let status = ensure_volume_with(home, now(), &opts(&CHAIN, 3)).unwrap();
    assert!(matches!(
        status,
        VolumeStatus::Migrated { from: 1, to: 3, .. }
    ));
}

fn refused(home: &Path, target: u32, code: &str) {
    let before = snapshot(home, "\0");
    let error = restore_backup(home, target, now()).unwrap_err();
    assert_eq!(error.code(), code, "{error}");
    assert_eq!(snapshot(home, "\0"), before, "{error}");
}

#[test]
fn restore_refuses_without_changing_anything() {
    let dir = seeded();
    let home = dir.path();
    // Never migrated.
    fs::write(home.join("VERSION"), "2\n").unwrap();
    refused(home, 1, "restore_refused");
    fs::write(home.join("VERSION"), "1\n").unwrap();

    ensure_volume_with(home, now(), &opts(&CHAIN, 3)).unwrap();
    refused(home, 3, "restore_refused");
    refused(home, 0, "restore_refused");
    refused(home, 4, "restore_refused");

    // A tampered original fails the hash check before anything moves.
    let saved = home.join("kernel/migrations/backup/1/kernel/tasks/old.json");
    fs::write(&saved, b"tampered").unwrap();
    refused(home, 1, "restore_refused");
    fs::write(&saved, b"task").unwrap();

    // A manifest entry that leaves the volume.
    let manifest = home.join("kernel/migrations/backup/2/manifest.json");
    let original = fs::read(&manifest).unwrap();
    let escaped = String::from_utf8(original.clone()).unwrap().replace(
        "kernel/sessions/open/s1/checkpoint.json",
        "kernel/../../outside",
    );
    fs::write(&manifest, escaped).unwrap();
    refused(home, 2, "restore_refused");
    fs::write(&manifest, &original).unwrap();

    // A missing intermediate backup.
    let first = home.join("kernel/migrations/backup/1");
    let aside = home.join("kernel/migrations/aside");
    fs::rename(&first, &aside).unwrap();
    refused(home, 1, "restore_refused");
    fs::rename(&aside, &first).unwrap();

    assert_eq!(restore_backup(home, 1, now()).unwrap().to, 1);
}

#[test]
fn restore_waits_for_an_unfinished_migration() {
    let dir = seeded();
    let home = dir.path();
    let faults = Faults {
        crash_after_renames: Some(1),
        ..Faults::default()
    };
    ensure_volume_with(home, now(), &with_faults(&CHAIN[..1], 2, faults)).unwrap_err();
    let error = restore_backup(home, 1, now()).unwrap_err();
    assert!(
        matches!(
            error,
            MigrationError::MigrationInProgress { from: 1, to: 2 }
        ),
        "{error}"
    );
}

/// Undoing 3 → 1 renames six times; a crash before each one blocks startup
/// until the same command runs again, which finishes the undo.
#[test]
fn restore_resumes_after_a_crash_at_every_rename() {
    let reference = seeded();
    ensure_volume_with(reference.path(), now(), &opts(&CHAIN, 3)).unwrap();
    restore_backup(reference.path(), 1, now()).unwrap();
    let expected = snapshot(reference.path(), "\0");
    for n in 0..6 {
        let dir = seeded();
        let home = dir.path();
        ensure_volume_with(home, now(), &opts(&CHAIN, 3)).unwrap();
        let faults = Faults {
            crash_after_renames: Some(n),
            ..Faults::default()
        };
        restore_backup_with(home, 1, now(), faults).unwrap_err();
        assert_eq!(journal_phase(home).as_deref(), Some("undo"), "{n}");
        let error = ensure_volume_with(home, now(), &opts(&CHAIN, 3)).unwrap_err();
        assert!(
            matches!(error, MigrationError::UndoInProgress { .. }),
            "{n}: {error}"
        );
        let restored = restore_backup(home, 1, now()).unwrap();
        assert_eq!((restored.from, restored.to), (3, 1), "{n}");
        assert_eq!(snapshot(home, "\0"), expected, "{n}");
    }
}

#[test]
fn restore_refuses_a_journal_that_points_outside() {
    let dir = seeded();
    let home = dir.path();
    ensure_volume_with(home, now(), &opts(&CHAIN[..1], 2)).unwrap();
    let faults = Faults {
        crash_after_renames: Some(0),
        ..Faults::default()
    };
    restore_backup_with(home, 1, now(), faults).unwrap_err();
    let path = home.join("kernel/migrations/journal.json");
    let mut journal: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    journal["undone"] = "kernel/migrations/undone/../../../outside".into();
    fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
    let before = snapshot(home, "kernel/migrations/journal.json");
    let error = restore_backup(home, 1, now()).unwrap_err();
    assert_eq!(error.code(), "restore_refused", "{error}");
    assert_eq!(snapshot(home, "kernel/migrations/journal.json"), before);
}

#[test]
fn restore_finishes_after_a_crash_after_version() {
    let dir = seeded();
    let home = dir.path();
    ensure_volume_with(home, now(), &opts(&CHAIN[..1], 2)).unwrap();
    let faults = Faults {
        crash_after_version: true,
        ..Faults::default()
    };
    restore_backup_with(home, 1, now(), faults).unwrap_err();
    assert_eq!(version(home), "1\n");
    assert!(home.join("kernel/migrations/backup/1").exists());
    assert!(matches!(
        ensure_volume_with(home, now(), &opts(&CHAIN[..1], 2)).unwrap_err(),
        MigrationError::UndoInProgress { .. }
    ));
    let restored = restore_backup(home, 1, now()).unwrap();
    assert_eq!((restored.from, restored.to), (2, 1));
    assert!(!home.join("kernel/migrations/backup/1").exists());
    assert_eq!(journal_phase(home), None);
}

#[test]
fn backups_expire_seven_days_after_the_first_successful_start() {
    let dir = seeded();
    let home = dir.path();
    ensure_volume_with(home, now(), &opts(&CHAIN[..1], 2)).unwrap();
    let started = now() + Duration::hours(1);
    assert_eq!(
        note_successful_start(home, started).unwrap(),
        Vec::<u32>::new()
    );
    assert_eq!(
        list_backups(home).unwrap()[0].first_started_at,
        Some(started)
    );
    let almost = started + Duration::days(7) - Duration::seconds(1);
    assert_eq!(
        note_successful_start(home, almost).unwrap(),
        Vec::<u32>::new()
    );
    assert_eq!(
        note_successful_start(home, started + Duration::days(7)).unwrap(),
        [1]
    );
    assert!(!home.join("kernel/migrations/backup/1").exists());
    let error = restore_backup(home, 1, now()).unwrap_err();
    assert!(matches!(error, MigrationError::NothingToUndo), "{error}");
}
