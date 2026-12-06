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
use andromeda_core::{InstallLayout, Paths, PathsConfig};
use andromeda_runtime::volume::{
    CURRENT_VOLUME_VERSION, Faults, Journal, MIGRATIONS, Manifest, Migration, MigrationCtx,
    MigrationError, Options, Phase, Prepare, Prepared, StepReport, VolumeStatus,
    clear_pending_audit, ensure_volume, ensure_volume_with, list_backups, note_successful_start,
    pending_audit, read_version, restore_backup, restore_backup_with,
};
use chrono::{DateTime, Duration, TimeZone as _, Utc};
use serde_json::json;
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

/// A volume rooted in a temporary directory.
struct Volume {
    dir: tempfile::TempDir,
    paths: Paths,
}

impl Volume {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let cfg = PathsConfig {
            home: Some(dir.path().join("home")),
            ..PathsConfig::default()
        };
        let paths = Paths::resolve(&InstallLayout::LinuxFhs, &cfg).unwrap();
        Self { dir, paths }
    }

    fn home(&self) -> &Path {
        self.paths.home()
    }

    /// A directory beside the volume, for links that point out of it.
    fn outside(&self) -> PathBuf {
        let path = self.dir.path().join("outside");
        fs::create_dir_all(&path).unwrap();
        path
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

/// 1 → 2: rewrites the aggregates, adds an index in a new directory and
/// retires a task file.
fn usage_v2(ctx: &MigrationCtx<'_>) -> Result<Prepared, String> {
    let mut new = b"v2:".to_vec();
    new.extend(read(&ctx.home.join("kernel/usage/aggregates.json"))?);
    write(&ctx.work.join("kernel/usage/aggregates.json"), &new);
    write(&ctx.work.join("kernel/usage/v2/index.json"), b"{}");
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

/// 1 → 2 touching only a directory no start creates (`sessions/open/s1`).
static SESSION_STEP: [Migration; 1] = [Migration {
    from: 1,
    name: "checkpoint-v2",
    touches: &["kernel/sessions"],
    prepare: checkpoint_v3,
}];

const AUDIT: &str = "kernel/audit/00000000000000000001.jsonl";

/// An initialized schema 1 volume with some data.
fn seeded() -> Volume {
    let v = Volume::new();
    ensure_volume_with(&v.paths, now(), &opts(&[], 1)).unwrap();
    let home = v.home();
    write(&home.join("kernel/usage/aggregates.json"), br#"{"days":1}"#);
    write(&home.join("kernel/tasks/old.json"), b"task");
    write(&home.join("kernel/sessions/open/s1/checkpoint.json"), b"cp");
    write(&home.join(AUDIT), b"{\"v\":1,\"seq\":1}\n");
    v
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
    let v = Volume::new();
    // The daemon already holds kernel/.lock.
    write(&v.paths.kernel_lock(), b"");
    let status = ensure_volume(&v.paths, now()).unwrap();
    assert_eq!(
        status,
        VolumeStatus::Initialized {
            version: CURRENT_VOLUME_VERSION
        }
    );
    assert_eq!(version(v.home()), "1\n");
    assert_eq!(mode(&v.home().join("VERSION")), 0o644);
    for owned in [
        v.paths.migrations_dir(),
        v.paths.open_sessions(),
        v.paths.closed_sessions(),
        v.paths.audit_dir(),
        v.paths.tasks_dir(),
        v.paths.usage_dir().join("ledger"),
    ] {
        assert_eq!(mode(&owned), 0o700, "{}", owned.display());
    }
    assert_eq!(
        ensure_volume(&v.paths, now()).unwrap(),
        VolumeStatus::Current { version: 1 }
    );
    assert!(pending_audit(&v.paths).unwrap().is_none());
    // A missing owned directory is put back on a later start.
    fs::remove_dir(v.paths.tasks_dir()).unwrap();
    ensure_volume(&v.paths, now()).unwrap();
    assert!(v.paths.tasks_dir().is_dir());
}

#[test]
fn a_new_volume_root_is_world_readable() {
    let v = Volume::new();
    ensure_volume(&v.paths, now()).unwrap();
    assert_eq!(mode(v.home()), 0o755);
    assert_eq!(mode(&v.paths.kernel_dir()), 0o700);
}

#[test]
fn interrupted_first_start_resumes() {
    let v = Volume::new();
    // A crash after some directories, before VERSION.
    fs::create_dir_all(v.paths.open_sessions()).unwrap();
    fs::create_dir_all(v.paths.audit_dir()).unwrap();
    assert_eq!(
        ensure_volume(&v.paths, now()).unwrap(),
        VolumeStatus::Initialized { version: 1 }
    );
}

#[test]
fn unversioned_volume_with_content_is_refused() {
    let v = Volume::new();
    write(&v.paths.tasks_dir().join("t.json"), b"{}");
    let error = ensure_volume(&v.paths, now()).unwrap_err();
    assert_eq!(error.code(), "volume_unversioned");
    assert!(
        error
            .to_string()
            .ends_with("VERSION is missing but kernel/ is not empty; refusing to guess the schema")
    );
    assert!(!v.home().join("VERSION").exists());
}

#[test]
fn invalid_version_is_refused() {
    let v = Volume::new();
    fs::create_dir_all(v.home()).unwrap();
    let path = v.home().join("VERSION");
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
        fs::write(&path, text).unwrap();
        let error = ensure_volume(&v.paths, now()).unwrap_err();
        assert_eq!(error.code(), "volume_version_invalid", "{text:?}");
        assert!(
            error
                .to_string()
                .ends_with("VERSION is not a single integer")
        );
    }
    for text in ["1", "1\n"] {
        fs::write(&path, text).unwrap();
        assert_eq!(read_version(&v.paths).unwrap(), Some(1));
    }
    // Not a regular file: a directory, or a link (never followed).
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert_eq!(
        ensure_volume(&v.paths, now()).unwrap_err().code(),
        "volume_version_invalid"
    );
    fs::remove_dir(&path).unwrap();
    let target = v.outside().join("version");
    fs::write(&target, "1\n").unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    assert_eq!(
        ensure_volume(&v.paths, now()).unwrap_err().code(),
        "volume_version_invalid"
    );
}

/// F07-A9: a volume newer than the program is refused and left untouched.
#[test]
fn newer_volume_is_refused_and_untouched() {
    let v = seeded();
    let home = v.home();
    fs::write(home.join("VERSION"), "2\n").unwrap();
    let (before, times) = (snapshot(home, "\0"), mtimes(home));
    let error = ensure_volume(&v.paths, now()).unwrap_err();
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

    let v = seeded();
    for (list, current) in [(&CHAIN[1..], 3), (&CHAIN[..1], 3), (&CHAIN[..], 2)] {
        let error = ensure_volume_with(&v.paths, now(), &opts(list, current)).unwrap_err();
        assert!(matches!(error, MigrationError::Chain { .. }), "{error}");
        assert_eq!(error.code(), "migration_failed");
    }
    assert_eq!(version(v.home()), "1\n");
}

#[test]
fn migrates_step_by_step_and_keeps_backups() {
    let v = seeded();
    let home = v.home();
    let audit = fs::read(home.join(AUDIT)).unwrap();
    let VolumeStatus::Migrated {
        from: 1,
        to: 3,
        steps,
    } = ensure_volume_with(&v.paths, now(), &opts(&CHAIN, 3)).unwrap()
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
        fs::read(home.join("kernel/usage/v2/index.json")).unwrap(),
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
    assert!(!home.join("kernel/migrations/work/2").exists());
    assert!(!home.join("kernel/migrations/work/3").exists());

    let manifests = list_backups(&v.paths).unwrap();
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
    assert_eq!(first.created, ["kernel/usage/v2/index.json"]);
    assert_eq!(first.created_dirs, ["kernel/usage/v2"]);
    assert_eq!(mode(&backup.join("1/manifest.json")), 0o600);
    assert_eq!(mode(&home.join("kernel/migrations/journal.json")), 0o600);

    let journal = pending_audit(&v.paths).unwrap().unwrap();
    assert_eq!(
        (journal.phase, journal.started_from, journal.to),
        (Phase::DonePendingAudit, 1, 3)
    );
    clear_pending_audit(&v.paths).unwrap();
    assert!(pending_audit(&v.paths).unwrap().is_none());
    assert_eq!(
        ensure_volume_with(&v.paths, now(), &opts(&CHAIN, 3)).unwrap(),
        VolumeStatus::Current { version: 3 }
    );
}

/// 00 §8 and F07 §5.2: the journal, the manifest and the audit data keep
/// their formats across releases.
#[test]
fn journal_manifest_and_audit_formats_are_golden() {
    let journal = Journal {
        from: 2,
        to: 3,
        phase: Phase::DonePendingAudit,
        started_from: 1,
        steps: vec![StepReport {
            name: "usage-v2".into(),
            from: 1,
            to: 2,
            ms: 120,
            files: 3,
        }],
        error: None,
        undone: None,
        started_at: now(),
    };
    assert_eq!(
        serde_json::to_value(&journal).unwrap(),
        json!({"from":2,"to":3,"phase":"done_pending_audit","started_from":1,
               "steps":[{"name":"usage-v2","from":1,"to":2,"ms":120,"files":3}],
               "error":null,"undone":null,"started_at":"2026-12-10T09:01:10Z"})
    );
    assert_eq!(
        journal.audit_data(),
        json!({"from":1,"to":3,"steps":[{"name":"usage-v2","ms":120,"files":3}],
               "backup":"kernel/migrations/backup/1"})
    );
    // A newer release's journal: unknown fields are ignored, an unknown
    // phase is recognised as such.
    let newer: Journal = serde_json::from_value(json!({"from":1,"to":2,"phase":"verify",
        "started_from":1,"started_at":"2026-12-10T09:01:10Z","extra":true}))
    .unwrap();
    assert_eq!(newer.phase, Phase::Unknown);

    let manifest = json!({"format_version":1,"from":1,"to":2,"migration":"usage-v2",
        "prepared_at":"2026-12-10T09:01:10Z","committed_at":"2026-12-10T09:01:12Z",
        "first_started_at":null,"created_by":"andromedad 0.2.0",
        "moved":[{"path":"kernel/tasks/old.json","sha256":"ab","mode":"0600"}],
        "created":["kernel/usage/v2/index.json"],"created_dirs":["kernel/usage/v2"]});
    let parsed: Manifest = serde_json::from_value(manifest.clone()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), manifest);
    // F07 §5.2's example without `created_dirs`, plus a field from the future.
    let mut older = manifest;
    older.as_object_mut().unwrap().remove("created_dirs");
    older["undo_hint"] = json!("x");
    assert_eq!(
        serde_json::from_value::<Manifest>(older)
            .unwrap()
            .created_dirs
            .len(),
        0
    );
}

#[test]
fn unaudited_steps_carry_into_the_next_release() {
    let v = seeded();
    ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap();
    // The daemon stopped before step 6; the next release adds 2 → 3.
    ensure_volume_with(&v.paths, now(), &opts(&CHAIN, 3)).unwrap();
    let journal = pending_audit(&v.paths).unwrap().unwrap();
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
    let v = seeded();
    let home = v.home();
    let before = snapshot(home, "kernel/migrations");
    let failing = [Migration {
        from: 1,
        name: "broken",
        touches: &[],
        prepare: broken,
    }];
    let error = ensure_volume_with(&v.paths, now(), &opts(&failing, 2)).unwrap_err();
    assert_eq!(error.code(), "migration_failed");
    assert_eq!(
        error.to_string(),
        "migration 1→2 (\"broken\") failed in phase prepare: boom; the volume is unchanged (VERSION 1); details in kernel/migrations/journal.json"
    );
    assert_eq!(snapshot(home, "kernel/migrations"), before);
    assert_eq!(version(home), "1\n");
    assert_eq!(journal_phase(home).as_deref(), Some("prepare"));
    assert_eq!(list_backups(&v.paths).unwrap(), Vec::new());

    ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap();
    assert!(!home.join("kernel/usage/stale.json").exists());
    assert_eq!(version(home), "2\n");
}

/// Crashes inside the prepare phase: after staging, and while the first
/// manifest is half written. The next start finishes the migration.
#[test]
fn a_crash_while_preparing_is_redone() {
    for faults in [
        Faults {
            crash_in_prepare: true,
            ..Faults::default()
        },
        Faults {
            crash_writing_manifest: true,
            ..Faults::default()
        },
    ] {
        let v = seeded();
        let home = v.home();
        let before = snapshot(home, "kernel/migrations");
        let error =
            ensure_volume_with(&v.paths, now(), &with_faults(&CHAIN[..1], 2, faults)).unwrap_err();
        assert!(
            error.to_string().contains("injected crash"),
            "{faults:?}: {error}"
        );
        assert_eq!(snapshot(home, "kernel/migrations"), before, "{faults:?}");
        assert_eq!(journal_phase(home).as_deref(), Some("prepare"));
        let status = ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap();
        assert!(
            matches!(status, VolumeStatus::Migrated { from: 1, to: 2, .. }),
            "{faults:?}"
        );
    }
}

/// The commit of step 1 → 2 renames four times; a crash before each one
/// resumes to the same volume as an uninterrupted run.
#[test]
fn commit_resumes_after_a_crash_at_every_rename() {
    let reference = seeded();
    ensure_volume_with(&reference.paths, now(), &opts(&CHAIN[..1], 2)).unwrap();
    let expected = snapshot(reference.home(), "kernel/migrations/journal.json");
    for n in 0..4 {
        let v = seeded();
        let home = v.home();
        let faults = Faults {
            crash_after_renames: Some(n),
            ..Faults::default()
        };
        let error =
            ensure_volume_with(&v.paths, now(), &with_faults(&CHAIN[..1], 2, faults)).unwrap_err();
        assert!(error.to_string().contains("injected crash"), "{n}: {error}");
        assert_eq!(version(home), "1\n", "{n}");
        assert_eq!(journal_phase(home).as_deref(), Some("commit"), "{n}");
        let status = ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap();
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

/// Review blocker: the release before the migration (this one, for the
/// next) refuses a volume whose commit it cannot finish, and
/// `restore-backup` undoes the partial commit to exactly the volume before.
#[test]
fn an_older_release_refuses_a_half_committed_volume() {
    for n in 0..4 {
        let v = seeded();
        let home = v.home();
        let before = snapshot(home, "kernel/migrations");
        let faults = Faults {
            crash_after_renames: Some(n),
            ..Faults::default()
        };
        ensure_volume_with(&v.paths, now(), &with_faults(&CHAIN[..1], 2, faults)).unwrap_err();
        // The operator goes back to the old image.
        let error = ensure_volume_with(&v.paths, now(), &opts(&[], 1)).unwrap_err();
        assert!(
            matches!(error, MigrationError::CommitUnfinished { from: 1, to: 2 }),
            "{n}: {error}"
        );
        assert_eq!(error.code(), "migration_failed");
        let restored = restore_backup(&v.paths, 1, now()).unwrap();
        assert_eq!((restored.from, restored.to), (1, 1), "{n}");
        assert_eq!(snapshot(home, "kernel/migrations"), before, "{n}");
        assert_eq!(journal_phase(home), None);
        assert_eq!(
            ensure_volume_with(&v.paths, now(), &opts(&[], 1)).unwrap(),
            VolumeStatus::Current { version: 1 }
        );
        // The newer release can still migrate later.
        ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap();
        assert_eq!(version(home), "2\n");
    }
    // An unfinished prepare changed nothing: the older release may start.
    let v = seeded();
    let faults = Faults {
        crash_in_prepare: true,
        ..Faults::default()
    };
    ensure_volume_with(&v.paths, now(), &with_faults(&CHAIN[..1], 2, faults)).unwrap_err();
    assert_eq!(
        ensure_volume_with(&v.paths, now(), &opts(&[], 1)).unwrap(),
        VolumeStatus::Current { version: 1 }
    );
}

/// A live file that changed between prepare and commit is not replaced.
#[test]
fn a_commit_refuses_a_file_changed_since_prepare() {
    let v = seeded();
    let home = v.home();
    let faults = Faults {
        crash_after_renames: Some(0),
        ..Faults::default()
    };
    ensure_volume_with(&v.paths, now(), &with_faults(&CHAIN[..1], 2, faults)).unwrap_err();
    fs::write(home.join("kernel/usage/aggregates.json"), b"written later").unwrap();
    let error = ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("changed after the migration was prepared"),
        "{error}"
    );
    assert_eq!(
        fs::read(home.join("kernel/usage/aggregates.json")).unwrap(),
        b"written later"
    );
    assert_eq!(version(home), "1\n");
}

#[test]
fn crash_after_version_is_recorded_on_the_next_start() {
    let v = seeded();
    let home = v.home();
    let faults = Faults {
        crash_after_version: true,
        ..Faults::default()
    };
    ensure_volume_with(&v.paths, now(), &with_faults(&CHAIN[..1], 2, faults)).unwrap_err();
    assert_eq!(version(home), "2\n");
    assert_eq!(journal_phase(home).as_deref(), Some("commit"));
    assert_eq!(
        ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap(),
        VolumeStatus::Current { version: 2 }
    );
    let journal = pending_audit(&v.paths).unwrap().unwrap();
    assert_eq!((journal.from, journal.to, journal.steps.len()), (1, 2, 1));
}

#[test]
fn a_missing_manifest_at_start_is_a_migration_failure() {
    let v = seeded();
    let faults = Faults {
        crash_after_version: true,
        ..Faults::default()
    };
    ensure_volume_with(&v.paths, now(), &with_faults(&CHAIN[..1], 2, faults)).unwrap_err();
    fs::remove_file(v.home().join("kernel/migrations/backup/1/manifest.json")).unwrap();
    let error = ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap_err();
    assert!(
        matches!(error, MigrationError::ManifestMissing { from: 1 }),
        "{error}"
    );
    assert_eq!(error.code(), "migration_failed");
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

fn stage_lisa(ctx: &MigrationCtx<'_>) -> Result<Prepared, String> {
    write(&ctx.work.join("lisa/settings.json"), b"{}");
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

/// Migrations change only `kernel/`, never audit records (F07 §3.6) or the
/// framework's files, and never anything outside the volume.
#[test]
fn migrations_cannot_touch_audit_or_escape_the_kernel() {
    let cases: [(&'static str, Prepare, &str); 8] = [
        ("stage-audit", stage_audit, "is protected"),
        ("stage-version", stage_version, "outside kernel/"),
        ("stage-journal", stage_journal, "is protected"),
        ("stage-lisa", stage_lisa, "outside kernel/"),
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
        let v = seeded();
        let home = v.home();
        let before = snapshot(home, "kernel/migrations");
        let list = [Migration {
            from: 1,
            name,
            touches: &[],
            prepare,
        }];
        let error = ensure_volume_with(&v.paths, now(), &opts(&list, 2)).unwrap_err();
        assert_eq!(error.code(), "migration_failed", "{name}");
        assert!(error.to_string().contains(reason), "{name}: {error}");
        assert_eq!(snapshot(home, "kernel/migrations"), before, "{name}");
        assert_eq!(version(home), "1\n", "{name}");
    }
}

/// Moves `dir` out of the volume and leaves a symbolic link to it.
fn link_out(v: &Volume, dir: &str) -> PathBuf {
    let target = v.outside().join(dir.replace('/', "_"));
    fs::rename(v.home().join(dir), &target).unwrap();
    std::os::unix::fs::symlink(&target, v.home().join(dir)).unwrap();
    target
}

/// Review blocker: a symbolic link in a parent directory is never followed,
/// when planning, committing or undoing.
#[test]
fn parent_directory_links_are_refused_at_every_phase() {
    // Plan: the live file's directory is a link.
    let v = seeded();
    let outside = link_out(&v, "kernel/usage");
    let before = snapshot(&outside, "\0");
    let error = ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap_err();
    assert!(
        error.to_string().contains("not a real directory"),
        "{error}"
    );
    assert_eq!(snapshot(&outside, "\0"), before);

    // Commit: a directory the daemon does not create itself becomes a link
    // after the prepare, so only the commit's own check can catch it.
    let v = seeded();
    let faults = Faults {
        crash_after_renames: Some(0),
        ..Faults::default()
    };
    ensure_volume_with(&v.paths, now(), &with_faults(&SESSION_STEP, 2, faults)).unwrap_err();
    let outside = link_out(&v, "kernel/sessions/open/s1");
    let before = snapshot(&outside, "\0");
    let error = ensure_volume_with(&v.paths, now(), &opts(&SESSION_STEP, 2)).unwrap_err();
    assert!(
        matches!(&error, MigrationError::Failed { phase: Phase::Commit, error, .. } if error.contains("not a real directory")),
        "{error}"
    );
    assert_eq!(snapshot(&outside, "\0"), before);

    // Undo: a directory becomes a link after the migration.
    let v = seeded();
    ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap();
    let outside = link_out(&v, "kernel/usage");
    let before = snapshot(&outside, "\0");
    let error = restore_backup(&v.paths, 1, now()).unwrap_err();
    assert_eq!(error.code(), "restore_refused", "{error}");
    assert_eq!(snapshot(&outside, "\0"), before);
    assert_eq!(version(v.home()), "2\n");
}

#[test]
fn live_symlink_is_not_replaced() {
    let v = seeded();
    let home = v.home();
    let outside = v.outside().join("aggregates.json");
    fs::write(&outside, br#"{"days":9}"#).unwrap();
    fs::remove_file(home.join("kernel/usage/aggregates.json")).unwrap();
    std::os::unix::fs::symlink(&outside, home.join("kernel/usage/aggregates.json")).unwrap();
    let error = ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap_err();
    assert!(
        error.to_string().contains("is not a regular file"),
        "{error}"
    );
    assert_eq!(fs::read(&outside).unwrap(), br#"{"days":9}"#);
    assert_eq!(version(home), "1\n");
}

#[test]
fn insufficient_space_is_refused_before_preparing() {
    let v = seeded();
    let home = v.home();
    let tiny = |_: &Path| Ok(20);
    let options = Options {
        available: &tiny,
        ..opts(&CHAIN[..1], 2)
    };
    let error = ensure_volume_with(&v.paths, now(), &options).unwrap_err();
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
        ensure_volume_with(&v.paths, now(), &options)
            .unwrap_err()
            .code(),
        "migration_failed"
    );
}

#[test]
fn restore_backup_undoes_every_step() {
    let v = seeded();
    let home = v.home();
    let before = snapshot(home, "kernel/migrations");
    ensure_volume_with(&v.paths, now(), &opts(&CHAIN, 3)).unwrap();
    clear_pending_audit(&v.paths).unwrap();
    let later = now() + Duration::days(1);
    let restored = restore_backup(&v.paths, 1, later).unwrap();
    assert_eq!((restored.from, restored.to), (3, 1));
    assert_eq!(
        restored.undone,
        [
            "kernel/migrations/undone/3-20261211T090110Z",
            "kernel/migrations/undone/2-20261211T090110Z"
        ]
    );
    assert_eq!(version(home), "1\n");
    // Byte for byte, including the directory the migration created.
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
            .join("2-20261211T090110Z/kernel/usage/v2/index.json")
            .exists()
    );
    assert_eq!(list_backups(&v.paths).unwrap(), Vec::new());
    assert_eq!(journal_phase(home), None);

    // The newer release migrates again on its next start.
    let status = ensure_volume_with(&v.paths, now(), &opts(&CHAIN, 3)).unwrap();
    assert!(matches!(
        status,
        VolumeStatus::Migrated { from: 1, to: 3, .. }
    ));
}

fn refused(v: &Volume, target: u32, code: &str) {
    let before = snapshot(v.home(), "\0");
    let error = restore_backup(&v.paths, target, now()).unwrap_err();
    assert_eq!(error.code(), code, "{error}");
    assert_eq!(snapshot(v.home(), "\0"), before, "{error}");
}

#[test]
fn restore_refuses_without_changing_anything() {
    let v = seeded();
    let home = v.home();
    // Never migrated.
    fs::write(home.join("VERSION"), "2\n").unwrap();
    refused(&v, 1, "restore_refused");
    fs::write(home.join("VERSION"), "1\n").unwrap();

    ensure_volume_with(&v.paths, now(), &opts(&CHAIN, 3)).unwrap();
    refused(&v, 3, "restore_refused");
    refused(&v, 0, "restore_refused");
    refused(&v, 4, "restore_refused");

    // A tampered original fails the hash check before anything moves.
    let saved = home.join("kernel/migrations/backup/1/kernel/tasks/old.json");
    fs::write(&saved, b"tampered").unwrap();
    refused(&v, 1, "restore_refused");
    fs::write(&saved, b"task").unwrap();

    // A manifest entry that leaves the volume.
    let manifest = home.join("kernel/migrations/backup/2/manifest.json");
    let original = fs::read(&manifest).unwrap();
    let escaped = String::from_utf8(original.clone()).unwrap().replace(
        "kernel/sessions/open/s1/checkpoint.json",
        "kernel/../../outside",
    );
    fs::write(&manifest, escaped).unwrap();
    refused(&v, 2, "restore_refused");
    fs::write(&manifest, &original).unwrap();

    // A missing intermediate backup.
    let first = home.join("kernel/migrations/backup/1");
    let aside = home.join("kernel/migrations/aside");
    fs::rename(&first, &aside).unwrap();
    refused(&v, 1, "restore_refused");
    fs::rename(&aside, &first).unwrap();

    assert_eq!(restore_backup(&v.paths, 1, now()).unwrap().to, 1);
}

#[test]
fn restore_refuses_a_journal_that_points_outside() {
    let v = seeded();
    ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap();
    let faults = Faults {
        crash_after_renames: Some(0),
        ..Faults::default()
    };
    restore_backup_with(&v.paths, 1, now(), faults).unwrap_err();
    let path = v.home().join("kernel/migrations/journal.json");
    let mut journal: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    journal["undone"] = "kernel/migrations/undone/../../../outside".into();
    fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
    let before = snapshot(v.home(), "kernel/migrations/journal.json");
    let error = restore_backup(&v.paths, 1, now()).unwrap_err();
    assert_eq!(error.code(), "restore_refused", "{error}");
    assert_eq!(snapshot(v.home(), "kernel/migrations/journal.json"), before);
}

/// Undoing 3 → 1 renames six times; a crash before each one blocks startup
/// until the same command runs again, which finishes the undo.
#[test]
fn restore_resumes_after_a_crash_at_every_rename() {
    let reference = seeded();
    ensure_volume_with(&reference.paths, now(), &opts(&CHAIN, 3)).unwrap();
    restore_backup(&reference.paths, 1, now()).unwrap();
    let expected = snapshot(reference.home(), "\0");
    for n in 0..6 {
        let v = seeded();
        ensure_volume_with(&v.paths, now(), &opts(&CHAIN, 3)).unwrap();
        let faults = Faults {
            crash_after_renames: Some(n),
            ..Faults::default()
        };
        restore_backup_with(&v.paths, 1, now(), faults).unwrap_err();
        assert_eq!(journal_phase(v.home()).as_deref(), Some("undo"), "{n}");
        let error = ensure_volume_with(&v.paths, now(), &opts(&CHAIN, 3)).unwrap_err();
        assert!(
            matches!(error, MigrationError::UndoInProgress { .. }),
            "{n}: {error}"
        );
        let restored = restore_backup(&v.paths, 1, now()).unwrap();
        assert_eq!((restored.from, restored.to), (3, 1), "{n}");
        assert_eq!(snapshot(v.home(), "\0"), expected, "{n}");
    }
}

#[test]
fn restore_finishes_after_a_crash_after_version() {
    let v = seeded();
    ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap();
    let faults = Faults {
        crash_after_version: true,
        ..Faults::default()
    };
    restore_backup_with(&v.paths, 1, now(), faults).unwrap_err();
    assert_eq!(version(v.home()), "1\n");
    assert!(v.home().join("kernel/migrations/backup/1").exists());
    assert!(matches!(
        ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap_err(),
        MigrationError::UndoInProgress { .. }
    ));
    let restored = restore_backup(&v.paths, 1, now()).unwrap();
    assert_eq!((restored.from, restored.to), (2, 1));
    assert!(!v.home().join("kernel/migrations/backup/1").exists());
    assert_eq!(journal_phase(v.home()), None);
}

#[test]
fn backups_expire_seven_days_after_the_first_successful_start() {
    let v = seeded();
    ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap();
    let started = now() + Duration::hours(1);
    assert_eq!(
        note_successful_start(&v.paths, started).unwrap(),
        Vec::<u32>::new()
    );
    assert_eq!(
        list_backups(&v.paths).unwrap()[0].first_started_at,
        Some(started)
    );
    let almost = started + Duration::days(7) - Duration::seconds(1);
    assert_eq!(
        note_successful_start(&v.paths, almost).unwrap(),
        Vec::<u32>::new()
    );
    assert_eq!(
        note_successful_start(&v.paths, started + Duration::days(7)).unwrap(),
        [1]
    );
    assert!(!v.home().join("kernel/migrations/backup/1").exists());
    let error = restore_backup(&v.paths, 1, now()).unwrap_err();
    assert!(matches!(error, MigrationError::NothingToUndo), "{error}");
}

/// What interrupted runs left and no journal refers to goes at the first
/// successful start: an uncommitted backup, staging, old undone copies.
#[test]
fn leftovers_are_removed_after_a_successful_start() {
    let v = seeded();
    let migrations = v.home().join("kernel/migrations");
    write(&migrations.join("backup/7/manifest.json.tmp"), b"{");
    write(&migrations.join("work/9/kernel/x"), b"x");
    write(
        &migrations.join("undone/2-20261101T000000Z/kernel/secret"),
        b"s",
    );
    write(
        &migrations.join("undone/2-20261209T000000Z/kernel/secret"),
        b"s",
    );
    note_successful_start(&v.paths, now()).unwrap();
    assert!(!migrations.join("backup/7").exists());
    assert!(!migrations.join("work/9").exists());
    assert!(!migrations.join("undone/2-20261101T000000Z").exists());
    assert!(migrations.join("undone/2-20261209T000000Z").exists());
}

/// Review: a commit refused because a live file changed after the prepare
/// must still be undoable: the file never moved, so the undo leaves it.
#[test]
fn a_commit_refused_for_a_changed_file_can_be_undone() {
    let v = seeded();
    let home = v.home();
    let faults = Faults {
        crash_after_renames: Some(0),
        ..Faults::default()
    };
    ensure_volume_with(&v.paths, now(), &with_faults(&CHAIN[..1], 2, faults)).unwrap_err();
    fs::write(home.join("kernel/usage/aggregates.json"), b"written later").unwrap();
    let error = ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap_err();
    assert!(
        matches!(
            error,
            MigrationError::Failed {
                phase: Phase::Commit,
                ..
            }
        ),
        "{error}"
    );
    let restored = restore_backup(&v.paths, 1, now()).unwrap();
    assert_eq!((restored.from, restored.to), (1, 1));
    assert_eq!(
        fs::read(home.join("kernel/usage/aggregates.json")).unwrap(),
        b"written later"
    );
    assert_eq!(journal_phase(home), None);
    assert_eq!(
        ensure_volume_with(&v.paths, now(), &opts(&[], 1)).unwrap(),
        VolumeStatus::Current { version: 1 }
    );
}

/// A crash while undoing an unfinished commit is finished by running the
/// same command again.
#[test]
fn a_crash_while_undoing_an_unfinished_commit_is_finished() {
    let v = seeded();
    let home = v.home();
    let before = snapshot(home, "kernel/migrations");
    let faults = Faults {
        crash_after_renames: Some(2),
        ..Faults::default()
    };
    ensure_volume_with(&v.paths, now(), &with_faults(&CHAIN[..1], 2, faults)).unwrap_err();
    let faults = Faults {
        crash_after_renames: Some(0),
        ..Faults::default()
    };
    restore_backup_with(&v.paths, 1, now(), faults).unwrap_err();
    assert_eq!(journal_phase(home).as_deref(), Some("undo"));
    assert!(matches!(
        ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap_err(),
        MigrationError::UndoInProgress { .. }
    ));
    restore_backup(&v.paths, 1, now()).unwrap();
    assert_eq!(snapshot(home, "kernel/migrations"), before);
    assert_eq!(journal_phase(home), None);
}

/// A bad target is refused before an unfinished migration is touched.
#[test]
fn a_bad_target_changes_nothing_even_with_a_migration_in_progress() {
    let v = seeded();
    let faults = Faults {
        crash_after_renames: Some(1),
        ..Faults::default()
    };
    ensure_volume_with(&v.paths, now(), &with_faults(&CHAIN[..1], 2, faults)).unwrap_err();
    for target in [0, 2] {
        let before = snapshot(v.home(), "\0");
        let error = restore_backup(&v.paths, target, now()).unwrap_err();
        assert!(
            matches!(error, MigrationError::BadTarget { .. }),
            "{target}: {error}"
        );
        assert_eq!(snapshot(v.home(), "\0"), before, "{target}");
    }
}

/// Settling an unfinished step keeps the earlier steps of the run that
/// still wait for their `volume.migrated` record.
#[test]
fn settling_keeps_unaudited_earlier_steps() {
    let v = seeded();
    ensure_volume_with(&v.paths, now(), &opts(&CHAIN[..1], 2)).unwrap();
    let faults = Faults {
        crash_in_prepare: true,
        ..Faults::default()
    };
    ensure_volume_with(&v.paths, now(), &with_faults(&CHAIN, 3, faults)).unwrap_err();
    restore_backup(&v.paths, 2, now()).unwrap();
    let journal = pending_audit(&v.paths).unwrap().unwrap();
    assert_eq!((journal.from, journal.to, journal.steps.len()), (1, 2, 1));
}

/// Without its manifest, a backup that holds files may hold the only copy
/// of an original: it is not deleted.
#[test]
fn a_backup_without_its_manifest_is_never_deleted() {
    let v = seeded();
    let faults = Faults {
        crash_after_renames: Some(1),
        ..Faults::default()
    };
    ensure_volume_with(&v.paths, now(), &with_faults(&CHAIN[..1], 2, faults)).unwrap_err();
    let backup = v.home().join("kernel/migrations/backup/1");
    fs::remove_file(backup.join("manifest.json")).unwrap();
    let error = restore_backup(&v.paths, 1, now()).unwrap_err();
    assert!(
        matches!(error, MigrationError::BackupMissing { from: 1 }),
        "{error}"
    );
    assert_eq!(
        fs::read(backup.join("kernel/usage/aggregates.json")).unwrap(),
        br#"{"days":1}"#
    );
}
