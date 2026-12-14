//! `state export|import` as real root, with distinct accounts (T10-18,
//! before #424 merges): the paths a test run as the volume's owner cannot
//! reach. Export reads by descriptor as root; import makes the lock and
//! `kernel/` for the kernel account on a never-started volume, and gives
//! every restored file its account's uid and gid by role: the kernel
//! account's under `kernel/`, `generations/` and `VERSION`; in `lisa/`
//! (00 §3.3, 3770 andromeda:lisa) the harness account's group, with LISA's
//! own files the harness account's and the protected ones the kernel's; in
//! `workspace/` (2775 agent:andromeda-ws) the tool account's, with the
//! workspace group.
//!
//! Real root only, with `ANDROMEDA_TEST_ACCOUNTS=kernel,harness,tool`
//! (`tests/ci/run-root-tests-docker.sh` makes `andromeda-test-*`). Not
//! root, or without the accounts: skipped, unless `ANDROMEDA_TEST_EXPECT`
//! promises them, which then fails.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use andromeda_core::paths::{InstallLayout, Paths};
use andromeda_harness::store::{Digest, GenerationStore};
use andromeda_runtime::audit_offline::{LockError, OfflineAudit, VolumeLock};
use andromeda_runtime::chain::{ChainStart, ChainedLog};
use andromeda_runtime::usage::valid_line;
use andromeda_runtime::{AuditEvent, AuditSettings};
use andromeda_state::export::{ExportOptions, export};
use andromeda_state::import::{self, ImportOptions};
use andromeda_state::{Accounts, Id, StateError};

fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// As `andromeda-cli`'s rescue tests: root, or a skip that is refused
/// where the environment promises root.
fn needs_root() -> bool {
    if is_root() {
        return true;
    }
    assert!(
        std::env::var_os("ANDROMEDA_TEST_EXPECT").is_none(),
        "this root-only test must run as root here"
    );
    eprintln!("skipped: needs root");
    false
}

/// `take`, waiting out only a hold naming this process (#376's race, as
/// rescue's tests meet it): another test here spawns `mount`, and a child
/// forked just after this process dropped its last hold keeps a copy of
/// the descriptor, and with it the flock, until its exec closes it. Any
/// other holder fails at once.
fn locked<T>(take: impl Fn() -> Result<T, StateError>) -> T {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match take() {
            Ok(held) => return held,
            Err(StateError::Lock(LockError::Held {
                holder: Some(pid), ..
            })) if pid == std::process::id() && std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => panic!("{e}"),
        }
    }
}

fn take(paths: &Paths) -> VolumeLock {
    locked(|| VolumeLock::take(paths).map_err(StateError::from))
}

/// `name`'s uid and primary gid from `/etc/passwd`.
fn id_of(name: &str) -> Id {
    let passwd = fs::read_to_string("/etc/passwd").unwrap();
    passwd
        .lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            (fields.first() == Some(&name)).then_some(())?;
            Some(Id {
                uid: fields.get(2)?.parse().ok()?,
                gid: fields.get(3)?.parse().ok()?,
            })
        })
        .unwrap_or_else(|| panic!("no account {name} in /etc/passwd"))
}

/// The accounts of `ANDROMEDA_TEST_ACCOUNTS`. The workspace group is the
/// harness account's group: one the tool account does not own, so the
/// test tells `workspace_group` from the tool account's own group.
fn accounts() -> Option<Accounts> {
    let Ok(spec) = std::env::var("ANDROMEDA_TEST_ACCOUNTS") else {
        assert!(
            std::env::var_os("ANDROMEDA_TEST_EXPECT").is_none(),
            "ANDROMEDA_TEST_EXPECT is set, but ANDROMEDA_TEST_ACCOUNTS is not"
        );
        eprintln!("skipped: ANDROMEDA_TEST_ACCOUNTS=kernel,harness,tool is not set");
        return None;
    };
    let names: Vec<&str> = spec.split(',').collect();
    let [kernel, harness, tool] = names[..] else {
        panic!("ANDROMEDA_TEST_ACCOUNTS={spec:?} is not kernel,harness,tool");
    };
    let (kernel, harness, tool) = (id_of(kernel), id_of(harness), id_of(tool));
    assert!(
        kernel.uid != harness.uid && harness.uid != tool.uid && kernel.uid != tool.uid,
        "the three accounts must be distinct"
    );
    assert_ne!(
        harness.gid, tool.gid,
        "the harness and tool groups must differ"
    );
    Some(Accounts {
        kernel,
        harness,
        tool,
        workspace_gid: harness.gid,
    })
}

struct Vol {
    dir: tempfile::TempDir,
    paths: Paths,
}

/// An empty home the kernel account owns, below a directory every account
/// can pass through.
fn home(a: &Accounts) -> Vol {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    own(&home, a.kernel.uid, a.kernel.gid, 0o755);
    let paths = Paths::for_layout(&InstallLayout::LinuxFhs)
        .unwrap()
        .with_home(&home)
        .unwrap();
    Vol { dir, paths }
}

fn own(path: &Path, uid: u32, gid: u32, mode: u32) {
    std::os::unix::fs::lchown(path, Some(uid), Some(gid)).unwrap();
    // After the owner: a change of owner can clear set-id bits.
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn file(path: &Path, text: &str, (uid, gid): (u32, u32), mode: u32) {
    fs::write(path, text).unwrap();
    own(path, uid, gid, mode);
}

fn dir(path: &Path, (uid, gid): (u32, u32), mode: u32) {
    fs::create_dir(path).unwrap();
    own(path, uid, gid, mode);
}

/// What a first start leaves, as the accounts own it; with `used`, LISA's
/// and the workspace's files of each account too.
fn volume(a: &Accounts, used: bool) -> Vol {
    let v = home(a);
    let p = &v.paths;
    let k = (a.kernel.uid, a.kernel.gid);
    let lisa_group = a.harness.gid;
    file(&p.version_file(), "1\n", k, 0o644);
    dir(&p.kernel_dir(), k, 0o700);
    file(&p.kernel_lock(), "", k, 0o600);
    for d in [p.audit_dir(), p.usage_dir(), p.tasks_dir()] {
        dir(&d, k, 0o700);
    }
    dir(&p.logs_dir(), k, 0o750);
    dir(&p.lisa_home(), (a.kernel.uid, lisa_group), 0o3770);
    if used {
        let memory = p.lisa_home().join("memory");
        dir(&memory, (a.harness.uid, lisa_group), 0o2770);
        file(
            &memory.join("notes.md"),
            "milk\n",
            (a.harness.uid, lisa_group),
            0o640,
        );
        file(
            &p.lisa_home().join("protected.md"),
            "kept\n",
            (a.kernel.uid, lisa_group),
            0o640,
        );
        let workspace = p.home().join("workspace");
        dir(&workspace, (a.tool.uid, a.workspace_gid), 0o2775);
        file(
            &workspace.join("x.txt"),
            "work\n",
            (a.tool.uid, a.workspace_gid),
            0o664,
        );
    }
    // The kernel account's own stores, written as it (the lock dropped
    // to it, as andromedad and rescue work).
    let lock = take(p);
    let usage = p.usage_dir().join("2026-12-13.jsonl");
    let generations = p.generations_dir();
    lock.as_owner(|| {
        ChainedLog::create(&usage, &ChainStart::genesis(), valid_line).unwrap();
        let store = GenerationStore::open(&generations).unwrap();
        let held = store.lock().unwrap();
        store
            .init_factory(&held, &Digest::of(b"factory"), chrono::Utc::now())
            .unwrap();
        drop(held);
        let mut audit =
            OfflineAudit::open(&lock, &AuditSettings::default(), chrono::Utc::now()).unwrap();
        audit
            .append(
                AuditEvent::new(
                    "daemon.started",
                    andromeda_core::Principal::Kernel,
                    "fixture",
                ),
                chrono::Utc::now(),
            )
            .unwrap();
    })
    .unwrap();
    v
}

fn options() -> (ExportOptions, ImportOptions) {
    let now = chrono::Utc::now();
    (
        ExportOptions {
            include_sessions: true,
            include_workspace: true,
            no_audit: false,
            without_audit: false,
            invoker: 0,
            sudo_user: None,
            andromeda_version: "0.2.0".into(),
            now,
        },
        ImportOptions {
            without_audit: false,
            invoker: 0,
            sudo_user: None,
            andromeda_version: "0.2.0".into(),
            now,
        },
    )
}

fn exported(a: &Accounts) -> Vec<u8> {
    let source = volume(a, true);
    let lock = take(&source.paths);
    let mut archive = Vec::new();
    export(&lock, a, &options().0, &mut archive).unwrap();
    archive
}

/// Import `archive` into `target` as root; returns whether the lock and
/// `kernel/` were made.
fn imported(a: &Accounts, target: &Vol, archive: &[u8]) -> (bool, String) {
    let (lock, created) = locked(|| import::lock_volume(&target.paths, a));
    import::check_target(&lock, &target_settings()).unwrap();
    let staged = import::stage(&lock, a, &mut &archive[..], &options().1).unwrap();
    let id = staged.info.export_id.to_string();
    import::go_live(&lock, a, staged, &options().1).unwrap();
    (created, id)
}

fn below(root: &Path) -> Vec<PathBuf> {
    let mut out = vec![root.to_owned()];
    let mut i = 0;
    while i < out.len() {
        if fs::symlink_metadata(&out[i]).unwrap().is_dir() {
            let mut children: Vec<PathBuf> = fs::read_dir(&out[i])
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            children.sort();
            out.extend(children);
        }
        i += 1;
    }
    out
}

fn owner(path: &Path) -> (u32, u32, u32) {
    let meta = fs::symlink_metadata(path).unwrap();
    (meta.uid(), meta.gid(), meta.mode() & 0o7777)
}

/// Every restored file has its account's uid and gid.
fn assert_owners(a: &Accounts, p: &Paths, export_id: &str) {
    let kernel = (a.kernel.uid, a.kernel.gid);
    let mut kernel_trees = vec![
        p.generations_dir(),
        p.usage_dir(),
        p.tasks_dir(),
        p.audit_dir().join("imported").join(export_id),
    ];
    kernel_trees.push(p.version_file());
    for tree in kernel_trees {
        for path in below(&tree) {
            let (uid, gid, _) = owner(&path);
            assert_eq!(
                (uid, gid),
                kernel,
                "{} is not the kernel account's",
                path.display()
            );
        }
    }
    // The live chain, `state.imported` in it, written as the kernel account.
    for path in below(&p.audit_dir()) {
        if path.starts_with(p.audit_dir().join("imported")) {
            continue;
        }
        let (uid, gid, _) = owner(&path);
        assert_eq!((uid, gid), kernel, "{}", path.display());
    }
    let lisa = p.lisa_home();
    assert_eq!(
        owner(&lisa),
        (a.kernel.uid, a.harness.gid, 0o3770),
        "lisa/ (00 §3.3)"
    );
    assert_eq!(
        owner(&lisa.join("memory")),
        (a.harness.uid, a.harness.gid, 0o2770),
        "lisa/memory"
    );
    assert_eq!(
        owner(&lisa.join("memory/notes.md")),
        (a.harness.uid, a.harness.gid, 0o640),
        "LISA's own file"
    );
    assert_eq!(
        owner(&lisa.join("protected.md")),
        (a.kernel.uid, a.harness.gid, 0o640),
        "a protected file in lisa/"
    );
    let workspace = p.home().join("workspace");
    assert_eq!(
        owner(&workspace),
        (a.tool.uid, a.workspace_gid, 0o2775),
        "workspace/ (00 §3.3)"
    );
    assert_eq!(
        owner(&workspace.join("x.txt")),
        (a.tool.uid, a.workspace_gid, 0o664),
        "workspace/x.txt"
    );
}

/// A never-started volume: the lock and `kernel/` are made for the kernel
/// account, never root's (#319), and every file lands with its account.
#[test]
fn an_import_into_a_never_started_volume_gives_each_file_its_account() {
    if !needs_root() {
        return;
    }
    let Some(a) = accounts() else {
        return;
    };
    let archive = exported(&a);
    let target = home(&a);
    let (created, id) = imported(&a, &target, &archive);
    assert!(created, "the lock was not made by the import");
    let p = &target.paths;
    assert_eq!(
        owner(&p.kernel_dir()),
        (a.kernel.uid, a.kernel.gid, 0o700),
        "kernel/"
    );
    assert_eq!(
        owner(&p.kernel_lock()),
        (a.kernel.uid, a.kernel.gid, 0o600),
        "kernel/.lock"
    );
    assert_owners(&a, p, &id);
    // The daemon (the kernel account) can take the lock the import made.
    drop(take(p));
    let _ = &target.dir;
}

/// A factory-reset volume (what a first start leaves): its own audit log
/// stays the kernel account's, and every restored file lands as above.
#[test]
fn an_import_into_a_factory_reset_volume_gives_each_file_its_account() {
    if !needs_root() {
        return;
    }
    let Some(a) = accounts() else {
        return;
    };
    let archive = exported(&a);
    let target = volume(&a, false);
    let (created, id) = imported(&a, &target, &archive);
    assert!(!created, "the volume had a lock");
    assert_owners(&a, &target.paths, &id);
}

/// A tmpfs mounted at `path` for the life of the guard, or `None` where
/// this container may not mount (no `CAP_SYS_ADMIN`): skipped then, unless
/// `ANDROMEDA_TEST_SYS_ADMIN=1` promises it.
struct Mounted(PathBuf);

impl Mounted {
    fn tmpfs(path: &Path) -> Option<Self> {
        let ok = std::process::Command::new("mount")
            .args(["-t", "tmpfs", "tmpfs"])
            .arg(path)
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            assert!(
                std::env::var("ANDROMEDA_TEST_SYS_ADMIN").ok().as_deref() != Some("1"),
                "ANDROMEDA_TEST_SYS_ADMIN=1, but a tmpfs could not be mounted"
            );
            eprintln!("skipped: cannot mount here (no CAP_SYS_ADMIN)");
            return None;
        }
        Some(Self(path.to_owned()))
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = std::process::Command::new("umount").arg(&self.0).status();
    }
}

/// Staged on `target`, then going live: the refusal, with nothing recorded
/// and nothing staged left.
fn refused_before_going_live(a: &Accounts, target: &Vol, archive: &[u8]) -> StateError {
    let (lock, _) = locked(|| import::lock_volume(&target.paths, a));
    import::check_target(&lock, &target_settings()).unwrap();
    let staged = import::stage(&lock, a, &mut &archive[..], &options().1).unwrap();
    let error = import::go_live(&lock, a, staged, &options().1).unwrap_err();
    drop(lock);
    let recorded = andromeda_runtime::audit::list_segments(&target.paths.audit_dir())
        .unwrap()
        .iter()
        .any(|(_, p)| fs::read_to_string(p).unwrap().contains("state.imported"));
    assert!(!recorded, "state.imported was written");
    assert!(
        andromeda_runtime::volume::import_pending(&target.paths)
            .unwrap()
            .is_none(),
        "a staging directory was left"
    );
    error
}

/// #424 review, blocker 1: a live tree that is a mount point (renaming it
/// would be EBUSY once the import was recorded, and every rerun with it)
/// is refused before going live. Here the target's `lisa/` is a tmpfs.
#[test]
fn a_mount_point_in_the_target_is_refused_before_going_live() {
    if !needs_root() {
        return;
    }
    let Some(a) = accounts() else {
        return;
    };
    let archive = exported(&a);
    let target = volume(&a, false);
    let Some(_mounted) = Mounted::tmpfs(&target.paths.lisa_home()) else {
        return;
    };
    let error = refused_before_going_live(&a, &target, &archive);
    assert!(error.to_string().contains("mount point"), "{error}");
}

/// A live directory on another mount (a rename into it is EXDEV) is found
/// by the probe, before going live. Here `kernel/audit/imported/`, where
/// the archive's audit log goes, is a tmpfs.
#[test]
fn a_live_directory_on_another_mount_is_refused_before_going_live() {
    if !needs_root() {
        return;
    }
    let Some(a) = accounts() else {
        return;
    };
    let archive = exported(&a);
    let target = volume(&a, false);
    let imported = target.paths.audit_dir().join("imported");
    dir(&imported, (a.kernel.uid, a.kernel.gid), 0o700);
    let Some(_mounted) = Mounted::tmpfs(&imported) else {
        return;
    };
    own(&imported, a.kernel.uid, a.kernel.gid, 0o700);
    let error = refused_before_going_live(&a, &target, &archive);
    assert!(error.to_string().contains("another filesystem"), "{error}");
}

/// #424 re-review: removing a staging directory never goes through a mount
/// inside it. A staging that a rerun throws away holds a tmpfs here: the
/// removal stops at it, and what is mounted there is untouched.
#[test]
fn a_mount_inside_a_staging_is_never_emptied() {
    if !needs_root() {
        return;
    }
    let Some(a) = accounts() else {
        return;
    };
    let target = volume(&a, false);
    let staging = target.paths.home().join(".import-5e0c");
    dir(&staging, (a.kernel.uid, a.kernel.gid), 0o700);
    let inside = staging.join("generations");
    dir(&inside, (a.kernel.uid, a.kernel.gid), 0o700);
    let Some(_mounted) = Mounted::tmpfs(&inside) else {
        return;
    };
    fs::write(inside.join("theirs.txt"), "not ours\n").unwrap();
    let lock = take(&target.paths);
    let error = import::resume(&lock, &a).unwrap_err();
    assert!(error.to_string().contains("mount point"), "{error}");
    assert_eq!(
        fs::read_to_string(inside.join("theirs.txt")).unwrap(),
        "not ours\n"
    );
}

/// What the target check renders andromedad's start with: the defaults.
fn target_settings() -> andromeda_state::import::TargetSettings {
    andromeda_state::import::TargetSettings {
        call_ttl_seconds: andromeda_state::import::DEFAULT_CALL_TTL_SECONDS,
        andromeda_version: "0.2.0".into(),
    }
}
