//! `andromeda state export|import` through the binary (T10 §4.6.9,
//! T10-18): exit codes, `--json`, the confirmation and the catalog lines.
//! What an export holds and every refusal of a changed archive are tested
//! in `andromeda-state`. Debug builds stand in for root with
//! `ANDROMEDA_TEST_RESCUE_AS_ROOT`, the tests' user being every account;
//! as real root these are skipped (the accounts would have to exist).
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use andromeda_core::{InstallLayout, Paths, PathsConfig, Principal};
use andromeda_harness::store::{Digest, GenerationStore};
use andromeda_runtime::audit::{AuditEvent, AuditSettings};
use andromeda_runtime::audit_offline::{LockError, OfflineAudit, VolumeLock};
use andromeda_runtime::chain::{ChainStart, ChainedLog};
use serde_json::Value;

fn skip_as_root() -> bool {
    let root = rustix::process::geteuid().is_root();
    if root {
        eprintln!("skipped as root: the stand-in accounts are the tests' user");
    }
    root
}

struct Volume {
    dir: tempfile::TempDir,
    config: PathBuf,
    paths: Paths,
}

/// `take`, waiting out only a hold naming this process (#376's race, as
/// `state_root` and rescue's tests meet it): these tests run the `andromeda`
/// binary, and a child forked just after another test dropped its last hold
/// on a volume's lock keeps a copy of the descriptor, and with it the flock,
/// until its exec closes it. Any other holder fails at once.
fn locked<T, E: std::fmt::Display>(
    take: impl Fn() -> Result<T, E>,
    own_hold: impl Fn(&E) -> bool,
) -> T {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match take() {
            Ok(held) => return held,
            Err(e) if own_hold(&e) && std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => panic!("{e}"),
        }
    }
}

/// Whether `error` is a hold on the lock by this very process.
fn held_by_me(error: &LockError) -> bool {
    matches!(error, LockError::Held { holder: Some(pid), .. } if *pid == std::process::id())
}

fn take(paths: &Paths) -> VolumeLock {
    locked(|| VolumeLock::take(paths), held_by_me)
}

/// A volume andromedad has started on (`started`), or an empty home.
fn volume(started: bool) -> Volume {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().display().to_string();
    let config = dir.path().join("andromedad.toml");
    fs::write(
        &config,
        format!(
            "schema = 1\n[paths]\nhome = \"{root}/home\"\nruntime_dir = \"{root}/run\"\n\
             lib_dir = \"{root}/lib\"\nworkspace = \"{root}/workspace\"\n"
        ),
    )
    .unwrap();
    let cfg = PathsConfig {
        home: Some(dir.path().join("home")),
        runtime_dir: Some(dir.path().join("run")),
        lib_dir: Some(dir.path().join("lib")),
        workspace: Some(dir.path().join("workspace")),
        ..PathsConfig::default()
    };
    let paths = Paths::resolve(&InstallLayout::LinuxFhs, &cfg).unwrap();
    fs::create_dir_all(paths.home()).unwrap();
    let v = Volume { dir, config, paths };
    if started {
        v.start();
    }
    v
}

fn private(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

impl Volume {
    /// What a first start leaves, with a LISA file.
    fn start(&self) {
        let p = &self.paths;
        fs::write(p.version_file(), "1\n").unwrap();
        for dir in [
            p.kernel_dir(),
            p.audit_dir(),
            p.usage_dir(),
            p.tasks_dir(),
            p.logs_dir(),
        ] {
            fs::create_dir_all(&dir).unwrap();
            private(&dir, 0o700);
        }
        fs::write(p.kernel_lock(), "").unwrap();
        private(&p.kernel_lock(), 0o600);
        ChainedLog::create(
            &p.usage_dir().join("2026-12-13.jsonl"),
            &ChainStart::genesis(),
            andromeda_runtime::usage::valid_line,
        )
        .unwrap();
        fs::create_dir_all(p.lisa_home().join("memory")).unwrap();
        fs::write(p.lisa_home().join("memory/notes.md"), "milk\n").unwrap();
        private(&p.lisa_home().join("memory/notes.md"), 0o600);
        let store = GenerationStore::open(&p.generations_dir()).unwrap();
        let lock = store.lock().unwrap();
        store
            .init_factory(&lock, &Digest::of(b"factory"), chrono::Utc::now())
            .unwrap();
        drop(lock);
        let lock = take(p);
        let mut audit =
            OfflineAudit::open(&lock, &AuditSettings::default(), chrono::Utc::now()).unwrap();
        audit
            .append(
                AuditEvent::new("daemon.started", Principal::Kernel, "started"),
                chrono::Utc::now(),
            )
            .unwrap();
    }

    fn state(&self, args: &[&str], as_root: bool) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_andromeda"));
        command
            .arg("--socket")
            .arg(self.dir.path().join("none.sock"))
            .arg("--lang")
            .arg("en")
            .arg("state")
            .args(args)
            .env("ANDROMEDA_CONFIG", &self.config)
            .env_remove("SUDO_USER")
            .stdin(Stdio::null());
        if as_root {
            command.env("ANDROMEDA_TEST_RESCUE_AS_ROOT", "1");
        } else {
            command.env_remove("ANDROMEDA_TEST_RESCUE_AS_ROOT");
        }
        command.output().unwrap()
    }

    fn archive(&self) -> PathBuf {
        self.dir.path().join("backup.tar")
    }

    /// What `rescue factory-reset --level lisa` leaves: nothing here (no
    /// generation tracks a LISA file in these fixtures).
    fn reset_lisa(&self) {
        fs::remove_dir_all(self.paths.lisa_home().join("memory")).unwrap();
    }

    /// `[approvals]` in the deployment configuration.
    fn approvals(&self, section: &str) {
        let mut text = fs::read_to_string(&self.config).unwrap();
        text.push_str("[approvals]\n");
        text.push_str(section);
        text.push('\n');
        fs::write(&self.config, text).unwrap();
    }

    /// What andromedad's start writes into `lisa/` (P2, then P3 with the
    /// inputs `DriftGuard::new` takes from `call_ttl_seconds`), from the
    /// templates the image installs.
    fn p3(&self, call_ttl_seconds: u64) {
        fn copy(from: &Path, to: &Path) {
            fs::create_dir_all(to).unwrap();
            for entry in fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                let target = to.join(entry.file_name());
                if entry.file_type().unwrap().is_dir() {
                    copy(&entry.path(), &target);
                } else {
                    fs::copy(entry.path(), &target).unwrap();
                }
            }
        }
        let lisa = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations/lisa");
        let defaults = self.paths.defaults_lisa_plugin();
        copy(&lisa.join("plugin"), &defaults);
        copy(&lisa.join("skills"), &defaults.join("system-skills"));
        let owners = andromeda_lisa::Owners {
            kernel_uid: rustix::process::getuid().as_raw(),
            kernel_gid: rustix::process::getgid().as_raw(),
            harness_gid: rustix::process::getgid().as_raw(),
        };
        let home = self.paths.lisa_home();
        andromeda_lisa::prepare_lisa_home(&home, &owners).unwrap();
        let inputs = andromeda_lisa::P3Inputs::from_deployment(call_ttl_seconds).unwrap();
        andromeda_lisa::p3(
            &home,
            &self.paths,
            inputs.profile,
            inputs.timing,
            env!("CARGO_PKG_VERSION"),
            &owners,
        )
        .unwrap();
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn exported(source: &Volume) -> PathBuf {
    let archive = source.archive();
    let out = source.state(&["export", archive.to_str().unwrap()], true);
    assert!(out.status.success(), "{}", text(&out.stderr));
    archive
}

#[test]
fn export_and_import_through_the_binary() {
    if skip_as_root() {
        return;
    }
    let source = volume(true);
    let archive = source.archive();
    let out = source.state(&["export", archive.to_str().unwrap()], true);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("andromedad is not running"), "{stdout}");
    assert!(
        stdout.contains("Exported: 1 generations (current 1)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Not exported: secrets, the kernel's signing key"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("Written to {}", archive.display())),
        "{stdout}"
    );
    let target = volume(false);
    let out = target.state(&["import", archive.to_str().unwrap(), "--yes"], true);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("kernel/ and its lock were made"),
        "{stdout}"
    );
    assert!(stdout.contains("Verified: export"), "{stdout}");
    assert!(
        stdout.contains("Imported. Generation 1 is current"),
        "{stdout}"
    );
    assert!(target.paths.generations_dir().join("current").exists());
    assert_eq!(
        fs::read_to_string(target.paths.lisa_home().join("memory/notes.md")).unwrap(),
        "milk\n"
    );
}

#[test]
fn json_is_one_object_on_stdout() {
    if skip_as_root() {
        return;
    }
    let source = volume(true);
    let archive = source.archive();
    let out = source.state(&["--json", "export", archive.to_str().unwrap()], true);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(answer["archive"], archive.to_str().unwrap());
    assert_eq!(answer["export"]["format"], "andromeda-state-export");
    assert_eq!(answer["sha256"].as_str().unwrap().len(), 64);
    let target = volume(false);
    let out = target.state(
        &["--json", "import", archive.to_str().unwrap(), "--yes"],
        true,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(answer["imported"], answer["export"]["export_id"]);
    assert_eq!(answer["audit_seq"], 1);
}

#[test]
fn refusals_have_their_exit_codes() {
    if skip_as_root() {
        return;
    }
    let source = volume(true);
    let archive = exported(&source);
    let code = |out: &Output| out.status.code().unwrap();
    // Not root.
    assert_eq!(code(&source.state(&["export", "/tmp/x.tar"], false)), 4);
    // An output that exists is never overwritten.
    let out = source.state(&["export", archive.to_str().unwrap()], true);
    assert_eq!(code(&out), 6, "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("never overwrites"));
    // `-` and --json both want stdout.
    assert_eq!(code(&source.state(&["--json", "export", "-"], true)), 2);
    // Nothing to export on a volume andromedad never started.
    let empty = volume(false);
    let out = empty.state(&["export", empty.archive().to_str().unwrap()], true);
    assert_eq!(code(&out), 7, "{}", text(&out.stderr));
    // No archive.
    let out = empty.state(&["import", "/nonexistent/backup.tar", "--yes"], true);
    assert_eq!(code(&out), 7, "{}", text(&out.stderr));
    assert!(
        !empty.paths.kernel_dir().exists(),
        "a missing archive changed the volume"
    );
    // A volume with a history (here, a task record), its lisa/ reset.
    source.reset_lisa();
    fs::write(
        source.paths.tasks_dir().join("t.00000000000000000000.json"),
        "{}",
    )
    .unwrap();
    let out = source.state(&["import", archive.to_str().unwrap(), "--yes"], true);
    assert_eq!(code(&out), 6, "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("cannot take an import"));
    // A changed archive.
    let mut bytes = fs::read(&archive).unwrap();
    let at = bytes.windows(5).position(|w| w == b"milk\n").unwrap();
    bytes[at] = b'M';
    let changed = source.dir.path().join("changed.tar");
    fs::write(&changed, bytes).unwrap();
    let target = volume(false);
    let out = target.state(&["import", changed.to_str().unwrap(), "--yes"], true);
    assert_eq!(code(&out), 8, "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("verification failed"));
    // The lock held: andromedad (here, this test) runs.
    let held = take(&source.paths);
    let out = source.state(
        &["export", source.dir.path().join("y.tar").to_str().unwrap()],
        true,
    );
    assert_eq!(code(&out), 6, "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains(&format!("pid {}", std::process::id())),
        "{}",
        text(&out.stderr)
    );
    drop(held);
}

/// Marks that show whether a run touched the volume: a leftover staging
/// directory (a resume would roll it back), and a pid in `kernel/.lock`
/// that no one wrote (taking the lock writes the taker's pid).
fn sentinels(v: &Volume) {
    fs::create_dir(v.paths.home().join(".import-leftover")).unwrap();
    fs::write(v.paths.kernel_lock(), "4242\n").unwrap();
}

fn untouched(v: &Volume) {
    assert!(
        v.paths.home().join(".import-leftover").exists(),
        "resumed: the leftover staging was rolled back"
    );
    assert_eq!(
        fs::read_to_string(v.paths.kernel_lock()).unwrap(),
        "4242\n",
        "the lock was taken"
    );
    let stagings: Vec<String> = fs::read_dir(v.paths.home())
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with(".import-") && n != ".import-leftover")
        .collect();
    assert!(stagings.is_empty(), "staged: {stagings:?}");
    let store = GenerationStore::open(&v.paths.generations_dir()).unwrap();
    assert_eq!(store.list().unwrap().len(), 1, "imported");
}

/// Track C's review: an import that could only be refused at the
/// confirmation (no terminal, no --yes) is refused before anything: no
/// lock taken, no resume, nothing staged.
#[test]
fn an_import_without_a_terminal_needs_yes_and_changes_nothing() {
    if skip_as_root() {
        return;
    }
    let source = volume(true);
    let archive = exported(&source);
    let target = volume(true);
    sentinels(&target);
    let out = target.state(&["import", archive.to_str().unwrap()], true);
    assert_eq!(out.status.code(), Some(6), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("needs a confirmation"),
        "{}",
        text(&out.stderr)
    );
    untouched(&target);
}

/// The same with the archive on stdin, whose message says only --yes can
/// help (there is no terminal to ask on).
#[test]
fn an_import_from_stdin_without_yes_is_refused_before_anything() {
    if skip_as_root() {
        return;
    }
    let source = volume(true);
    let archive = exported(&source);
    let target = volume(true);
    sentinels(&target);
    let mut command = Command::new(env!("CARGO_BIN_EXE_andromeda"));
    let out = command
        .arg("--socket")
        .arg(target.dir.path().join("none.sock"))
        .args(["--lang", "en", "state", "import", "-"])
        .env("ANDROMEDA_CONFIG", &target.config)
        .env("ANDROMEDA_TEST_RESCUE_AS_ROOT", "1")
        .stdin(fs::File::open(&archive).unwrap())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(6), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("archive on stdin"),
        "{}",
        text(&out.stderr)
    );
    assert!(text(&out.stderr).contains("--yes"), "{}", text(&out.stderr));
    untouched(&target);
}

/// Track C's review: as tar does, an archive is never written onto a
/// terminal; refused as a usage error before the lock is taken.
#[test]
fn an_export_to_a_terminal_is_refused() {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    if skip_as_root() {
        return;
    }
    let source = volume(true);
    fs::write(source.paths.kernel_lock(), "4242\n").unwrap();
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let slave = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name.to_str().unwrap())
        .unwrap();
    // Drained, so an export that did write to the terminal would finish
    // (and fail the assertion) rather than block on a full pty.
    let mut terminal = fs::File::from(master);
    std::thread::spawn(move || {
        let mut buf = vec![0_u8; 1 << 16];
        while matches!(std::io::Read::read(&mut terminal, &mut buf), Ok(n) if n > 0) {}
    });
    let out = Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .arg("--socket")
        .arg(source.dir.path().join("none.sock"))
        .args(["--lang", "en", "state", "export", "-"])
        .env("ANDROMEDA_CONFIG", &source.config)
        .env("ANDROMEDA_TEST_RESCUE_AS_ROOT", "1")
        .stdin(Stdio::null())
        .stdout(slave)
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("refusing to write archive contents to a terminal"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(source.paths.kernel_lock()).unwrap(),
        "4242\n",
        "the lock was taken"
    );
}

/// The coordinator's ruling on #424: a target whose lisa/ is in use (here
/// LISA's memory and a paired device) is refused even with --yes, by class
/// and count, pointing to `rescue factory-reset --level lisa`; before the
/// lock, so nothing on the volume changes (not the lock's pid, no resume,
/// nothing staged).
#[test]
fn a_lisa_in_use_is_refused_even_with_yes_and_changes_nothing() {
    if skip_as_root() {
        return;
    }
    let source = volume(true);
    let archive = exported(&source);
    let target = volume(true);
    fs::write(target.paths.lisa_home().join("devices.json"), "{}").unwrap();
    // The lock's pid only: a leftover staging would now be resumed first
    // (#424 re-review), which `an_import_cut_short_is_resumed_first` tests.
    fs::write(target.paths.kernel_lock(), "4242\n").unwrap();
    let out = target.state(&["import", archive.to_str().unwrap(), "--yes"], true);
    assert_eq!(out.status.code(), Some(6), "{}", text(&out.stderr));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("lisa/ is in use (devices 1 · memory 1)"),
        "{stderr}"
    );
    assert!(stderr.contains("factory-reset --level lisa"), "{stderr}");
    assert!(!stderr.contains("notes.md"), "{stderr}");
    assert_eq!(
        fs::read_to_string(target.paths.kernel_lock()).unwrap(),
        "4242\n",
        "the lock was taken"
    );
    let stagings: Vec<String> = fs::read_dir(target.paths.home())
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with(".import-"))
        .collect();
    assert!(stagings.is_empty(), "staged: {stagings:?}");
}

/// `state import --resume`: no archive is read; an import cut short is
/// finished or rolled back (here one that never got past staging), and with
/// nothing pending it says so.
#[test]
fn resume_needs_no_archive() {
    if skip_as_root() {
        return;
    }
    let target = volume(true);
    let staging = target.paths.home().join(".import-5e0c");
    fs::create_dir(&staging).unwrap();
    private(&staging, 0o700);
    let out = target.state(&["import", "--resume"], true);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(!staging.exists(), "not rolled back");
    assert!(
        text(&out.stdout).contains(".import-5e0c"),
        "{}",
        text(&out.stdout)
    );
    let out = target.state(&["import", "--resume"], true);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains("nothing to resume"),
        "{}",
        text(&out.stdout)
    );
    let out = target.state(&["--json", "import", "--resume"], true);
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json, serde_json::json!({"resumed": null}));
    // An archive and --resume together are a usage error.
    let out = target.state(&["import", "x.tar", "--resume"], true);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
}

/// #424 re-review: after an import cut short once it had moved the
/// archive's lisa/ in, `state import <archive>` points to `--resume`, not
/// to a lisa/ "in use" and the reset that would clear it; `--resume` then
/// finishes the import.
#[test]
fn an_import_cut_short_is_resumed_first() {
    use andromeda_state::import::{self, ImportOptions, Interrupt};
    if skip_as_root() {
        return;
    }
    let source = volume(true);
    let archive = exported(&source);
    let target = volume(true);
    target.reset_lisa();
    let me = andromeda_state::Id {
        uid: rustix::process::getuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
    };
    let accounts = andromeda_state::Accounts {
        kernel: me,
        harness: me,
        tool: me,
        workspace_gid: me.gid,
    };
    let options = ImportOptions {
        without_audit: false,
        invoker: 0,
        sudo_user: None,
        andromeda_version: env!("CARGO_PKG_VERSION").into(),
        now: chrono::Utc::now(),
    };
    {
        let (lock, _) = locked(
            || import::lock_volume(&target.paths, &accounts),
            |e| matches!(e, andromeda_state::StateError::Lock(l) if held_by_me(l)),
        );
        import::check_target(&lock, &target_settings()).unwrap();
        let staged = import::stage(
            &lock,
            &accounts,
            &mut fs::File::open(&archive).unwrap(),
            &options,
        )
        .unwrap();
        // generations, usage, tasks, lisa: four moves.
        let stopped =
            import::go_live_interrupted(&lock, &accounts, staged, &options, Interrupt::Stop(4));
        assert!(stopped.is_err());
    }
    assert!(target.paths.lisa_home().join("memory/notes.md").exists());
    let out = target.state(&["import", archive.to_str().unwrap(), "--yes"], true);
    assert_eq!(out.status.code(), Some(6), "{}", text(&out.stderr));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("state import --resume"), "{stderr}");
    assert!(!stderr.contains("in use"), "{stderr}");
    let out = target.state(&["import", "--resume"], true);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        andromeda_runtime::volume::import_pending(&target.paths)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        fs::read_to_string(target.paths.lisa_home().join("memory/notes.md")).unwrap(),
        "milk\n"
    );
}

/// #424 review: `[approvals] call_ttl_seconds` reaches the target check's
/// rendering. A target whose plugin was rendered with 900 s imports with
/// 900 in the configuration, and is refused with the default (the hook
/// timings differ), changing nothing.
#[test]
fn a_non_default_call_ttl_reaches_the_rendering() {
    if skip_as_root() {
        return;
    }
    let source = volume(true);
    let archive = exported(&source);
    let target = volume(true);
    target.reset_lisa();
    target.p3(900);
    let out = target.state(&["import", archive.to_str().unwrap(), "--yes"], true);
    assert_eq!(out.status.code(), Some(6), "{}", text(&out.stderr));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("andromedad's plugin"), "{stderr}");
    assert!(
        !target.paths.home().join("kernel/audit/imported").exists(),
        "changed nothing"
    );

    target.approvals("call_ttl_seconds = 900");
    let out = target.state(&["import", archive.to_str().unwrap(), "--yes"], true);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        fs::read_to_string(target.paths.lisa_home().join("memory/notes.md")).unwrap(),
        "milk\n"
    );
}

/// #424 review: a `call_ttl_seconds` andromedad refuses (out of range,
/// negative, not a whole number) is refused as the daemon refuses it,
/// never replaced by the default, before anything is locked or read; an
/// export and `--resume`, which render nothing, still run.
#[test]
fn an_invalid_call_ttl_is_refused_never_defaulted() {
    if skip_as_root() {
        return;
    }
    let source = volume(true);
    let archive = exported(&source);
    for (section, says) in [
        (
            "call_ttl_seconds = 30",
            "approvals.call_ttl_seconds must be within 60–3600, not 30",
        ),
        (
            "call_ttl_seconds = -600",
            "approvals.call_ttl_seconds must be within 60–3600, not -600",
        ),
        (
            "call_ttl_seconds = 3601",
            "approvals.call_ttl_seconds must be within 60–3600, not 3601",
        ),
        (
            "call_ttl_seconds = \"600\"",
            "approvals.call_ttl_seconds must be a whole number of seconds",
        ),
        (
            "call_ttl_seconds = 600.0",
            "approvals.call_ttl_seconds must be a whole number of seconds",
        ),
    ] {
        let target = volume(false);
        target.approvals(section);
        let out = target.state(&["import", archive.to_str().unwrap(), "--yes"], true);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{section}: {}",
            text(&out.stderr)
        );
        let stderr = text(&out.stderr);
        assert!(stderr.contains(says), "{section}: {stderr}");
        assert!(stderr.contains("andromedad refuses it too"), "{stderr}");
        assert!(
            !target.paths.kernel_lock().exists(),
            "{section}: nothing locked"
        );
    }
    source.approvals("call_ttl_seconds = 30");
    let again = source.dir.path().join("again.tar");
    let out = source.state(&["export", again.to_str().unwrap()], true);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let out = source.state(&["import", "--resume"], true);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("nothing to resume"));
}

/// What the target check renders andromedad's start with: the defaults.
fn target_settings() -> andromeda_state::import::TargetSettings {
    andromeda_state::import::TargetSettings {
        call_ttl_seconds: andromeda_state::import::DEFAULT_CALL_TTL_SECONDS,
        andromeda_version: env!("CARGO_PKG_VERSION").into(),
    }
}

/// #424 round 2: not knowing whether an import is pending is never "none":
/// a home that cannot be listed refuses before anything, never going on as
/// if nothing were pending.
#[test]
fn an_unreadable_home_is_not_taken_for_no_import_pending() {
    use std::os::unix::fs::PermissionsExt as _;
    if skip_as_root() {
        return;
    }
    let source = volume(true);
    let archive = exported(&source);
    let target = volume(true);
    let home = target.paths.home().to_owned();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o000)).unwrap();
    let out = target.state(&["import", archive.to_str().unwrap(), "--yes"], true);
    fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("cannot tell whether an import is pending"),
        "{}",
        text(&out.stderr)
    );
}
