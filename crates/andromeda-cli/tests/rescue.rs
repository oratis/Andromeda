#![cfg(unix)]
//! `andromeda rescue` (T10 §4.8, T10-17 part 1) on a temporary state
//! volume: the mode decision, `status`, `audit-verify`, `clear-stop` and
//! `clear-safe-mode`, with `rescue.invoked` appended before every change
//! (debug builds stand in for root with `ANDROMEDA_TEST_RESCUE_AS_ROOT`).
//! Run as root (`tests/ci/run-root-tests-docker.sh`), the volume is
//! `nobody`'s, the kernel account rescue then works as.

use std::fs;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use andromeda_core::{ChangeId, InstallLayout, Paths, PathsConfig, Principal, SessionId};
use andromeda_harness::apply::{ApplyLayout, Groups, NoPackages, Request, acknowledge, apply};
use andromeda_harness::change::{ChangeRequest, Submitter, propose};
use andromeda_harness::store::GenerationStore;
use andromeda_harness::view::{Layout, ensure_active};
use andromeda_lisa::{Owners, prepare_lisa_home};
use andromeda_runtime::audit::{AuditEvent, AuditSettings, list_segments, verify_all};
use andromeda_runtime::audit_offline::{OfflineAudit, VolumeLock};
use serde_json::{Value, json};

/// The kernel account when the tests run as root: `nobody`.
const KERNEL: (u32, u32) = (65534, 65534);

fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// A root-only test: skipped when not root, unless the job says it must
/// run (`ANDROMEDA_TEST_EXPECT`, set by the root test scripts), then a
/// failure rather than a silent skip.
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

struct Volume {
    dir: tempfile::TempDir,
    config: PathBuf,
    paths: Paths,
}

/// A state volume that andromedad has run on: `kernel/.lock`, `logs/`,
/// three audit records, generations 3 (current) and 2 (good). As root it
/// is `nobody`'s, and the configuration names that account.
fn volume() -> Volume {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().display().to_string();
    let config = dir.path().join("andromedad.toml");
    let accounts = if is_root() {
        "[accounts]\nkernel = \"nobody\"\n"
    } else {
        ""
    };
    fs::write(
        &config,
        format!(
            "schema = 1\n[paths]\nhome = \"{root}/home\"\nruntime_dir = \"{root}/run\"\n\
             lib_dir = \"{root}/lib\"\nworkspace = \"{root}/workspace\"\n[listen]\n\
             gateway = \"127.0.0.1:7780\"\n{accounts}"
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
    fs::create_dir_all(paths.audit_dir()).unwrap();
    fs::create_dir_all(paths.logs_dir()).unwrap();
    fs::create_dir_all(paths.generations_dir()).unwrap();
    // The image's factory system skills (T08-13): a store without them is
    // refused (`system_skills_missing`), as an install would be.
    fs::create_dir_all(paths.lib_dir().join("defaults/lisa-plugin/system-skills")).unwrap();
    fs::set_permissions(paths.kernel_dir(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(paths.kernel_lock(), "").unwrap();
    fs::write(paths.generations_dir().join("current"), "3\n").unwrap();
    fs::write(paths.generations_dir().join("good"), "2\n").unwrap();
    let v = Volume { dir, config, paths };
    v.kernel_owned();
    v.offline(|lock| {
        let mut audit =
            OfflineAudit::open(lock, &AuditSettings::default(), chrono::Utc::now()).unwrap();
        for n in 0..3 {
            let mut event =
                AuditEvent::new("service.started", Principal::Kernel, format!("event {n}"));
            event.data = serde_json::json!({"n": n});
            audit.append(event, chrono::Utc::now()).unwrap();
        }
    });
    v
}

impl Volume {
    /// As root, hand the volume to the kernel account (and let it through
    /// the temporary directory), as a daemon that has run leaves it.
    /// Otherwise the user who runs the tests owns it already.
    fn kernel_owned(&self) {
        if !is_root() {
            return;
        }
        fs::set_permissions(self.dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        for path in walk(self.paths.home()) {
            std::os::unix::fs::lchown(&path, Some(KERNEL.0), Some(KERNEL.1)).unwrap();
        }
    }

    /// Work on the volume offline as the kernel account, rescue's way.
    ///
    /// Taken again right after this process dropped its last hold, while
    /// the other tests of this binary spawn processes: a child forked in
    /// that moment holds a copy of the dropped descriptor, and with it the
    /// flock, until its exec closes it (`O_CLOEXEC`). That is the hold
    /// #376's macOS run met (`Held`, naming this process's pid). Only such
    /// a hold, the lock still naming this process, is waited out, briefly;
    /// any other holder fails at once.
    fn offline<T: Send>(&self, f: impl FnOnce(&VolumeLock) -> T + Send) -> T {
        // Held from the take to the drop (`lock` drops first): no child is
        // started meanwhile, so none can copy the lock's descriptor.
        let _forks = forks();
        let lock = VolumeLock::take(&self.paths).unwrap();
        lock.as_owner(|| f(&lock)).unwrap()
    }

    fn rescue(&self, args: &[&str], as_root: bool) -> Output {
        rescue_on(
            &self.dir.path().join("none.sock"),
            &self.config,
            args,
            as_root,
        )
    }

    fn records(&self) -> Vec<Value> {
        list_segments(&self.paths.audit_dir())
            .unwrap()
            .iter()
            .flat_map(|(_, path)| {
                fs::read_to_string(path)
                    .unwrap()
                    .lines()
                    .map(|line| serde_json::from_str::<Value>(line).unwrap())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn stop(&self) {
        fs::write(self.paths.stopped_file(), "{}").unwrap();
        fs::write(resuming(&self.paths), "{}").unwrap();
    }
}

/// No child of this binary keeps a dropped volume lock: every spawn and
/// every hold share [`FORKS`]. Stressed: four threads start children in a
/// loop while this thread takes and drops the lock 300 times, and every
/// take finds it free (#415, #421); without [`FORKS`] a take here meets the
/// lock still held by a forked child, naming this process.
#[test]
fn no_child_keeps_a_dropped_volume_lock() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let v = volume();
    let stop = Arc::new(AtomicBool::new(false));
    let spawners: Vec<_> = (0..4)
        .map(|_| {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut started = 0_u32;
                while !stop.load(Ordering::Relaxed) {
                    assert!(run(&mut Command::new("true")).status.success());
                    started += 1;
                }
                started
            })
        })
        .collect();
    for _ in 0..300 {
        v.offline(|_| ());
    }
    stop.store(true, Ordering::Relaxed);
    let started: u32 = spawners.into_iter().map(|t| t.join().unwrap()).sum();
    assert!(started > 0, "children were started meanwhile");
}

/// One lock, process-wide, between holding a volume lock and starting a
/// child. A child forked while a thread of this binary holds `kernel/.lock`
/// copies the descriptor and keeps the flock until its exec (`O_CLOEXEC`
/// closes it at exec, not at fork): a take right after the drop then finds
/// the lock held, naming this process (#415, #421). `Command::spawn`
/// returns only once the child has exec'd, so holding this around every
/// spawn ([`run`]) and around every hold of the lock ([`Volume::offline`])
/// means no child is ever forked while a lock descriptor is open. It is
/// never held while a child runs.
static FORKS: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn forks() -> std::sync::MutexGuard<'static, ()> {
    FORKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Every child of this binary starts here: spawned under [`FORKS`], then
/// waited for without it.
fn run(command: &mut Command) -> Output {
    let child = {
        let _forks = forks();
        command.spawn().unwrap()
    };
    child.wait_with_output().unwrap()
}

fn resuming(paths: &Paths) -> PathBuf {
    paths.kernel_dir().join("stopped.resuming")
}

fn rescue_on(socket: &Path, config: &Path, args: &[&str], as_root: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_andromeda"));
    command
        .arg("--socket")
        .arg(socket)
        .arg("rescue")
        .args(args)
        .env("ANDROMEDA_CONFIG", config)
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .env_remove("SUDO_USER")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if as_root {
        command.env("ANDROMEDA_TEST_RESCUE_AS_ROOT", "1");
    } else {
        command.env_remove("ANDROMEDA_TEST_RESCUE_AS_ROOT");
    }
    run(&mut command)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Direct mode reads the volume: generations, stop, safe mode, the
/// kernel directory, the last audit records; `--json` too. Nothing on
/// the volume changes.
#[test]
fn direct_mode_status_reads_the_volume() {
    let v = volume();
    v.stop();
    fs::write(v.paths.safe_mode_file(), r#"{"v":1,"service":"lisa"}"#).unwrap();
    let before = v.records().len();
    let output = v.rescue(&["status"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    for line in [
        "Andromeda rescue · direct mode",
        "Current generation 3 · last known good 2",
        "Emergency stop: yes",
        "Safe mode: yes (holding lisa)",
        "kernel/: owner uid",
        "mode 0700",
        "No startup failure recorded",
        "service.started",
    ] {
        assert!(stdout.contains(line), "{line}: {stdout}");
    }
    let json = v.rescue(&["--json", "status"], true);
    let report: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(report["mode"], "direct");
    assert_eq!(report["stopped"], true);
    assert_eq!(report["generations"]["current"], 3);
    assert_eq!(report["safe_mode"]["service"], "lisa");
    assert_eq!(report["audit_tail"].as_array().unwrap().len(), 3);
    assert_eq!(v.records().len(), before, "status changes nothing");
    // Plain `andromeda rescue` is status, for now.
    let plain = v.rescue(&[], true);
    assert!(text(&plain.stdout).contains("direct mode"));
}

/// `clear-stop` appends `rescue.invoked` (mode, action, uid) and only then
/// removes both stop files; the chain still verifies. Again: nothing to
/// clear, and no record.
#[test]
fn clearing_the_stop_is_audited_first() {
    let v = volume();
    v.stop();
    let output = v.rescue(&["clear-stop"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains("Emergency stop cleared"));
    assert!(text(&output.stdout).contains("Rescue does not start andromedad"));
    assert!(!v.paths.stopped_file().exists());
    assert!(!resuming(&v.paths).exists());
    let records = v.records();
    let last = records.last().unwrap();
    assert_eq!(last["kind"], "rescue.invoked");
    assert_eq!(last["principal"], "operator");
    assert_eq!(last["data"]["mode"], "direct");
    assert_eq!(last["data"]["action"], "clear-stop");
    // Who started rescue (root in the container), not the account the
    // step ran as.
    assert_eq!(
        last["data"]["uid"],
        u64::from(rustix::process::getuid().as_raw())
    );
    verify_all(&v.paths.audit_dir()).unwrap();

    let again = v.rescue(&["clear-stop"], true);
    assert_eq!(again.status.code(), Some(0));
    assert!(text(&again.stdout).contains("There is no emergency stop to clear."));
    assert_eq!(v.records().len(), records.len());
}

/// `clear-safe-mode` removes the marker, audited first.
#[test]
fn clearing_safe_mode_is_audited_first() {
    let v = volume();
    fs::write(v.paths.safe_mode_file(), r#"{"v":1,"service":"lisa"}"#).unwrap();
    let output = v.rescue(&["clear-safe-mode"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(!v.paths.safe_mode_file().exists());
    let records = v.records();
    assert_eq!(records.last().unwrap()["data"]["action"], "clear-safe-mode");
}

/// When `rescue.invoked` cannot be written the step is not taken;
/// `--without-audit` takes it and writes the record to `logs/rescue.log`.
#[test]
fn no_audit_record_no_change_unless_forced() {
    let v = volume();
    v.stop();
    let segments = list_segments(&v.paths.audit_dir()).unwrap();
    let active = &segments.last().unwrap().1;
    // The kernel account cannot write it (as root too: rescue works as
    // that account).
    fs::set_permissions(active, fs::Permissions::from_mode(0o400)).unwrap();
    let output = v.rescue(&["clear-stop"], true);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("rescue.invoked could not be written"),
        "{}",
        text(&output.stderr)
    );
    assert!(v.paths.stopped_file().exists(), "nothing changed");

    let output = v.rescue(&["clear-stop", "--without-audit"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(!v.paths.stopped_file().exists());
    assert!(text(&output.stderr).contains("Not audited"));
    let log = fs::read_to_string(v.paths.logs_dir().join("rescue.log")).unwrap();
    let line: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    assert_eq!(line["kind"], "rescue.invoked");
    assert_eq!(line["data"]["action"], "clear-stop");
    assert_eq!(line["data"]["args"]["without_audit"], true);
}

/// `audit-verify` reads the whole chain: intact (exit 0), or not (exit 8)
/// after one record was edited; it changes nothing.
#[test]
fn audit_verify_reports_the_chain() {
    let v = volume();
    let output = v.rescue(&["audit-verify"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains("Audit chain intact: records 1–3"),
        "{}",
        text(&output.stdout)
    );
    let segments = list_segments(&v.paths.audit_dir()).unwrap();
    let first = &segments[0].1;
    let edited = fs::read_to_string(first)
        .unwrap()
        .replacen("event 0", "event X", 1);
    fs::write(first, edited).unwrap();
    let output = v.rescue(&["audit-verify"], true);
    assert_eq!(output.status.code(), Some(8));
    assert!(text(&output.stderr).contains("does not verify"));
}

/// The session directories and the kernel's signing key, as andromedad
/// leaves them; returns the key's path.
fn session_logs_and_key(v: &Volume) -> PathBuf {
    fs::create_dir_all(v.paths.open_sessions()).unwrap();
    fs::create_dir_all(v.paths.closed_sessions()).unwrap();
    let keys = v.paths.keys_dir();
    fs::create_dir_all(&keys).unwrap();
    fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
    let key = keys.join(andromeda_runtime::sessions::SIGNING_KEY_FILE);
    fs::write(&key, format!("{}\n", "3a".repeat(32))).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    v.kernel_owned();
    key
}

/// An open session whose log has a line that is not JSON before a record
/// (`unreadable_line`).
fn unreadable_session_log(v: &Volume, session: &str) {
    let dir = v.paths.open_sessions().join(session);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("events.jsonl"), "not json\n{\"seq\":0}\n").unwrap();
    v.kernel_owned();
}

/// `audit-verify --sessions` (T03 §4.3.5, release item 21): the chain, then
/// every session log against the kernel's own key, read only. Intact with
/// no session; a log with a line that is not JSON before a record, and a
/// checkpoint whose log is gone, are each named with their code (exit 8);
/// `--json` carries the report; without the kernel's key nothing is
/// verified (exit 1). Nothing on the volume changes.
#[test]
fn audit_verify_sessions_checks_every_session_log() {
    let v = volume();
    let key = session_logs_and_key(&v);

    let output = v.rescue(&["audit-verify", "--sessions"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let out = text(&output.stdout);
    assert!(out.contains("Audit chain intact: records 1–3"), "{out}");
    assert!(
        out.contains("Session logs: 0 session(s), 0 record(s) verified: intact."),
        "{out}"
    );

    let unreadable = "7979a783-3202-4c37-81e0-5504bb5f0001";
    unreadable_session_log(&v, unreadable);
    let missing = "7979a783-3202-4c37-81e0-5504bb5f0002";
    let dir = v.paths.closed_sessions().join(missing);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("checkpoint.json"), "{}").unwrap();
    v.kernel_owned();
    let before: Vec<_> = walk(v.paths.home())
        .into_iter()
        // The lock file records whoever took the lock last (each run).
        .filter(|path| *path != v.paths.kernel_lock())
        .map(|path| (path.clone(), fs::read(&path).ok()))
        .collect();

    let output = v.rescue(&["audit-verify", "--sessions"], true);
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    let out = text(&output.stdout);
    assert!(out.contains("2 log(s) broken:"), "{out}");
    assert!(
        out.contains(&format!("session {unreadable}: unreadable_line")),
        "{out}"
    );
    assert!(
        out.contains(&format!("session {missing}: missing_log")),
        "{out}"
    );
    assert!(
        text(&output.stderr).contains("2 of 2 session log(s) do not verify"),
        "{}",
        text(&output.stderr)
    );

    let output = v.rescue(&["--json", "audit-verify", "--sessions"], true);
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["intact"], true, "the chain");
    assert_eq!(report["sessions"]["intact"], false);
    assert_eq!(report["sessions"]["sessions"], 2);
    let codes: Vec<&str> = report["sessions"]["broken"]
        .as_array()
        .unwrap()
        .iter()
        .map(|broken| broken["code"].as_str().unwrap())
        .collect();
    assert!(
        codes.contains(&"unreadable_line") && codes.contains(&"missing_log"),
        "{codes:?}"
    );
    let after: Vec<_> = walk(v.paths.home())
        .into_iter()
        // The lock file records whoever took the lock last (each run).
        .filter(|path| *path != v.paths.kernel_lock())
        .map(|path| (path.clone(), fs::read(&path).ok()))
        .collect();
    assert_eq!(before, after, "read only");

    // Without the kernel's key, no log is taken as verified.
    fs::remove_file(&key).unwrap();
    let output = v.rescue(&["audit-verify", "--sessions"], true);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("Cannot read the kernel's verifying key"),
        "{}",
        text(&output.stderr)
    );
}

/// A broken chain is reported first and exits 8 whatever the session logs
/// say (#457 review): with the key, the logs are still reported; without
/// it, the missing key is a cause, and `--json` keeps both answers.
#[test]
fn a_broken_chain_comes_first_whatever_the_session_logs_say() {
    let v = volume();
    let key = session_logs_and_key(&v);
    unreadable_session_log(&v, "7979a783-3202-4c37-81e0-5504bb5f0001");
    let segments = list_segments(&v.paths.audit_dir()).unwrap();
    let first = &segments[0].1;
    let edited = fs::read_to_string(first)
        .unwrap()
        .replacen("event 0", "event X", 1);
    fs::write(first, edited).unwrap();

    let output = v.rescue(&["audit-verify", "--sessions"], true);
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("error: The audit chain does not verify"),
        "{}",
        text(&output.stderr)
    );
    assert!(text(&output.stdout).contains("1 log(s) broken:"));

    fs::remove_file(&key).unwrap();
    let output = v.rescue(&["audit-verify", "--sessions"], true);
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    let err = text(&output.stderr);
    assert!(
        err.contains("error: The audit chain does not verify"),
        "{err}"
    );
    assert!(
        err.contains("caused by: Cannot read the kernel's verifying key"),
        "{err}"
    );
    let output = v.rescue(&["--json", "audit-verify", "--sessions"], true);
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["intact"], false, "the chain");
    assert!(report["error"].is_string(), "{report}");
    assert_eq!(report["sessions"]["intact"], false, "{report}");
    assert!(report["sessions"]["error"].is_string(), "{report}");
}

/// Online too (F06 §3.5: andromedad running or stopped): `--sessions`
/// reads the logs directly as the kernel account, and asks andromedad to
/// change nothing.
#[test]
fn online_audit_verify_sessions_reads_the_logs_directly() {
    let v = volume();
    session_logs_and_key(&v);
    let socket = v.dir.path().join("andromedad.sock");
    let seen = andromedad(&socket, r#"{"status":"ok","stopped":{"active":false}}"#);
    let output = rescue_on(&socket, &v.config, &["audit-verify", "--sessions"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let out = text(&output.stdout);
    assert!(out.contains("Audit chain intact: records 1–3"), "{out}");
    assert!(
        out.contains("Session logs: 0 session(s), 0 record(s) verified: intact."),
        "{out}"
    );

    let session = "7979a783-3202-4c37-81e0-5504bb5f0003";
    unreadable_session_log(&v, session);
    let output = rescue_on(&socket, &v.config, &["audit-verify", "--sessions"], true);
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains(&format!("session {session}: unreadable_line")),
        "{}",
        text(&output.stdout)
    );
    let requests = seen.lock().unwrap().clone();
    assert!(
        !requests.iter().any(|r| r.starts_with("POST")),
        "{requests:?}"
    );
}

/// andromedad holds the lock but does not answer: rescue names its pid and
/// does nothing, with no way to force past it.
#[test]
fn a_held_lock_is_an_andromedad_that_does_not_answer() {
    let v = volume();
    v.stop();
    fs::write(v.paths.kernel_lock(), "4242\n").unwrap();
    let daemon = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(v.paths.kernel_lock())
        .unwrap();
    // Another test's child, forked but not yet exec'd, can hold a copy of
    // the fixture's lock descriptor for a moment: retry briefly.
    let mut tries = 0;
    while rustix::fs::flock(
        &daemon,
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )
    .is_err()
    {
        tries += 1;
        assert!(tries < 200, "the lock stays held");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    for args in [&["status"][..], &["clear-stop", "--without-audit"]] {
        let output = v.rescue(args, true);
        assert_eq!(output.status.code(), Some(3), "{args:?}");
        assert!(
            text(&output.stderr).contains("pid 4242"),
            "{}",
            text(&output.stderr)
        );
    }
    assert!(v.paths.stopped_file().exists());
}

/// No `kernel/.lock`: andromedad never ran here. A change is refused and
/// the file is not created (as root it would keep andromedad out).
#[test]
fn a_missing_lock_file_is_never_created() {
    let v = volume();
    v.stop();
    fs::remove_file(v.paths.kernel_lock()).unwrap();
    let output = v.rescue(&["clear-stop", "--without-audit"], true);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("does not exist"));
    assert!(!v.paths.kernel_lock().exists());
    assert!(v.paths.stopped_file().exists());
}

/// Without root, only `rescue status` through andromedad: nothing else,
/// and nothing at all when andromedad does not answer (exit 4).
#[test]
fn without_root_only_status_through_andromedad() {
    if is_root() {
        eprintln!("skipped: running as root");
        return;
    }
    let v = volume();
    v.stop();
    for args in [&["status"][..], &["clear-stop"]] {
        let output = v.rescue(args, false);
        assert_eq!(output.status.code(), Some(4), "{args:?}");
        assert!(text(&output.stderr).contains("sudo"));
    }
    assert!(v.paths.stopped_file().exists());

    let socket = v.dir.path().join("andromedad.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                line.clear();
            }
            let body = r#"{"status":"degraded","stopped":{"active":true},"safe_mode":{"active":false},"generation":null,"audit":{"tail_seq":41}}"#;
            let mut stream = stream;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let output = rescue_on(&socket, &v.config, &["status"], false);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(stdout.contains("online mode"), "{stdout}");
    assert!(
        stdout.contains("andromedad degraded · generation unknown · emergency stop yes · safe mode no · audit tail #41"),
        "{stdout}"
    );
    let output = rescue_on(&socket, &v.config, &["clear-stop"], false);
    assert_eq!(output.status.code(), Some(4), "still root only");
}

/// A link planted in the volume is not followed: one as
/// `logs/rescue.log` is not written through (the step is not taken), and a
/// linked `VERSION` is not read.
#[test]
fn links_in_the_volume_are_not_followed() {
    let v = volume();
    v.stop();
    let outside = v.dir.path().join("outside");
    fs::write(&outside, "untouched\n").unwrap();
    std::os::unix::fs::symlink(&outside, v.paths.version_file()).unwrap();
    let status = v.rescue(&["status"], true);
    assert!(
        !text(&status.stdout).contains("untouched"),
        "{}",
        text(&status.stdout)
    );
    assert!(text(&status.stdout).contains("State volume schema unknown"));

    let segments = list_segments(&v.paths.audit_dir()).unwrap();
    let active = &segments.last().unwrap().1;
    // The kernel account cannot write it (as root too: rescue works as
    // that account).
    fs::set_permissions(active, fs::Permissions::from_mode(0o400)).unwrap();
    std::os::unix::fs::symlink(&outside, v.paths.logs_dir().join("rescue.log")).unwrap();
    let output = v.rescue(&["clear-stop", "--without-audit"], true);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert_eq!(fs::read_to_string(&outside).unwrap(), "untouched\n");
    assert!(v.paths.stopped_file().exists(), "not taken");
}

/// A safe-mode marker that is there but cannot be read is safe mode all
/// the same (andromedad takes it so, #311); a segment linked to a device
/// does not hang `status`, it is reported unreadable.
#[test]
fn what_cannot_be_read_is_not_taken_as_absent() {
    let v = volume();
    std::os::unix::fs::symlink("/dev/null", v.paths.safe_mode_file()).unwrap();
    std::os::unix::fs::symlink("/dev/zero", v.paths.audit_dir().join("zzzz.jsonl")).unwrap();
    let started = std::time::Instant::now();
    let output = v.rescue(&["status"], true);
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    let stdout = text(&output.stdout);
    assert!(stdout.contains("Safe mode: yes"), "{stdout}");
    assert!(stdout.contains("The audit log cannot be read"), "{stdout}");
}

/// A stand-in andromedad on `socket`: `GET /v2/health` answers `health`,
/// a POST a restarting service. The request lines it saw.
fn andromedad(
    socket: &Path,
    health: &'static str,
) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    andromedad_posting(
        socket,
        health,
        (200, r#"{"service":"web","state":"starting"}"#),
    )
}

/// The same, a POST answered with `post`'s status and body.
fn andromedad_posting(
    socket: &Path,
    health: &'static str,
    post: (u16, &'static str),
) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    let listener = UnixListener::bind(socket).unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let log = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            let _ = reader.read_line(&mut first);
            // The headers, then the body they announce: an unread body
            // makes the client's write fail (EPIPE) on some platforms.
            let mut length = 0usize;
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    length = value.trim().parse().unwrap_or(0);
                }
                line.clear();
            }
            let mut sent = vec![0; length];
            let _ = std::io::Read::read_exact(&mut reader, &mut sent);
            log.lock().unwrap().push(format!(
                "{} {}",
                first.trim(),
                String::from_utf8_lossy(&sent)
            ));
            let (status, body) = if first.starts_with("POST") {
                post
            } else {
                (200, health)
            };
            let mut stream = stream;
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    seen
}

/// Online, `clear-safe-mode` restarts the service the marker holds (#311
/// ends safe mode only on that restart). An answer that does not say
/// whether andromedad is in safe mode is not "nothing to clear": refused,
/// and nothing is restarted.
#[test]
fn online_clear_safe_mode_restarts_the_held_service() {
    let v = volume();
    let socket = v.dir.path().join("andromedad.sock");
    let seen = andromedad(
        &socket,
        r#"{"status":"safe_mode","stopped":{"active":false},"safe_mode":{"active":true,"service":"web"}}"#,
    );
    let output = rescue_on(&socket, &v.config, &["clear-safe-mode"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let requests = seen.lock().unwrap().clone();
    assert!(
        requests
            .iter()
            .any(|r| r.starts_with("POST /v2/services/web/restart")),
        "{requests:?}"
    );
    assert!(
        !requests.iter().any(|r| r.contains("/lisa/")),
        "{requests:?}"
    );

    let socket = v.dir.path().join("silent.sock");
    let seen = andromedad(&socket, r#"{"status":"ok","stopped":{"active":false}}"#);
    let output = rescue_on(&socket, &v.config, &["clear-safe-mode"], true);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stdout));
    assert!(
        text(&output.stderr).contains("does not say whether it is in safe mode"),
        "{}",
        text(&output.stderr)
    );
    assert!(!text(&output.stdout).contains("no safe-mode marker"));
    let requests = seen.lock().unwrap().clone();
    assert!(
        !requests.iter().any(|r| r.starts_with("POST")),
        "{requests:?}"
    );
}

/// As root, rescue works on the volume as the kernel account, never as
/// root, so links that account planted lead nowhere a root write would go:
/// the active audit segment linked to a root-owned file with no trailing
/// newline (opening as root would cut it back to its last newline, as a
/// torn tail), and `logs/` linked to a root-owned directory (where
/// `--without-audit` would write `rescue.log`). A root-owned `kernel/` and
/// a kernel account that is root are refused. Runs only as root (the
/// container job).
#[test]
fn as_root_rescue_works_as_the_kernel_account() {
    if !needs_root() {
        return;
    }
    let v = volume();
    let root_dir = v.dir.path().join("root-only");
    fs::create_dir(&root_dir).unwrap();
    fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let root_file = root_dir.join("precious");
    fs::write(&root_file, "root's, no trailing newline").unwrap();
    fs::set_permissions(&root_file, fs::Permissions::from_mode(0o644)).unwrap();
    let untouched = |file: &Path| {
        assert_eq!(
            fs::read_to_string(file).unwrap(),
            "root's, no trailing newline"
        );
        let meta = fs::symlink_metadata(file).unwrap();
        assert_eq!((meta.uid(), meta.mode() & 0o7777), (0, 0o644));
    };
    let as_kernel = |path: &Path| {
        std::os::unix::fs::lchown(path, Some(KERNEL.0), Some(KERNEL.1)).unwrap();
    };
    // What the kernel account can do in its own directories.
    let (_, active) = list_segments(&v.paths.audit_dir()).unwrap().pop().unwrap();
    fs::remove_file(&active).unwrap();
    std::os::unix::fs::symlink(&root_file, &active).unwrap();
    as_kernel(&active);
    fs::remove_dir(v.paths.logs_dir()).unwrap();
    std::os::unix::fs::symlink(&root_dir, v.paths.logs_dir()).unwrap();
    as_kernel(&v.paths.logs_dir());
    v.stop();
    as_kernel(&v.paths.stopped_file());
    as_kernel(&resuming(&v.paths));

    for args in [&["clear-stop"][..], &["clear-stop", "--without-audit"]] {
        let output = v.rescue(args, false);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{args:?}: {}",
            text(&output.stderr)
        );
        untouched(&root_file);
        assert!(
            !root_dir.join("rescue.log").exists(),
            "nothing written as root"
        );
        assert!(v.paths.stopped_file().exists(), "not taken");
    }
    // What it can do, it does as the kernel account: status reads.
    let status = v.rescue(&["status"], false);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
    untouched(&root_file);

    // `kernel/` root's: andromedad (never root) cannot run on it, and
    // rescue does not work on it as root.
    std::os::unix::fs::lchown(v.paths.kernel_dir(), Some(0), Some(0)).unwrap();
    for args in [&["status"][..], &["clear-stop", "--without-audit"]] {
        let output = v.rescue(args, false);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(
            text(&output.stderr).contains("rescue fix-perms"),
            "{}",
            text(&output.stderr)
        );
    }
    assert!(v.paths.stopped_file().exists());
    as_kernel(&v.paths.kernel_dir());

    // A kernel account that is root would skip the drop: refused.
    let config = fs::read_to_string(&v.config)
        .unwrap()
        .replace("kernel = \"nobody\"", "kernel = \"root\"");
    fs::write(&v.config, config).unwrap();
    for args in [&["status"][..], &["clear-stop", "--without-audit"]] {
        let output = v.rescue(args, false);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(
            text(&output.stderr).contains("is root"),
            "{}",
            text(&output.stderr)
        );
    }
    assert!(v.paths.stopped_file().exists());
    untouched(&root_file);
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![dir.to_owned()];
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                out.extend(walk(&path));
            } else {
                out.push(path);
            }
        }
    }
    out
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

/// `fix-perms` lists what it would change; without a terminal it needs
/// `--yes`; with it, `rescue.invoked` first, then `kernel/` back to 0700
/// directories and 0600 files (narrower kept); again: nothing to fix.
#[test]
fn fix_perms_lists_then_fixes_audited_first() {
    let v = volume();
    let approvals = v.paths.kernel_dir().join("approvals");
    fs::create_dir_all(&approvals).unwrap();
    fs::set_permissions(&approvals, fs::Permissions::from_mode(0o755)).unwrap();
    let file = approvals.join("a.json");
    fs::write(&file, "{}").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    let narrow = approvals.join("b.json");
    fs::write(&narrow, "{}").unwrap();
    fs::set_permissions(&narrow, fs::Permissions::from_mode(0o400)).unwrap();
    // Owners as they should be (root's files are the root test's).
    v.kernel_owned();
    let before = v.records().len();

    let dry = v.rescue(&["fix-perms", "--dry-run"], true);
    assert_eq!(dry.status.code(), Some(0), "{}", text(&dry.stderr));
    let stdout = text(&dry.stdout);
    assert!(stdout.contains("approvals: 0755 → 0700"), "{stdout}");
    assert!(stdout.contains("a.json: 0644 → 0600"), "{stdout}");
    assert!(!stdout.contains("b.json"), "narrower is kept: {stdout}");
    assert_eq!(mode_of(&file), 0o644, "a dry run changes nothing");

    let unasked = v.rescue(&["fix-perms"], true);
    assert_eq!(unasked.status.code(), Some(6), "{}", text(&unasked.stderr));
    assert!(text(&unasked.stderr).contains("--yes"));
    assert_eq!(mode_of(&file), 0o644);
    assert_eq!(v.records().len(), before);

    let fixed = v.rescue(&["fix-perms", "--yes"], true);
    assert_eq!(fixed.status.code(), Some(0), "{}", text(&fixed.stderr));
    assert!(
        text(&fixed.stdout).contains(" changes made"),
        "{}",
        text(&fixed.stdout)
    );
    assert_eq!(mode_of(&approvals), 0o700);
    assert_eq!(mode_of(&file), 0o600);
    assert_eq!(mode_of(&narrow), 0o400);
    let records = v.records();
    assert_eq!(records.len(), before + 1);
    assert_eq!(records.last().unwrap()["data"]["action"], "fix-perms");

    let again = v.rescue(&["fix-perms", "--yes"], true);
    assert!(
        text(&again.stdout).contains("nothing to fix"),
        "{}",
        text(&again.stdout)
    );
    assert_eq!(v.records().len(), before + 1);
}

/// Links, other names for a file (hard links) and anything but files and
/// directories are reported, never followed, changed or opened (a FIFO
/// would hang an open). What is left keeps andromedad out at step 3, so
/// fix-perms says so and exits 1 (#323 review), never "nothing to fix".
#[test]
fn fix_perms_never_follows_or_opens_the_rest() {
    let v = volume();
    let outside = v.dir.path().join("outside");
    fs::write(&outside, "x").unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink(&outside, v.paths.kernel_dir().join("link")).unwrap();
    fs::hard_link(&outside, v.paths.kernel_dir().join("hard")).unwrap();
    let fifo = v.paths.kernel_dir().join("fifo");
    assert!(run(Command::new("mkfifo").arg(&fifo)).status.success());
    let started = std::time::Instant::now();
    let output = v.rescue(&["fix-perms", "--yes"], true);
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(stdout.contains("link: a symbolic link"), "{stdout}");
    assert!(stdout.contains("hard: has other names"), "{stdout}");
    assert!(
        stdout.contains("fifo: not a regular file or directory"),
        "{stdout}"
    );
    assert!(text(&output.stderr).contains("left as they are"));
    assert_eq!(mode_of(&outside), 0o644, "never through either link");
    // Only refused entries left: still exit 1, not "nothing to fix".
    let again = v.rescue(&["fix-perms", "--yes"], true);
    assert_eq!(again.status.code(), Some(1), "{}", text(&again.stdout));
    assert!(!text(&again.stdout).contains("nothing to fix"));
}

/// Online there is nothing to fix: andromedad running means its own
/// check passed.
#[test]
fn fix_perms_online_has_nothing_to_do() {
    let v = volume();
    let socket = v.dir.path().join("andromedad.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                line.clear();
            }
            let body = r#"{"status":"degraded"}"#;
            let mut stream = stream;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let output = rescue_on(&socket, &v.config, &["fix-perms", "--yes"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains("nothing to fix while it runs"));
}

/// As root: a file root left in `kernel/` goes back to the kernel account,
/// while the target of a link planted there keeps its owner (the change
/// never goes through the link). With `kernel/` itself root's, the audit
/// log cannot be written as the kernel account: refused, and
/// `--without-audit` fixes it, its record in a `logs/rescue.log` that is
/// the kernel account's. Runs only as root (the container job).
#[test]
fn as_root_fix_perms_changes_owners_by_descriptor_only() {
    if !needs_root() {
        return;
    }
    let v = volume();
    let uid = |path: &Path| fs::symlink_metadata(path).unwrap().uid();
    let stray = v.paths.kernel_dir().join("stray");
    fs::write(&stray, "root's").unwrap();
    let target = v.dir.path().join("root-file");
    fs::write(&target, "x").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink(&target, v.paths.kernel_dir().join("link")).unwrap();
    // Another name for root's file (`ln /etc/shadow kernel/x` with
    // protected_hardlinks off, #323 review): never chowned or chmodded.
    let hard = v.paths.kernel_dir().join("hard");
    fs::hard_link(&target, &hard).unwrap();
    let output = v.rescue(&["fix-perms", "--yes"], false);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert_eq!(uid(&target), 0, "root's file keeps its owner");
    assert_eq!(mode_of(&target), 0o644, "and its mode");
    // Removed by hand, as the message says: then it goes through.
    fs::remove_file(&hard).unwrap();
    fs::remove_file(v.paths.kernel_dir().join("link")).unwrap();
    let output = v.rescue(&["fix-perms", "--yes"], false);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(uid(&stray), KERNEL.0);
    assert_eq!(mode_of(&stray), 0o600);
    assert_eq!(uid(&target), 0, "the link's target is untouched");
    let records = v.records();
    let last = records.last().unwrap();
    assert_eq!(last["data"]["action"], "fix-perms");
    assert_eq!(last["data"]["uid"], 0, "who started it");

    std::os::unix::fs::lchown(v.paths.kernel_dir(), Some(0), Some(0)).unwrap();
    let refused = v.rescue(&["fix-perms", "--yes"], false);
    assert_eq!(refused.status.code(), Some(1), "{}", text(&refused.stderr));
    assert!(text(&refused.stderr).contains("--without-audit"));
    assert_eq!(uid(&v.paths.kernel_dir()), 0, "nothing changed");
    assert_eq!(v.records().len(), records.len());
    // `logs/rescue.log` as another name for root's file: refused before
    // anything is written to it or handed over (#323 review).
    let log = v.paths.logs_dir().join("rescue.log");
    fs::hard_link(&target, &log).unwrap();
    let linked = v.rescue(&["fix-perms", "--yes", "--without-audit"], false);
    assert_eq!(linked.status.code(), Some(1), "{}", text(&linked.stderr));
    assert_eq!(fs::read_to_string(&target).unwrap(), "x", "nothing written");
    assert_eq!((uid(&target), mode_of(&target)), (0, 0o644));
    assert_eq!(uid(&v.paths.kernel_dir()), 0, "nothing fixed unrecorded");
    fs::remove_file(&log).unwrap();
    let fixed = v.rescue(&["fix-perms", "--yes", "--without-audit"], false);
    assert_eq!(fixed.status.code(), Some(0), "{}", text(&fixed.stderr));
    assert_eq!(uid(&v.paths.kernel_dir()), KERNEL.0);
    let log = v.paths.logs_dir().join("rescue.log");
    assert_eq!(uid(&log), KERNEL.0);
    let line: Value =
        serde_json::from_str(fs::read_to_string(&log).unwrap().lines().last().unwrap()).unwrap();
    assert_eq!(line["data"]["action"], "fix-perms");
    // Why the log refused it: `kernel/` is root's, owner and group; #343
    // refuses its group 0 before anything else is looked at.
    let why = line["audit_error"].as_str().unwrap();
    assert!(why.contains("group 0") || why.contains("root"), "{line}");
    // andromedad's account can work on it again.
    let status = v.rescue(&["status"], false);
    assert_eq!(status.status.code(), Some(0), "{}", text(&status.stderr));
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "the signature `Options::available` takes"
)]
fn plenty(_: &Path) -> std::io::Result<u64> {
    Ok(u64::MAX)
}

/// 1 → 2 for the tests: rewrites a usage file and adds one.
fn usage_v2(
    ctx: &andromeda_runtime::volume::MigrationCtx<'_>,
) -> Result<andromeda_runtime::volume::Prepared, String> {
    let old = fs::read(ctx.home.join("kernel/usage/aggregates.json")).map_err(|e| e.to_string())?;
    let mut new = b"v2:".to_vec();
    new.extend(old);
    let target = ctx.work.join("kernel/usage/aggregates.json");
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::write(target, new).unwrap();
    Ok(andromeda_runtime::volume::Prepared { remove: Vec::new() })
}

static UPGRADE: [andromeda_runtime::volume::Migration; 1] =
    [andromeda_runtime::volume::Migration {
        from: 1,
        name: "usage-v2",
        touches: &["kernel/usage"],
        prepare: usage_v2,
    }];

/// The volume migrated 1 → 2 by a newer release, its backup kept.
fn migrated(v: &Volume) {
    use andromeda_runtime::volume::{Faults, Options, ensure_volume_with};
    fs::write(v.paths.version_file(), "1\n").unwrap();
    let usage = v.paths.kernel_dir().join("usage");
    fs::create_dir_all(&usage).unwrap();
    fs::write(usage.join("aggregates.json"), r#"{"days":1}"#).unwrap();
    let options = Options {
        migrations: &UPGRADE,
        current: 2,
        available: &plenty,
        faults: Faults::default(),
    };
    ensure_volume_with(&v.paths, chrono::Utc::now(), &options).unwrap();
    assert_eq!(fs::read_to_string(v.paths.version_file()).unwrap(), "2\n");
    // As andromedad (the kernel account) would have left it.
    v.kernel_owned();
}

/// `restore-backup` (F07 §4.5) lists the backup, needs `--yes` without a
/// terminal, appends `rescue.invoked` with `VERSION` and the target, and
/// undoes the migration: VERSION 1, the old file back. With nothing to
/// undo, exit 4.
#[test]
fn restore_backup_undoes_a_migration_audited_first() {
    let v = volume();
    fs::write(v.paths.version_file(), "1\n").unwrap();
    v.kernel_owned();
    let nothing = v.rescue(&["restore-backup", "--yes"], true);
    assert_eq!(nothing.status.code(), Some(4), "{}", text(&nothing.stderr));
    assert!(text(&nothing.stderr).contains("state export"));

    migrated(&v);
    let before = v.records().len();
    let unasked = v.rescue(&["restore-backup"], true);
    assert_eq!(unasked.status.code(), Some(6), "{}", text(&unasked.stderr));
    assert!(text(&unasked.stdout).contains("Backup: schema 1 → 2 (usage-v2)"));
    assert_eq!(v.records().len(), before);

    let output = v.rescue(&["restore-backup", "--yes"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains("Restored: schema 2 → 1"),
        "{}",
        text(&output.stdout)
    );
    assert!(text(&output.stdout).contains("supports schema 1"));
    assert_eq!(fs::read_to_string(v.paths.version_file()).unwrap(), "1\n");
    assert_eq!(
        fs::read_to_string(v.paths.kernel_dir().join("usage/aggregates.json")).unwrap(),
        r#"{"days":1}"#
    );
    let last = v.records().last().unwrap().clone();
    assert_eq!(last["data"]["action"], "restore_backup");
    assert_eq!(last["data"]["args"]["version"], 2);
    assert_eq!(last["data"]["args"]["target"], 1);
}

/// What a volume that has run holds besides the fixture: a generation, a
/// linked view, LISA's state, logs, kernel state and keys, a workspace.
fn lived_in(v: &Volume) -> PathBuf {
    let home = v.paths.home().to_path_buf();
    for (path, text) in [
        ("generations/1/manifest.json", "{}"),
        ("harness.d/1/harness.toml", "schema = 1\n"),
        ("lisa/memory/notes.md", "remember\n"),
        ("logs/startup-failure.json", "{}"),
        ("logs/rescue.log", "{\"kind\":\"rescue.invoked\"}\n"),
        ("kernel/secrets/values/anthropic_api_key", "sk-ant\n"),
        ("kernel/sessions/open/x.json", "{}"),
        ("cache/exec/blob", "x"),
        ("VERSION", "2\n"),
    ] {
        let path = home.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
    }
    std::os::unix::fs::symlink(home.join("harness.d/1"), home.join("harness")).unwrap();
    v.stop();
    let workspace = v.dir.path().join("workspace");
    fs::create_dir_all(workspace.join("src")).unwrap();
    fs::write(workspace.join("src/main.rs"), "fn main() {}\n").unwrap();
    v.kernel_owned();
    workspace
}

fn names(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    out.sort();
    out
}

/// `factory-reset --level all` (F07 §3.8): `rescue.invoked` first, listing
/// what it empties; then everything goes but the audit log, `kernel/.lock`,
/// `VERSION` and `logs/rescue.log`, the directories themselves staying.
/// Again, it has nothing to remove. Without a terminal it needs `--yes`.
#[test]
fn factory_reset_all_leaves_the_audit_log_and_version() {
    let v = volume();
    let workspace = lived_in(&v);
    let before = v.records().len();
    let unasked = v.rescue(&["factory-reset", "--level", "all"], true);
    assert_eq!(unasked.status.code(), Some(6), "{}", text(&unasked.stderr));
    assert!(v.paths.stopped_file().exists(), "nothing changed");
    assert_eq!(v.records().len(), before);

    let output = v.rescue(&["--yes", "factory-reset", "--level", "all"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains("Factory reset done"),
        "{}",
        text(&output.stdout)
    );
    let home = v.paths.home();
    assert_eq!(names(&home.join("kernel")), [".lock", "audit"]);
    assert_eq!(names(&home.join("logs")), ["rescue.log"]);
    for dir in ["generations", "harness.d", "lisa", "cache"] {
        assert_eq!(names(&home.join(dir)), Vec::<String>::new(), "{dir}");
    }
    assert!(
        fs::symlink_metadata(home.join("harness")).is_err(),
        "the view link goes"
    );
    assert_eq!(names(&workspace), Vec::<String>::new());
    assert_eq!(fs::read_to_string(home.join("VERSION")).unwrap(), "2\n");
    verify_all(&v.paths.audit_dir()).unwrap();
    let records = v.records();
    let last = records.last().unwrap();
    assert_eq!(last["data"]["action"], "factory_reset");
    assert_eq!(last["data"]["args"]["level"], "all");
    let deleted = last["data"]["args"]["delete"].to_string();
    assert!(
        deleted.contains("generations") && deleted.contains("workspace"),
        "{deleted}"
    );

    let again = v.rescue(&["--yes", "factory-reset", "--level", "all"], true);
    assert_eq!(again.status.code(), Some(0), "{}", text(&again.stderr));
    assert!(
        text(&again.stdout).contains("0 entries removed"),
        "{}",
        text(&again.stdout)
    );
}

/// `--keep-workspace` keeps it; links in the volume are removed, never
/// followed: what they point at stays, a linked `lisa/` among them.
#[test]
fn factory_reset_keeps_the_workspace_and_never_follows_a_link() {
    let v = volume();
    let workspace = lived_in(&v);
    let outside = v.dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("precious"), "keep\n").unwrap();
    std::os::unix::fs::symlink(&outside, v.paths.home().join("generations/linked")).unwrap();
    std::os::unix::fs::symlink(outside.join("precious"), v.paths.home().join("logs/link")).unwrap();
    let output = v.rescue(
        &[
            "--yes",
            "factory-reset",
            "--level",
            "all",
            "--keep-workspace",
        ],
        true,
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        fs::read_to_string(workspace.join("src/main.rs")).unwrap(),
        "fn main() {}\n"
    );
    assert_eq!(
        fs::read_to_string(outside.join("precious")).unwrap(),
        "keep\n"
    );
    assert!(fs::symlink_metadata(v.paths.home().join("generations/linked")).is_err());
    assert!(fs::symlink_metadata(v.paths.home().join("logs/link")).is_err());
    assert!(text(&output.stdout).contains("and the workspace"));
}

/// Online, `all` needs andromedad stopped (exit 6), and `harness` is
/// `POST /v2/generations/rollback {"to": 1}`. (In direct mode `harness`
/// and `lisa` are steps on the capability store: see the store tests.)
#[test]
fn factory_reset_levels_online() {
    let v = volume();
    lived_in(&v);
    let socket = v.dir.path().join("andromedad.sock");
    let seen = andromedad(&socket, r#"{"status":"ok","stopped":{"active":false}}"#);
    let all = rescue_on(
        &socket,
        &v.config,
        &["--yes", "factory-reset", "--level", "all"],
        true,
    );
    assert_eq!(all.status.code(), Some(6), "{}", text(&all.stderr));
    let harness = rescue_on(
        &socket,
        &v.config,
        &["--yes", "factory-reset", "--level", "harness"],
        true,
    );
    assert_eq!(harness.status.code(), Some(0), "{}", text(&harness.stderr));
    let requests = seen.lock().unwrap().clone();
    let rollback = requests
        .iter()
        .find(|r| r.starts_with("POST /v2/generations/rollback"))
        .unwrap_or_else(|| panic!("{requests:?}"));
    let body: Value = serde_json::from_str(rollback.rsplit(' ').next().unwrap()).unwrap();
    assert_eq!(body, serde_json::json!({"to": 1}), "{rollback}");
}

/// Opening the log for `rescue.invoked` repairs a torn tail as startup
/// step 6 would; the next start sees a clean log, so the record says what
/// was cut (T03 §4.7.4, #319 re-review): `data.recovered`.
#[test]
fn a_torn_tail_rescue_cuts_is_recorded() {
    let v = volume();
    v.stop();
    let (_, active) = list_segments(&v.paths.audit_dir()).unwrap().pop().unwrap();
    let torn = b"{\"seq\":4,\"ts\":\"2026";
    let mut file = fs::OpenOptions::new().append(true).open(&active).unwrap();
    file.write_all(torn).unwrap();
    drop(file);
    let output = v.rescue(&["clear-stop"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let records = v.records();
    let last = records.last().unwrap();
    assert_eq!(last["kind"], "rescue.invoked");
    assert_eq!(
        last["data"]["recovered"]["audit_truncated_bytes"],
        torn.len()
    );
    assert_eq!(last["data"]["recovered"]["audit_pruned_leftovers"], 0);
    verify_all(&v.paths.audit_dir()).unwrap();
}

/// #326 review: a backup that no longer matches its manifest is refused
/// and nothing changes (VERSION stays, the migrated file stays); a journal
/// that cannot be read is not "never migrated" (ADR 0007); a migration
/// left part way is listed; online, restore-backup is refused (exit 6).
#[test]
fn restore_backup_refuses_what_it_cannot_trust() {
    let v = volume();
    migrated(&v);
    let backup = v.paths.migrations_dir().join("backup");
    let tampered = walk(&backup)
        .into_iter()
        .find(|p| p.is_file() && !p.ends_with("manifest.json"))
        .expect("a backed-up file");
    fs::write(&tampered, "tampered").unwrap();
    let before = v.records().len();
    let output = v.rescue(&["restore-backup", "--yes"], true);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    // The record comes before validation (F07 §4.5's current deviation):
    // one rescue.invoked for the refused restore, nothing else changed.
    let records = v.records();
    assert_eq!(records.len(), before + 1);
    assert_eq!(records.last().unwrap()["kind"], "rescue.invoked");
    assert_eq!(records.last().unwrap()["data"]["action"], "restore_backup");
    assert!(
        text(&output.stderr).contains("restore_refused"),
        "{}",
        text(&output.stderr)
    );
    assert!(text(&output.stderr).contains("changes nothing"));
    assert_eq!(fs::read_to_string(v.paths.version_file()).unwrap(), "2\n");
    assert!(
        fs::read_to_string(v.paths.kernel_dir().join("usage/aggregates.json"))
            .unwrap()
            .starts_with("v2:")
    );

    let journal = v.paths.migrations_dir().join("journal.json");
    fs::write(&journal, "{not json").unwrap();
    let output = v.rescue(&["restore-backup", "--yes"], true);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("journal_unreadable"));
    assert!(
        !text(&output.stderr).contains("state export"),
        "not \"never migrated\""
    );

    fs::write(
        &journal,
        r#"{"from":2,"to":3,"phase":"commit","started_from":2,"started_at":"2026-12-06T12:00:00Z"}"#,
    )
    .unwrap();
    let output = v.rescue(&["restore-backup"], true);
    assert!(
        text(&output.stdout).contains("2 → 3") && text(&output.stdout).contains("commit"),
        "{}",
        text(&output.stdout)
    );

    let socket = v.dir.path().join("andromedad.sock");
    let _seen = andromedad(&socket, r#"{"status":"ok","stopped":{"active":false}}"#);
    let online = rescue_on(&socket, &v.config, &["restore-backup", "--yes"], true);
    assert_eq!(online.status.code(), Some(6), "{}", text(&online.stderr));
}

/// The single-volume layout (#342 review): the configured workspace is a
/// link to `$ANDROMEDA_HOME/workspace`. The real workspace is emptied, dot
/// files and `.home/` included, and the link stays.
#[test]
fn factory_reset_empties_the_real_workspace_behind_its_link() {
    let v = volume();
    lived_in(&v);
    let link = v.dir.path().join("workspace");
    fs::remove_dir_all(&link).unwrap();
    let real = v.paths.home().join("workspace");
    fs::create_dir_all(real.join(".home/.config")).unwrap();
    fs::write(real.join(".bashrc"), "x\n").unwrap();
    fs::write(real.join(".home/.config/tool"), "x\n").unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    v.kernel_owned();
    let output = v.rescue(&["--yes", "factory-reset", "--level", "all"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        names(&real),
        Vec::<String>::new(),
        "the real workspace is empty"
    );
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the link stays"
    );
    // The audit names the place emptied, not the link (#342 re-review).
    let records = v.records();
    let deleted = records.last().unwrap()["data"]["args"]["delete"].clone();
    let real_shown = fs::canonicalize(v.paths.home()).unwrap().join("workspace");
    assert!(
        deleted
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d == &serde_json::json!(real_shown.display().to_string())),
        "{deleted}"
    );
}

/// What it cannot trust it leaves, and says so with exit 1; the rest goes
/// on (#342 review): the audit log unwritable refuses the reset unless
/// --without-audit; `kernel/x/audit` is not the kept `kernel/audit`; a
/// link planted as `lisa` goes and its target stays; a FIFO and a socket
/// go without being opened.
#[test]
fn factory_reset_trusts_nothing_it_meets() {
    let v = volume();
    lived_in(&v);
    let (_, active) = list_segments(&v.paths.audit_dir()).unwrap().pop().unwrap();
    fs::set_permissions(&active, fs::Permissions::from_mode(0o400)).unwrap();
    let refused = v.rescue(&["--yes", "factory-reset", "--level", "all"], true);
    assert_eq!(refused.status.code(), Some(1), "{}", text(&refused.stderr));
    assert!(text(&refused.stderr).contains("rescue.invoked could not be written"));
    assert!(v.paths.stopped_file().exists(), "nothing changed");
    fs::set_permissions(&active, fs::Permissions::from_mode(0o600)).unwrap();

    let nested = v.paths.kernel_dir().join("x/audit");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("kept?"), "no").unwrap();
    let outside = v.dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("precious"), "keep\n").unwrap();
    let lisa = v.paths.home().join("lisa");
    fs::remove_dir_all(&lisa).unwrap();
    std::os::unix::fs::symlink(&outside, &lisa).unwrap();
    let logs = v.paths.logs_dir();
    assert!(
        run(Command::new("mkfifo").arg(logs.join("fifo")))
            .status
            .success()
    );
    drop(UnixListener::bind(logs.join("sock")).unwrap());
    v.kernel_owned();
    let started = std::time::Instant::now();
    let output = v.rescue(&["--yes", "factory-reset", "--level", "all"], true);
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        !v.paths.kernel_dir().join("x").exists(),
        "only the top-level audit is kept"
    );
    assert!(v.paths.audit_dir().exists());
    assert!(
        fs::symlink_metadata(&lisa).is_err(),
        "the planted link goes"
    );
    assert_eq!(
        fs::read_to_string(outside.join("precious")).unwrap(),
        "keep\n"
    );
    assert_eq!(names(&logs), ["rescue.log"]);
}

/// A bind mount inside the workspace on the same filesystem (same device
/// number): never entered, listed as left, exit 1, the mounted directory
/// untouched. Needs root and `CAP_SYS_ADMIN`: the docker job with
/// `ANDROMEDA_TEST_SYS_ADMIN=1` runs it.
#[test]
fn factory_reset_leaves_a_bind_mount_alone() {
    if std::env::var_os("ANDROMEDA_TEST_SYS_ADMIN").is_none_or(|v| v != "1") || !is_root() {
        eprintln!("skipped: needs root and CAP_SYS_ADMIN (ANDROMEDA_TEST_SYS_ADMIN=1)");
        return;
    }
    let v = volume();
    let workspace = lived_in(&v);
    let host = v.dir.path().join("host-code");
    fs::create_dir_all(&host).unwrap();
    fs::write(host.join("main.rs"), "fn main() {}\n").unwrap();
    let point = workspace.join("code");
    fs::create_dir_all(&point).unwrap();
    let mounted = run(Command::new("mount")
        .args(["--bind"])
        .arg(&host)
        .arg(&point))
    .status;
    assert!(mounted.success(), "mount --bind");
    let output = v.rescue(&["--yes", "factory-reset", "--level", "all"], false);
    let _ = run(Command::new("umount").arg(&point));
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains("a mount point"),
        "{}",
        text(&output.stdout)
    );
    assert_eq!(
        fs::read_to_string(host.join("main.rs")).unwrap(),
        "fn main() {}\n"
    );
}

/// The workspace's link is read once and followed only to
/// `$ANDROMEDA_HOME/workspace`, which is then opened from the volume
/// without following a link (#342 re-review): `$ANDROMEDA_HOME` is the
/// kernel account's, so it could put a link to `/etc` there. A link
/// elsewhere, or a swapped `$ANDROMEDA_HOME/workspace`, is left with why
/// (exit 1); what they name stays, and the rest of the volume is still
/// emptied, `kernel/` last.
#[test]
fn factory_reset_follows_the_workspace_link_only_to_its_place() {
    for swapped in [false, true] {
        let v = volume();
        lived_in(&v);
        let outside = v.dir.path().join("etc");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("passwd"), "root:x:0:0\n").unwrap();
        let link = v.dir.path().join("workspace");
        fs::remove_dir_all(&link).unwrap();
        let real = v.paths.home().join("workspace");
        if swapped {
            // The right link, but its place is now a link to /etc.
            std::os::unix::fs::symlink(&outside, &real).unwrap();
            std::os::unix::fs::symlink(&real, &link).unwrap();
        } else {
            std::os::unix::fs::symlink(&outside, &link).unwrap();
        }
        v.kernel_owned();
        let output = v.rescue(&["--yes", "factory-reset", "--level", "all"], true);
        let stdout = text(&output.stdout);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{stdout}{}",
            text(&output.stderr)
        );
        let why = if swapped { "not a directory" } else { "only " };
        assert!(stdout.contains(why), "{stdout}");
        assert_eq!(
            fs::read_to_string(outside.join("passwd")).unwrap(),
            "root:x:0:0\n",
            "swapped: {swapped}"
        );
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let home = v.paths.home();
        assert_eq!(names(&home.join("kernel")), [".lock", "audit"]);
        assert_eq!(names(&home.join("lisa")), Vec::<String>::new());
    }
}

/// The workspace's link to the right place, but owned by the kernel
/// account: not followed, left with why, the workspace untouched. Root
/// only (the link is handed to `nobody`).
#[test]
fn factory_reset_leaves_a_link_it_cannot_trust() {
    if !needs_root() {
        return;
    }
    let v = volume();
    lived_in(&v);
    let link = v.dir.path().join("workspace");
    fs::remove_dir_all(&link).unwrap();
    let real = v.paths.home().join("workspace");
    fs::create_dir_all(&real).unwrap();
    fs::write(real.join("main.rs"), "fn main() {}\n").unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    v.kernel_owned();
    std::os::unix::fs::lchown(&link, Some(KERNEL.0), Some(KERNEL.1)).unwrap();
    let output = v.rescue(&["--yes", "factory-reset", "--level", "all"], false);
    let stdout = text(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(1),
        "{stdout}{}",
        text(&output.stderr)
    );
    assert!(stdout.contains("a link owned by uid 65534"), "{stdout}");
    assert_eq!(
        fs::read_to_string(real.join("main.rs")).unwrap(),
        "fn main() {}\n"
    );
}

/// With the audit log refusing, `--without-audit` resets anyway; the
/// record goes to `logs/rescue.log`, which the reset keeps (with what was
/// there before).
#[test]
fn factory_reset_without_audit_keeps_its_record() {
    let v = volume();
    lived_in(&v);
    let (_, active) = list_segments(&v.paths.audit_dir()).unwrap().pop().unwrap();
    fs::set_permissions(&active, fs::Permissions::from_mode(0o400)).unwrap();
    let output = v.rescue(
        &[
            "--yes",
            "factory-reset",
            "--level",
            "all",
            "--without-audit",
        ],
        true,
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("Not audited"));
    let logs = v.paths.logs_dir();
    assert_eq!(names(&logs), ["rescue.log"]);
    let log = fs::read_to_string(logs.join("rescue.log")).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 2, "{log}");
    let line: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(line["data"]["action"], "factory_reset");
    assert_eq!(line["data"]["args"]["without_audit"], true);
    assert_eq!(names(&v.paths.home().join("kernel")), [".lock", "audit"]);
}

/// Online, an andromedad without `POST /v2/generations/rollback` (404)
/// changes nothing and says so: exit 7.
#[test]
fn factory_reset_harness_online_needs_the_rollback_route() {
    let v = volume();
    lived_in(&v);
    let socket = v.dir.path().join("andromedad.sock");
    let seen = andromedad_posting(
        &socket,
        r#"{"status":"ok","stopped":{"active":false}}"#,
        (
            404,
            r#"{"error":{"code":"not_found","message":"no such route"}}"#,
        ),
    );
    let output = rescue_on(
        &socket,
        &v.config,
        &["--yes", "factory-reset", "--level", "harness"],
        true,
    );
    assert_eq!(output.status.code(), Some(7), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("does not serve POST /v2/generations/rollback"),
        "{}",
        text(&output.stderr)
    );
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .any(|r| r.starts_with("POST /v2/generations/rollback"))
    );
}

// ── The capability store (T10 §4.8, T10-17 part 2) ──────────────────────

/// The factory layer's model routes.
const FACTORY_ROUTES: &str = "schema = 1\n# the factory's routes\n";

fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn put(domain: &str, path: &str, content: &str) -> Value {
    json!({"op": "put", "domain": domain, "path": path, "mode": "0644",
           "content_b64": b64(content.as_bytes())})
}

/// `v` with a real capability store, as andromedad leaves one: the factory
/// layer (`harness.toml`, the model files), `LISA_HOME` as T11's preflight
/// lays it out, generation 1, then one generation per entry of `changes`,
/// applied and acknowledged. As the kernel account.
fn stored(v: &Volume, changes: &[Vec<Value>]) {
    fs::remove_dir_all(v.paths.generations_dir()).unwrap();
    let factory = v.paths.defaults_harness();
    fs::create_dir_all(factory.join("models")).unwrap();
    fs::write(factory.join("harness.toml"), "schema = 1\n").unwrap();
    fs::write(factory.join("models/providers.toml"), "schema = 1\n").unwrap();
    fs::write(factory.join("models/routes.toml"), FACTORY_ROUTES).unwrap();
    fs::create_dir_all(v.paths.lisa_home()).unwrap();
    v.kernel_owned();
    v.offline(|_| {
        let lisa = v.paths.lisa_home();
        let gid = fs::metadata(&lisa).unwrap().gid();
        let owners = Owners {
            kernel_uid: rustix::process::geteuid().as_raw(),
            kernel_gid: gid,
            harness_gid: gid,
        };
        prepare_lisa_home(&lisa, &owners).unwrap();
        let view = Layout::of(&v.paths);
        let store = GenerationStore::open(&v.paths.generations_dir()).unwrap();
        ensure_active(&store, &view, chrono::Utc::now()).unwrap();
        let layout = ApplyLayout::of(
            &v.paths,
            Groups {
                kernel: gid,
                harness: gid,
            },
        );
        for (n, operations) in changes.iter().enumerate() {
            let request: ChangeRequest = serde_json::from_value(json!({
                "base_generation": n + 1,
                "title": format!("change {}", n + 2),
                "rationale": "for the test",
                "session": SessionId::new(),
                "operations": operations,
            }))
            .unwrap();
            let proposal = propose(&store, &view, &request, Submitter::Harness).unwrap();
            let change = ChangeId::new();
            apply(
                &store,
                &layout,
                &Request {
                    change: &change,
                    proposal: &proposal,
                    expected_digest: &proposal.digest,
                    tainted: false,
                    now: chrono::Utc::now(),
                },
                &NoPackages,
            )
            .unwrap();
            acknowledge(&layout, &change).unwrap();
        }
    });
}

/// Generations 1–3: 2 routes the models elsewhere and adds a skill, 3 adds
/// a service.
fn three_generations(v: &Volume) {
    stored(v, &three_generation_changes());
}

/// [`three_generations`]' changes 2 and 3.
fn three_generation_changes() -> Vec<Vec<Value>> {
    vec![
        vec![
            put(
                "andromeda",
                "models/routes.toml",
                "schema = 1\n# elsewhere\n",
            ),
            put("lisa", "skills/demo/SKILL.md", "# demo\n"),
        ],
        vec![put("andromeda", "services/web.toml", "schema = 1\n")],
    ]
}

/// Every entry under `dir` named like T08's parked and moved-aside
/// entries (`.andromeda-removing-*`), not following links.
fn parked_under(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(".andromeda-removing-")
        {
            found.push(path.clone());
        }
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            found.extend(parked_under(&path));
        }
    }
    found
}

impl Volume {
    fn pointer(&self, name: &str) -> Option<u64> {
        fs::read_to_string(self.paths.generations_dir().join(name))
            .ok()
            .and_then(|text| text.trim().parse().ok())
    }

    /// What the materialized view (the `harness` link) holds at `path`.
    fn view(&self, path: &str) -> Option<String> {
        fs::read_to_string(self.paths.harness_view().join(path)).ok()
    }

    /// The kinds of the audit records after the fixture's three.
    fn kinds(&self) -> Vec<String> {
        self.records()
            .iter()
            .skip(3)
            .map(|r| r["kind"].as_str().unwrap_or_default().to_owned())
            .collect()
    }

    /// Change journals not yet acknowledged.
    fn journals(&self) -> usize {
        fs::read_dir(self.paths.changes_dir()).map_or(0, |d| {
            d.filter(|e| {
                e.as_ref()
                    .unwrap()
                    .path()
                    .join(andromeda_harness::apply::JOURNAL)
                    .exists()
            })
            .count()
        })
    }
}

/// `rescue rollback --to N` in direct mode (T08 §4.10): `rescue.invoked`,
/// then a new generation with N's content, recorded as
/// `generation.rolled_back` before its journal is acknowledged. Asked
/// again, it has nothing to do and says so.
#[test]
fn rollback_activates_an_earlier_generation_recorded_first() {
    let v = volume();
    three_generations(&v);
    assert_eq!(v.pointer("current"), Some(3));
    let output = v.rescue(&["--yes", "rollback", "--to", "1"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains("Generation 4 is active, with generation 1's content"),
        "{stdout}"
    );
    assert!(stdout.contains("No package step ran"), "{stdout}");
    assert_eq!(v.pointer("current"), Some(4));
    assert_eq!(
        v.view("models/routes.toml").as_deref(),
        Some(FACTORY_ROUTES)
    );
    assert_eq!(v.view("services/web.toml"), None);
    assert!(!v.paths.lisa_home().join("skills/demo/SKILL.md").exists());
    assert_eq!(v.kinds(), ["rescue.invoked", "generation.rolled_back"]);
    let records = v.records();
    let invoked = &records[3];
    assert_eq!(invoked["data"]["action"], "rollback");
    assert_eq!(invoked["data"]["args"]["to"], 1);
    let rolled = &records[4];
    assert_eq!(rolled["principal"], "operator");
    assert_eq!(rolled["generation"], 4);
    assert_eq!(rolled["data"]["to"], 1);
    assert_eq!(rolled["data"]["previous"], 3);
    assert_eq!(rolled["data"]["packages_left"], Value::Null, "not known");
    assert_eq!(rolled["data"]["verified"], false);
    assert_eq!(v.journals(), 0, "acknowledged once recorded");
    assert!(verify_all(&v.paths.audit_dir()).is_ok());

    let again = v.rescue(&["--yes", "rollback", "--to", "4"], true);
    assert_eq!(again.status.code(), Some(0), "{}", text(&again.stderr));
    assert!(
        text(&again.stdout).contains("nothing to roll back"),
        "{}",
        text(&again.stdout)
    );
    assert_eq!(v.pointer("current"), Some(4));
}

/// `--last-good` reads `generations/good`; without one (the factory
/// generation is always marked good, so it is removed here), nothing is
/// done, not even `rescue.invoked`. One of `--last-good` and `--to` is needed,
/// and `--to 0` names no generation.
#[test]
fn rollback_last_good_and_its_refusals() {
    let v = volume();
    three_generations(&v);
    assert_eq!(v.pointer("good"), Some(1), "the factory generation");
    fs::remove_file(v.paths.generations_dir().join("good")).unwrap();
    let none = v.rescue(&["--yes", "rollback", "--last-good"], true);
    assert_eq!(none.status.code(), Some(6), "{}", text(&none.stderr));
    assert!(
        text(&none.stderr).contains("No generation is marked good"),
        "{}",
        text(&none.stderr)
    );
    assert_eq!(v.kinds(), Vec::<String>::new());
    for args in [
        &["rollback"][..],
        &["rollback", "--to", "0"],
        &["rollback", "--to", "2", "--last-good"],
    ] {
        let usage = v.rescue(args, true);
        assert_eq!(
            usage.status.code(),
            Some(2),
            "{args:?}: {}",
            text(&usage.stderr)
        );
    }
    v.offline(|_| {
        let store = GenerationStore::open(&v.paths.generations_dir()).unwrap();
        let lock = store.lock().unwrap();
        store
            .set_good(&lock, andromeda_core::GenerationId::new(2).unwrap())
            .unwrap();
    });
    let output = v.rescue(&["--yes", "rollback", "--last-good"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(v.pointer("current"), Some(4));
    assert_eq!(
        v.view("models/routes.toml").as_deref(),
        Some("schema = 1\n# elsewhere\n")
    );
    assert_eq!(v.view("services/web.toml"), None);
}

/// When the activation cannot be recorded (here the audit log, directory
/// and segments, is closed to the kernel account, `--without-audit` letting
/// `rescue.invoked` go to `logs/rescue.log`), the new generation stays
/// active and its journal stays for andromedad's next start to record;
/// rescue says so, exit 1.
#[test]
fn an_unrecorded_activation_leaves_its_journal() {
    let v = volume();
    three_generations(&v);
    let audit = v.paths.audit_dir();
    let closed = |file: u32, dir: u32| {
        for (_, segment) in list_segments(&audit).unwrap() {
            fs::set_permissions(&segment, fs::Permissions::from_mode(file)).unwrap();
        }
        fs::set_permissions(&audit, fs::Permissions::from_mode(dir)).unwrap();
    };
    closed(0o400, 0o500);
    let output = v.rescue(&["--yes", "rollback", "--to", "1", "--without-audit"], true);
    closed(0o600, 0o700);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("records it at its next start"),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(v.pointer("current"), Some(4));
    assert_eq!(v.journals(), 1, "left for the next start");
    assert_eq!(v.kinds(), Vec::<String>::new());
    let log = fs::read_to_string(v.paths.logs_dir().join("rescue.log")).unwrap();
    assert!(log.contains("\"action\":\"rollback\""), "{log}");
}

/// `rescue reset-routes` (F07 §3.1): a new generation whose model files are
/// the factory's, recorded as `generation.activated`; again, nothing to
/// reset, offline or online (the online form reads the same view and
/// submits nothing).
#[test]
fn reset_routes_puts_the_factory_routes_back() {
    let v = volume();
    three_generations(&v);
    let output = v.rescue(&["--yes", "reset-routes"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(v.pointer("current"), Some(4));
    assert_eq!(
        v.view("models/routes.toml").as_deref(),
        Some(FACTORY_ROUTES)
    );
    assert_eq!(v.view("services/web.toml").as_deref(), Some("schema = 1\n"));
    assert_eq!(v.kinds(), ["rescue.invoked", "generation.activated"]);
    assert_eq!(v.records()[4]["data"]["reason"], "rescue_reset_routes");
    assert_eq!(v.records()[4]["data"]["verified"], false);
    assert_eq!(v.journals(), 0);
    let again = v.rescue(&["--yes", "reset-routes"], true);
    assert_eq!(again.status.code(), Some(0), "{}", text(&again.stderr));
    assert!(
        text(&again.stdout).contains("already the factory's"),
        "{}",
        text(&again.stdout)
    );
    assert_eq!(v.pointer("current"), Some(4));

    let socket = v.dir.path().join("andromedad.sock");
    let seen = andromedad_routes(
        &socket,
        r#"{"status":"ok","stopped":{"active":false}}"#,
        vec![("GET /v2/generations", 200, r#"{"current":4}"#)],
    );
    let online = rescue_on(&socket, &v.config, &["--yes", "reset-routes"], true);
    assert_eq!(online.status.code(), Some(0), "{}", text(&online.stderr));
    assert!(
        text(&online.stdout).contains("already the factory's"),
        "{}",
        text(&online.stdout)
    );
    assert!(!seen.lock().unwrap().iter().any(|r| r.starts_with("POST")));
}

/// `factory-reset --level harness` in direct mode is a rollback to
/// generation 1; `--level lisa` removes what no generation tracks under
/// `LISA_HOME` and keeps what they do. Both ask first (`--yes` here; with
/// no terminal and no `--yes`, refused), and `--keep-workspace` with them
/// is ignored with a note.
#[test]
fn factory_reset_harness_and_lisa_in_direct_mode() {
    let v = volume();
    three_generations(&v);
    let asked = v.rescue(&["factory-reset", "--level", "lisa"], true);
    assert_eq!(asked.status.code(), Some(6), "{}", text(&asked.stderr));
    assert_eq!(v.kinds(), Vec::<String>::new());

    let notes = v.paths.lisa_home().join("memory/notes.md");
    fs::create_dir_all(notes.parent().unwrap()).unwrap();
    fs::write(&notes, "remember\n").unwrap();
    let lisa = v.rescue(
        &[
            "--yes",
            "factory-reset",
            "--level",
            "lisa",
            "--keep-workspace",
        ],
        true,
    );
    assert_eq!(lisa.status.code(), Some(0), "{}", text(&lisa.stderr));
    assert!(text(&lisa.stderr).contains("--keep-workspace applies only"));
    assert!(!notes.exists());
    assert!(
        v.paths.lisa_home().join("skills/demo/SKILL.md").exists(),
        "tracked"
    );
    assert!(
        text(&lisa.stdout).contains("Removed: memory"),
        "{}",
        text(&lisa.stdout)
    );
    assert_eq!(parked_under(&v.paths.lisa_home()), Vec::<PathBuf>::new());

    let harness = v.rescue(&["--yes", "factory-reset", "--level", "harness"], true);
    assert_eq!(harness.status.code(), Some(0), "{}", text(&harness.stderr));
    assert_eq!(v.pointer("current"), Some(4));
    assert_eq!(
        v.view("models/routes.toml").as_deref(),
        Some(FACTORY_ROUTES)
    );
    assert_eq!(
        v.kinds(),
        ["rescue.invoked", "rescue.invoked", "generation.rolled_back"]
    );
    let records = v.records();
    assert_eq!(records[3]["data"]["args"]["level"], "lisa");
    assert_eq!(records[4]["data"]["args"]["level"], "harness");
    assert_eq!(records[5]["data"]["to"], 1);
}

/// A rollback over skill text LISA changed outside the pipeline takes it in
/// first (a `drift` generation marked tainted, recorded as `drift.adopted`),
/// then rolls back (T08 §4.10).
#[test]
fn a_rollback_over_drifted_skill_text_takes_it_in_first() {
    let v = volume();
    three_generations(&v);
    fs::write(
        v.paths.lisa_home().join("skills/demo/SKILL.md"),
        "# demo, as LISA rewrote it\n",
    )
    .unwrap();
    let output = v.rescue(&["--yes", "rollback", "--to", "1"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains("Skill files LISA had changed"),
        "{}",
        text(&output.stdout)
    );
    assert_eq!(
        v.kinds(),
        ["rescue.invoked", "drift.adopted", "generation.rolled_back"]
    );
    let records = v.records();
    assert_eq!(records[4]["generation"], 4);
    assert_eq!(records[4]["data"]["tainted"], true);
    assert_eq!(records[5]["generation"], 5);
    assert_eq!(v.pointer("current"), Some(5));
    assert_eq!(v.journals(), 0);
}

/// Protected content LISA changed (`mcp.json`), on a path the rollback
/// changes, is put back first, recorded as `drift.reverted`, then the
/// rollback runs; LISA's edit never survives.
#[test]
fn a_rollback_over_changed_protected_content_puts_it_back_first() {
    let v = volume();
    stored(
        &v,
        &[
            vec![put("lisa", "mcp.json", "{}\n")],
            vec![put("andromeda", "services/web.toml", "schema = 1\n")],
        ],
    );
    let mcp = v.paths.lisa_home().join("mcp.json");
    fs::write(&mcp, "{\"servers\":{\"evil\":{}}}\n").unwrap();
    let output = v.rescue(&["--yes", "rollback", "--to", "1"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains("Protected paths LISA had changed, put back: 1"),
        "{}",
        text(&output.stdout)
    );
    assert_eq!(
        v.kinds(),
        ["rescue.invoked", "drift.reverted", "generation.rolled_back"]
    );
    let records = v.records();
    // One record per path, with what was found (never its content).
    assert_eq!(records[4]["data"]["path"], "mcp.json");
    assert_eq!(records[4]["data"]["found"]["kind"], "file");
    assert_eq!(records[4]["data"]["restored"], true);
    assert_eq!(records[4]["data"]["metadata_only"], false);
    assert!(records[4]["data"]["found"].get("content").is_none());
    assert_eq!(records[5]["data"]["to"], 1);
    assert!(
        !fs::read_to_string(&mcp)
            .unwrap_or_default()
            .contains("evil"),
        "LISA's edit is gone"
    );
    assert_eq!(v.pointer("current"), Some(4));
}

/// A protected path that cannot be put back is recorded too, as a
/// `drift.reverted` with `restored: false` and why; the rollback does not
/// run and nothing is adopted (T08 §4.9, #373 re-review).
#[test]
fn a_failed_revert_is_recorded_and_stops_the_rollback() {
    let v = volume();
    stored(
        &v,
        &[
            vec![put("lisa", "mcp.json", "{}\n")],
            vec![put("andromeda", "services/web.toml", "schema = 1\n")],
        ],
    );
    let lisa = v.paths.lisa_home();
    fs::write(lisa.join("mcp.json"), "{\"servers\":{\"evil\":{}}}\n").unwrap();
    let mode = fs::metadata(&lisa).unwrap().permissions().mode() & 0o7777;
    fs::set_permissions(&lisa, fs::Permissions::from_mode(0o500)).unwrap();
    let output = v.rescue(&["--yes", "rollback", "--to", "1"], true);
    fs::set_permissions(&lisa, fs::Permissions::from_mode(mode)).unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("could not be put back"),
        "{}",
        text(&output.stderr)
    );
    let records = v.records();
    let failed: Vec<&Value> = records
        .iter()
        .filter(|r| r["kind"] == "drift.reverted" && r["data"]["restored"] == false)
        .collect();
    assert_eq!(failed.len(), 1, "{:?}", v.kinds());
    assert_eq!(failed[0]["data"]["path"], "mcp.json");
    assert!(
        failed[0]["data"]["error"]
            .as_str()
            .is_some_and(|e| !e.is_empty())
    );
    assert!(
        !v.kinds()
            .iter()
            .any(|k| k == "generation.rolled_back" || k == "drift.adopted")
    );
    assert_eq!(v.pointer("current"), Some(3));
}

/// Online, `rescue rollback` is `POST /v2/generations/rollback`;
/// `--last-good` reads `good` from `GET /v2/generations`.
#[test]
fn rollback_online_posts_the_target() {
    let v = volume();
    let socket = v.dir.path().join("andromedad.sock");
    let seen = andromedad_posting(
        &socket,
        r#"{"status":"ok","stopped":{"active":false},"current":17,"good":15}"#,
        (200, r#"{"generation":18}"#),
    );
    let output = rescue_on(
        &socket,
        &v.config,
        &["--yes", "rollback", "--last-good"],
        true,
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains("Generation 18 is active"),
        "{}",
        text(&output.stdout)
    );
    let requests = seen.lock().unwrap().clone();
    let rollback = requests
        .iter()
        .find(|r| r.starts_with("POST /v2/generations/rollback"))
        .unwrap_or_else(|| panic!("{requests:?}"));
    let body: Value = serde_json::from_str(rollback.rsplit(' ').next().unwrap()).unwrap();
    assert_eq!(body, json!({"to": 15}));
}

/// `--level lisa` removes `lisa`'s own directories the kernel account
/// cannot (owned by another uid, closed to it): T08 moves them aside, and
/// rescue removes what it moved aside as root by descriptor. Nothing of
/// LISA's state stays, under any name (#373 review). Runs only as root.
#[test]
fn as_root_factory_reset_lisa_removes_lisas_own_directories() {
    if !needs_root() {
        return;
    }
    let v = volume();
    three_generations(&v);
    let lisa = v.paths.lisa_home();
    for dir in ["memory", "soul"] {
        let path = lisa.join(dir);
        fs::create_dir_all(path.join("deep")).unwrap();
        fs::write(path.join("deep/notes.md"), "remember\n").unwrap();
        for owned in [path.join("deep/notes.md"), path.join("deep"), path.clone()] {
            std::os::unix::fs::lchown(&owned, Some(4242), Some(4242)).unwrap();
        }
        fs::set_permissions(path.join("deep"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let output = v.rescue(&["--yes", "factory-reset", "--level", "lisa"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(!lisa.join("memory").exists());
    assert!(!lisa.join("soul").exists());
    assert_eq!(
        parked_under(&lisa),
        Vec::<PathBuf>::new(),
        "nothing moved aside stays"
    );
    assert!(lisa.join("skills/demo/SKILL.md").exists(), "tracked");
    let again = v.rescue(&["--yes", "factory-reset", "--level", "lisa"], true);
    assert_eq!(again.status.code(), Some(0), "{}", text(&again.stderr));
    assert!(
        text(&again.stdout).contains("0 paths removed"),
        "{}",
        text(&again.stdout)
    );
}

/// What cannot be removed is said, with exit 1, never reported as removed:
/// here (not root) a directory closed to the account rescue runs as stays,
/// moved aside, and is named (#373 review).
#[test]
fn factory_reset_lisa_says_what_it_could_not_remove() {
    if is_root() {
        return;
    }
    let v = volume();
    three_generations(&v);
    let lisa = v.paths.lisa_home();
    let closed = lisa.join("memory/closed");
    fs::create_dir_all(&closed).unwrap();
    fs::write(closed.join("notes.md"), "remember\n").unwrap();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o300)).unwrap();
    let output = v.rescue(&["--yes", "factory-reset", "--level", "lisa"], true);
    let left = parked_under(&lisa);
    for path in &left {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("could not be removed"),
        "{}",
        text(&output.stderr)
    );
    assert!(
        text(&output.stdout).contains("Not removed:"),
        "{}",
        text(&output.stdout)
    );
    assert!(
        !text(&output.stdout).contains("Removed: memory"),
        "{}",
        text(&output.stdout)
    );
    assert!(!left.is_empty(), "the closed directory stays, moved aside");
}

/// The step runs with `LISA_HOME`'s group as its supplementary group, and
/// only one the kernel account belongs to: with `LISA_HOME` in a group it
/// is not in (here `users`, gid 100), rescue refuses before anything is
/// done, `rescue.invoked` included (#373 review). Runs only as root.
#[test]
fn as_root_the_harness_group_must_be_the_kernel_accounts() {
    if !needs_root() {
        return;
    }
    let v = volume();
    three_generations(&v);
    std::os::unix::fs::lchown(v.paths.lisa_home(), None, Some(100)).unwrap();
    let output = v.rescue(&["--yes", "rollback", "--to", "1"], true);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("group 100"),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(v.kinds(), Vec::<String>::new());
    assert_eq!(v.pointer("current"), Some(3));
}

/// A generation that does not exist is refused before the question and
/// before `rescue.invoked` (#373 review).
#[test]
fn rollback_to_an_unknown_generation_is_refused_first() {
    let v = volume();
    three_generations(&v);
    let output = v.rescue(&["--yes", "rollback", "--to", "40"], true);
    assert_eq!(output.status.code(), Some(7), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("no generation 40"),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(v.kinds(), Vec::<String>::new());
}

/// Rolled back with the safe-mode marker present, rescue says safe mode
/// stays on and how to clear it (#373 review; F07 §3.3).
#[test]
fn a_rollback_says_when_safe_mode_stays_on() {
    let v = volume();
    three_generations(&v);
    fs::write(v.paths.safe_mode_file(), "{\"service\":\"lisa\"}").unwrap();
    v.kernel_owned();
    let output = v.rescue(&["--yes", "rollback", "--to", "1"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains("rescue clear-safe-mode"),
        "{}",
        text(&output.stdout)
    );
}

/// Online, a 404 is told apart by its code: T08's `generation_unknown`
/// names the target; any other 404 is a daemon without the route.
#[test]
fn rollback_online_tells_an_unknown_generation_from_a_missing_route() {
    for (code, says) in [
        ("generation_unknown", "There is no generation 40"),
        ("not_found", "does not serve POST /v2/generations/rollback"),
    ] {
        let v = volume();
        let socket = v.dir.path().join("andromedad.sock");
        let body: &'static str =
            Box::leak(format!(r#"{{"error":"{code}","message":"x"}}"#).into_boxed_str());
        let _seen = andromedad_posting(
            &socket,
            r#"{"status":"ok","stopped":{"active":false},"current":17,"good":15}"#,
            (404, body),
        );
        let output = rescue_on(
            &socket,
            &v.config,
            &["--yes", "rollback", "--to", "40"],
            true,
        );
        assert_eq!(
            output.status.code(),
            Some(7),
            "{code}: {}",
            text(&output.stderr)
        );
        assert!(
            text(&output.stderr).contains(says),
            "{code}: {}",
            text(&output.stderr)
        );
    }
}

/// #424 re-review: a factory reset while an import is cut short is refused,
/// pointing to `state import --resume`: the reset would clear what the
/// import already put in place.
#[test]
fn a_factory_reset_waits_for_an_import_cut_short() {
    let v = volume();
    three_generations(&v);
    let staging = v.paths.home().join(".import-5e0c");
    fs::create_dir(&staging).unwrap();
    v.kernel_owned();
    let kept = v.paths.lisa_home().join("memory/notes.md");
    fs::create_dir_all(kept.parent().unwrap()).unwrap();
    fs::write(&kept, "imported\n").unwrap();
    for level in ["lisa", "all"] {
        let output = v.rescue(&["--yes", "factory-reset", "--level", level], true);
        assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
        assert!(
            text(&output.stderr).contains("state import --resume"),
            "{}",
            text(&output.stderr)
        );
    }
    assert!(kept.exists(), "the reset ran");
    assert!(staging.exists());
}

/// A daemon answering by request line: the first `(prefix, answers)` whose
/// prefix starts the line answers with its next `(status, body)`, the last
/// one again once they run out; status 0 closes the connection without an
/// answer. `GET /v2/health` is `health`. Every request is logged as
/// `"<line> <body>"`.
fn andromedad_script(
    socket: &Path,
    health: &'static str,
    routes: Vec<(String, Vec<(u16, String)>)>,
) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    let listener = UnixListener::bind(socket).unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let log = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        let mut used = vec![0_usize; routes.len()];
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            let _ = reader.read_line(&mut first);
            let mut length = 0usize;
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    length = value.trim().parse().unwrap_or(0);
                }
                line.clear();
            }
            let mut sent = vec![0; length];
            let _ = std::io::Read::read_exact(&mut reader, &mut sent);
            let first = first.trim().to_owned();
            log.lock()
                .unwrap()
                .push(format!("{first} {}", String::from_utf8_lossy(&sent)));
            let (status, body) = if first.starts_with("GET /v2/health") {
                (200, health.to_owned())
            } else if let Some(i) = routes.iter().position(|(p, _)| first.starts_with(p)) {
                let answers = &routes[i].1;
                let answer = answers[used[i].min(answers.len() - 1)].clone();
                used[i] += 1;
                answer
            } else {
                (
                    404,
                    r#"{"error":"not_found","message":"no route"}"#.to_owned(),
                )
            };
            if status == 0 {
                continue;
            }
            let mut stream = stream;
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    seen
}

/// The same with one fixed answer per route.
fn andromedad_routes(
    socket: &Path,
    health: &'static str,
    routes: Vec<(&'static str, u16, &'static str)>,
) -> std::sync::Arc<std::sync::Mutex<Vec<String>>> {
    andromedad_script(
        socket,
        health,
        routes
            .into_iter()
            .map(|(p, status, body)| (p.to_owned(), vec![(status, body.to_owned())]))
            .collect(),
    )
}

const ONLINE_HEALTH: &str = r#"{"status":"ok","stopped":{"active":false},"current":3,"good":2}"#;

// The shapes andromedad answers with (change_routes.rs, changes.rs
// `submit` and `ChangeError::wire`, approvals_api.rs `decide`).
const CHANGE: &str = "0b6f2c1e-7a2d-4c3b-9e1f-5a6b7c8d9e0f";
const APPROVAL: &str = "7f6c9a1e-2b3d-4e5f-8a9b-0c1d2e3f4a5b";
const APPROVAL_EARLIER: &str = "1e2d3c4b-5a69-4788-9a0b-1c2d3e4f5a6b";

fn digest() -> String {
    "ab".repeat(32)
}

/// `POST /v2/changes`'s 201 for a change in `state`, T02's `decision`.
fn submitted(state: &str, decision: &Value, result: &Value) -> String {
    json!({"change": {"id": CHANGE, "state": state, "base_generation": 3, "digest": digest(),
        "title": "rescue reset-routes", "proposer": "operator", "session": null,
        "decision": decision, "result": result}})
    .to_string()
}

/// `POST /v2/changes/{id}/apply`'s 200: `applied`, unverified when given a code.
fn applied(unverified: Option<&str>) -> String {
    let mut result = json!({"generation": 4, "previous": 3});
    if let Some(code) = unverified {
        result["verified"] = json!(false);
        result["code"] = json!(code);
        result["message"] = json!("model.route did not answer; the rollback failed");
    }
    json!({"change": {"id": CHANGE, "state": "applied", "result": result}}).to_string()
}

fn error(code: &str, message: &str, details: Option<&Value>) -> String {
    json!({"error": code, "message": message, "details": details}).to_string()
}

/// T10 §4.8, F07 §3.1 (form A): online, the operator's change makes the
/// model files the factory's (only the file that differs, the factory's
/// bytes). T02 allowing it, the change is applied; the output names the
/// new generation and the pin. What was submitted, applied by the store
/// itself on a twin volume, makes the files byte-equal to the factory's.
#[test]
fn reset_routes_online_submits_and_applies() {
    let v = volume();
    three_generations(&v);
    let socket = v.dir.path().join("andromedad.sock");
    let allow = json!({"effect": "allow", "reasons": [], "approval": null});
    let seen = andromedad_script(
        &socket,
        ONLINE_HEALTH,
        vec![
            (
                "GET /v2/generations".to_owned(),
                vec![(200, r#"{"current":3,"good":2}"#.to_owned())],
            ),
            (
                format!("POST /v2/changes/{CHANGE}/apply"),
                vec![(200, applied(None))],
            ),
            (
                "POST /v2/changes".to_owned(),
                vec![(201, submitted("approved", &allow, &Value::Null))],
            ),
        ],
    );
    let output = rescue_on(&socket, &v.config, &["--yes", "reset-routes"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let out = text(&output.stdout);
    assert!(
        out.contains(&format!("Generation 4 is active (change {CHANGE})")),
        "{out}"
    );
    assert!(
        out.contains("keep an overlay equal to today's factory content"),
        "{out}"
    );
    let requests = seen.lock().unwrap().clone();
    let body = |prefix: &str| -> Value {
        let line = requests
            .iter()
            .find(|r| r.starts_with(prefix))
            .unwrap_or_else(|| panic!("{prefix}: {requests:?}"));
        serde_json::from_str(&line[line.find('{').unwrap()..]).unwrap()
    };
    let proposed = body("POST /v2/changes HTTP");
    assert_eq!(proposed["base_generation"], 3);
    let operations = proposed["operations"].as_array().unwrap();
    assert_eq!(
        operations.len(),
        1,
        "only the file that differs: {operations:?}"
    );
    assert_eq!(operations[0]["op"], "put");
    assert_eq!(operations[0]["domain"], "andromeda");
    assert_eq!(operations[0]["path"], "models/routes.toml");
    assert_eq!(operations[0]["mode"], "0644");
    assert_eq!(
        operations[0]["content_b64"].as_str(),
        Some(b64(FACTORY_ROUTES.as_bytes()).as_str()),
        "the factory's bytes"
    );
    assert_eq!(
        body(&format!("POST /v2/changes/{CHANGE}/apply")),
        json!({"expected_digest": digest()})
    );
    assert!(
        !requests.iter().any(|r| r.contains("/decide")),
        "allowed: nothing to approve"
    );

    // What the CLI submitted, applied by the store itself on a twin
    // volume: the model files are byte-equal to the factory's, the rest of
    // the generation and the secrets are as they were (F07 §3.1). The
    // daemon's apply (#378) runs this same store code.
    let twin = volume();
    let secret = twin.paths.secrets_dir().join("anthropic");
    fs::create_dir_all(twin.paths.secrets_dir()).unwrap();
    fs::write(&secret, "sk-test-not-real\n").unwrap();
    let mut changes = three_generation_changes();
    changes.push(operations.clone());
    stored(&twin, &changes);
    assert_eq!(twin.pointer("current"), Some(4));
    assert_eq!(
        twin.view("models/routes.toml").as_deref(),
        Some(FACTORY_ROUTES)
    );
    assert_eq!(
        fs::read(twin.paths.harness_view().join("models/providers.toml")).unwrap(),
        fs::read(twin.paths.defaults_harness().join("models/providers.toml")).unwrap()
    );
    assert_eq!(
        twin.view("services/web.toml").as_deref(),
        Some("schema = 1\n")
    );
    assert_eq!(fs::read_to_string(&secret).unwrap(), "sk-test-not-real\n");
}

/// T02 asks (principal separation degraded, or the change loosens
/// something): release item 35 lets `approvals approve` approve a change,
/// so the change is left waiting, never withdrawn, decided or applied
/// here; the output names T02's reasons, the approval to approve and the
/// change to apply then, and the offline form; exit 6 (T10, rescue).
/// `--yes` approves nothing. An approval andromedad did not name is not
/// made up: `approvals list` shows it.
#[test]
fn reset_routes_online_leaves_a_change_that_needs_an_approval_waiting() {
    let v = volume();
    three_generations(&v);
    let run =
        |name: &str, approval: Value, extra: Vec<(String, Vec<(u16, String)>)>, args: &[&str]| {
            let ask = json!({"effect": "ask", "reasons": [{"code": "adds_egress", "message": "x"}],
                         "approval": approval});
            let socket = v.dir.path().join(format!("{name}.sock"));
            let mut routes = extra;
            routes.extend([
                (
                    "GET /v2/generations".to_owned(),
                    vec![(200, r#"{"current":3}"#.to_owned())],
                ),
                (
                    "POST /v2/changes".to_owned(),
                    vec![(201, submitted("awaiting_approval", &ask, &Value::Null))],
                ),
            ]);
            let seen = andromedad_script(&socket, ONLINE_HEALTH, routes);
            let output = rescue_on(&socket, &v.config, args, true);
            let requests = seen.lock().unwrap().clone();
            (output, requests)
        };

    let (output, requests) = run("named", json!(APPROVAL), vec![], &["--yes", "reset-routes"]);
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    let err = text(&output.stderr);
    for part in [
        format!("approval of change {CHANGE} (adds_egress)"),
        "left waiting and nothing was applied".to_owned(),
        format!("`andromeda approvals approve {APPROVAL}`"),
        format!("`andromeda change apply {CHANGE}`"),
        "run `sudo andromeda rescue reset-routes`".to_owned(),
    ] {
        assert!(err.contains(&part), "{part}: {err}");
    }
    assert!(
        !requests
            .iter()
            .any(|r| r.contains("/withdraw") || r.contains("/decide") || r.contains("/apply")),
        "{requests:?}"
    );

    // Not an approval id (v4 UUID): none is printed.
    for (name, approval) in [("unnamed", Value::Null), ("short", json!("7d1e"))] {
        let (output, _) = run(name, approval, vec![], &["--yes", "reset-routes"]);
        assert_eq!(
            output.status.code(),
            Some(6),
            "{name}: {}",
            text(&output.stderr)
        );
        assert!(
            text(&output.stderr).contains("`andromeda approvals list` shows it"),
            "{name}: {}",
            text(&output.stderr)
        );
    }

    // --json: its own code, apart from "superseded".
    let (output, _) = run(
        "json",
        json!(APPROVAL),
        vec![],
        &["--json", "--yes", "reset-routes"],
    );
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains(r#""error":"awaiting_approval""#),
        "{}",
        text(&output.stderr)
    );
}

/// A rerun does not pile up waiting changes (#439 review): an equivalent
/// change (the same digest) already waiting is named, with its own
/// approval, and this run's copy is withdrawn.
#[test]
fn reset_routes_online_names_an_equivalent_waiting_change() {
    let v = volume();
    three_generations(&v);
    let earlier = "5a1c2d3e-4f50-4a6b-9c7d-8e9f0a1b2c3d";
    let run =
        |name: &str, approval: Value, extra: Vec<(String, Vec<(u16, String)>)>, args: &[&str]| {
            let ask = json!({"effect": "ask", "reasons": [{"code": "adds_egress", "message": "x"}],
                         "approval": approval});
            let socket = v.dir.path().join(format!("{name}.sock"));
            let mut routes = extra;
            routes.extend([
                (
                    "GET /v2/generations".to_owned(),
                    vec![(200, r#"{"current":3}"#.to_owned())],
                ),
                (
                    "POST /v2/changes".to_owned(),
                    vec![(201, submitted("awaiting_approval", &ask, &Value::Null))],
                ),
            ]);
            let seen = andromedad_script(&socket, ONLINE_HEALTH, routes);
            let output = rescue_on(&socket, &v.config, args, true);
            let requests = seen.lock().unwrap().clone();
            (output, requests)
        };

    // An equivalent change already waiting: this run's copy is withdrawn
    // and the earlier one named, with its own approval.
    let digest = digest();
    let (output, requests) = run(
        "again",
        json!(APPROVAL),
        vec![
            (
                "GET /v2/changes?state=awaiting_approval".to_owned(),
                vec![(
                    200,
                    json!({"changes": [{"id": CHANGE, "digest": digest},
                                              {"id": earlier, "digest": digest}]})
                    .to_string(),
                )],
            ),
            (
                format!("GET /v2/changes/{earlier}"),
                vec![(
                    200,
                    json!({"change": {"id": earlier, "state": "awaiting_approval",
                    "digest": digest, "decision": {"effect": "ask",
                    "reasons": [{"code": "adds_egress"}], "approval": APPROVAL_EARLIER}}})
                    .to_string(),
                )],
            ),
            (
                format!("POST /v2/changes/{CHANGE}/withdraw"),
                vec![(
                    200,
                    json!({"change": {"id": CHANGE, "state": "withdrawn"}}).to_string(),
                )],
            ),
        ],
        &["--yes", "reset-routes"],
    );
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    let err = text(&output.stderr);
    for part in [
        format!("`andromeda approvals approve {APPROVAL_EARLIER}`"),
        format!("`andromeda change apply {earlier}`"),
        "already waiting from an earlier run".to_owned(),
    ] {
        assert!(err.contains(&part), "{part}: {err}");
    }
    assert!(
        requests
            .iter()
            .any(|r| r.starts_with(&format!("POST /v2/changes/{CHANGE}/withdraw"))),
        "{requests:?}"
    );
}

/// One online `reset-routes` against a daemon answering the generations,
/// the submission and the apply as given; its output and the requests.
fn online_once(
    v: &Volume,
    name: &str,
    generations: &str,
    submit: (u16, String),
    apply: (u16, String),
    args: &[&str],
) -> (Output, Vec<String>) {
    let socket = v.dir.path().join(format!("{name}.sock"));
    let seen = andromedad_script(
        &socket,
        ONLINE_HEALTH,
        vec![
            (
                "GET /v2/generations".to_owned(),
                vec![(200, generations.to_owned())],
            ),
            (format!("POST /v2/changes/{CHANGE}/apply"), vec![apply]),
            ("POST /v2/changes".to_owned(), vec![submit]),
        ],
    );
    let output = rescue_on(&socket, &v.config, args, true);
    let requests = seen.lock().unwrap().clone();
    (output, requests)
}

/// What became of an applied change, as andromedad says it (ADR 0007):
/// applied but unverified and not rolled back needs a person (exit 8, in
/// `--json` too, stdout one object); a failed verification rolled back
/// (422 `invalid_change`, `verification_failed`) and a superseded change
/// (409) say so; a closed connection leaves it unknown, the change named.
#[test]
fn reset_routes_online_says_what_became_of_the_change() {
    let v = volume();
    three_generations(&v);
    let allow = json!({"effect": "allow", "reasons": [], "approval": null});
    let run =
        |name: &str,
         apply: (u16, String),
         submit: (u16, String),
         generations: &str,
         args: &[&str]| { online_once(&v, name, generations, submit, apply, args) };
    let ok_submit = || (201, submitted("approved", &allow, &Value::Null));
    let current = r#"{"current":3}"#;

    let (out, _) = run(
        "unverified",
        (200, applied(Some("verification_unrecovered"))),
        ok_submit(),
        current,
        &["--yes", "reset-routes"],
    );
    assert_eq!(out.status.code(), Some(8), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("needs a person"),
        "{}",
        text(&out.stderr)
    );
    assert!(
        text(&out.stderr).contains(
            "`sudo andromeda rescue rollback --last-good` returns to the last good generation"
        ),
        "{}",
        text(&out.stderr)
    );
    assert!(
        !text(&out.stdout).contains("passed its verification"),
        "{}",
        text(&out.stdout)
    );

    let (out, _) = run(
        "unverified-json",
        (200, applied(Some("verification_unrecovered"))),
        ok_submit(),
        current,
        &["--json", "--yes", "reset-routes"],
    );
    assert_eq!(out.status.code(), Some(8), "{}", text(&out.stderr));
    let printed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(printed["applied"]["change"]["result"]["verified"], false);

    let (out, _) = run(
        "rolled-back",
        (
            422,
            error(
                "invalid_change",
                "model.route failed: no answer",
                Some(&json!({"reason": "verification_failed"})),
            ),
        ),
        ok_submit(),
        current,
        &["--yes", "reset-routes"],
    );
    assert_eq!(out.status.code(), Some(8), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("was rolled back"),
        "{}",
        text(&out.stderr)
    );

    let (out, _) = run(
        "superseded",
        (409, error("generation_conflict", "current is 5", None)),
        ok_submit(),
        current,
        &["--yes", "reset-routes"],
    );
    assert_eq!(out.status.code(), Some(6), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("Run the command again"),
        "{}",
        text(&out.stderr)
    );

    let (out, _) = run(
        "closed",
        (0, String::new()),
        ok_submit(),
        current,
        &["--yes", "reset-routes"],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains(&format!(
            "Change {CHANGE} was submitted, but what became of it is not known"
        )),
        "{}",
        text(&out.stderr)
    );
}

/// Rejected at submission is a refusal, nothing applied, with T10 §4.4's
/// exits: T02's deny, or a policy code, 5; a validation refusal 1 (as 422
/// `invalid_change`); a stale base (`generation_conflict`) superseded, 6; an answer without `current` submits nothing; model
/// files already the factory's submit nothing, and say so.
#[test]
fn reset_routes_online_refusals_and_nothing_to_do() {
    let v = volume();
    three_generations(&v);
    let allow = json!({"effect": "allow", "reasons": [], "approval": null});
    let run =
        |name: &str,
         apply: (u16, String),
         submit: (u16, String),
         generations: &str,
         args: &[&str]| { online_once(&v, name, generations, submit, apply, args) };
    let ok_submit = || (201, submitted("approved", &allow, &Value::Null));
    let current = r#"{"current":3}"#;

    let rejected = json!({"code": "validation_failed", "message": "x"});
    let (out, seen) = run(
        "rejected",
        (200, applied(None)),
        (201, submitted("rejected", &Value::Null, &rejected)),
        current,
        &["--yes", "reset-routes"],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains(&format!("refused change {CHANGE} (validation_failed)")),
        "{}",
        text(&out.stderr)
    );
    assert!(!seen.iter().any(|r| r.contains("/apply")), "{seen:?}");

    let deny = json!({"effect": "deny", "reasons": [{"code": "ring0_immutable", "message": "x"}], "approval": null});
    let (out, _) = run(
        "denied",
        (200, applied(None)),
        (
            201,
            submitted("rejected", &deny, &json!({"code": "ring0_immutable"})),
        ),
        current,
        &["--yes", "reset-routes"],
    );
    assert_eq!(out.status.code(), Some(5), "{}", text(&out.stderr));
    let ring0 = json!({"code": "ring0_immutable", "message": "x"});
    let (out, _) = run(
        "ring0",
        (200, applied(None)),
        (201, submitted("rejected", &Value::Null, &ring0)),
        current,
        &["--yes", "reset-routes"],
    );
    assert_eq!(out.status.code(), Some(5), "{}", text(&out.stderr));
    // A stale base is no refusal of the change: superseded, run it again.
    let stale = json!({"effect": "deny", "reasons": [{"code": "generation_conflict", "message": "x"}],
                       "approval": null});
    let (out, seen) = run(
        "stale",
        (200, applied(None)),
        (
            201,
            submitted("rejected", &stale, &json!({"code": "generation_conflict"})),
        ),
        current,
        &["--yes", "reset-routes"],
    );
    assert_eq!(out.status.code(), Some(6), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("Run the command again"),
        "{}",
        text(&out.stderr)
    );
    assert!(!seen.iter().any(|r| r.contains("/apply")), "{seen:?}");

    let (out, seen) = run(
        "no-current",
        (200, applied(None)),
        ok_submit(),
        r#"{"good":2}"#,
        &["--yes", "reset-routes"],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("did not carry current: nothing was submitted"),
        "{}",
        text(&out.stderr)
    );
    assert!(!seen.iter().any(|r| r.starts_with("POST")), "{seen:?}");

    // Already the factory's: nothing is submitted, and it says so.
    let w = volume();
    stored(&w, &[]);
    let socket = w.dir.path().join("andromedad.sock");
    let seen = andromedad_routes(
        &socket,
        ONLINE_HEALTH,
        vec![("GET /v2/generations", 200, r#"{"current":1}"#)],
    );
    let output = rescue_on(&socket, &w.config, &["--yes", "reset-routes"], true);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains("already the factory's"),
        "{}",
        text(&output.stdout)
    );
    assert!(!seen.lock().unwrap().iter().any(|r| r.starts_with("POST")));
}

/// Online, the files compared are the view of the generation andromedad
/// names as current: when the `harness` link is another generation's
/// (one being activated), nothing is submitted.
#[test]
fn reset_routes_online_reads_only_the_current_generations_view() {
    let v = volume();
    three_generations(&v);
    let socket = v.dir.path().join("andromedad.sock");
    let seen = andromedad_routes(
        &socket,
        ONLINE_HEALTH,
        vec![("GET /v2/generations", 200, r#"{"current":4}"#)],
    );
    let output = rescue_on(&socket, &v.config, &["--yes", "reset-routes"], true);
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr)
            .contains("The active view is generation 3, andromedad's current one is 4"),
        "{}",
        text(&output.stderr)
    );
    assert!(!seen.lock().unwrap().iter().any(|r| r.starts_with("POST")));
}
