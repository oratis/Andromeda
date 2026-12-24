//! End-to-end tests of the privileged helper (T06 §4.3, §4.4). The test
//! process runs as root and starts `andromeda-sandbox spawner`; the client
//! side runs in a re-executed copy of this test binary under the kernel
//! account, because the helper only talks to that UID.
//!
//! Accounts come from `ANDROMEDA_TEST_ACCOUNTS=kernel,harness,tool`. The
//! helper sweeps and kills every process of the harness and tool accounts,
//! so there is no default: without the variable, or without root, the
//! tests skip (they never pick accounts such as `daemon` or `nobody` that a
//! developer's machine runs processes under).
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use andromeda_core::{
    Action, CallId, EgressControl, EnvPolicy, ExecConstraints, ExecLimits, GenerationId,
    InstallLayout, MachineBoundary, NetworkNeed, Paths, PathsConfig, Posture, PostureKind,
    Principal, PrincipalSeparation, SandboxFeature, SessionId,
};
use andromeda_executor::api::{ExecEvent, ExecRequest, StdinMode};
use andromeda_executor::backend::{BoxFut, HelperBackend};
use andromeda_executor::profile::builtin::FACTORY;
use andromeda_executor::profile::{PathContext, ProfileSet};
use andromeda_executor::proto::{
    Account, ClientMessage, Direction, ErrorCode, Frame, Hello, LandlockStatus, MAX_DATA_PAYLOAD,
    OnDisconnect, PROTOCOL_VERSION, PTY_INPUT_WINDOW, ProfileName, PtySize, Requirements, Role,
    Signal, SignalTarget, SpawnId, SpawnKind, SpawnLimits, SpawnRequest, StdioMode, StdioPlan,
};
use andromeda_executor::spawner::codec::{read_frame, write_frame};
use andromeda_executor::spawner::{
    ClientError, ProcessConnection, ProcessControl, ProcessEvent, SpawnerClient,
};
use andromeda_executor::{ExecConfig, ExecOrigin, ExecService};
use serde_json::{Value, json};

const CLIENT_ENV: &str = "ANDROMEDA_SPAWNER_TEST_SOCKET";
/// What the re-executed client does: `all` (the scenarios), `refused`
/// (connect raw and count the bytes the helper sends) or `caps` (report
/// the handshake's capability report).
const MODE_ENV: &str = "ANDROMEDA_SPAWNER_TEST_MODE";

/// What a CI environment promises (#159 review): `full` on the runner,
/// `docker` in a default container. With it set, a missing mechanism, a
/// test that is not root or missing accounts fail instead of skipping;
/// unset (a developer's machine), tests skip what is missing and say so.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)] // one flag per mechanism
struct Expect {
    landlock: bool,
    seccomp: bool,
    cgroup: bool,
    egress_filter: bool,
}

fn expected() -> Option<Expect> {
    let value = std::env::var("ANDROMEDA_TEST_EXPECT").ok()?;
    Some(match value.as_str() {
        "full" => Expect {
            landlock: true,
            seccomp: true,
            cgroup: true,
            egress_filter: true,
        },
        "docker" => Expect {
            landlock: true,
            seccomp: true,
            cgroup: false,
            egress_filter: false,
        },
        other => panic!("ANDROMEDA_TEST_EXPECT={other}: expected full or docker"),
    })
}

/// The apt channel's anchor mode this environment must give (T06-18):
/// `read_only` where the helper gets `CAP_SYS_ADMIN` and mounts work,
/// `detection` where it does not. Unset: whatever the worker decided.
fn expected_anchors() -> Option<&'static str> {
    match std::env::var("ANDROMEDA_TEST_ANCHORS").ok()?.as_str() {
        "read_only" => Some("read_only"),
        "detection" => Some("detection"),
        other => panic!("ANDROMEDA_TEST_ANCHORS={other}: expected read_only or detection"),
    }
}

/// The anchor mode the helper reports, checked against the environment's.
fn anchors_of(caps: &Value) -> &'static str {
    let reported = match caps["anchors"].as_str() {
        Some("read_only") => "read_only",
        _ => "detection",
    };
    if let Some(want) = expected_anchors() {
        assert_eq!(reported, want, "anchors: {caps:#}");
    }
    reported
}

/// Root, or skip; with an expected environment, not root is a failure.
fn root() -> bool {
    let root = rustix::process::geteuid().is_root();
    assert!(
        root || expected().is_none(),
        "ANDROMEDA_TEST_EXPECT is set, but the test does not run as root"
    );
    root
}

/// Append one line to `$ANDROMEDA_TEST_SUMMARY`, which the CI scripts print
/// after the run: the test harness swallows a passing test's output.
fn summary(line: &str) {
    eprintln!("summary: {line}");
    if let Some(path) = std::env::var_os("ANDROMEDA_TEST_SUMMARY") {
        // The scripts create the file. Root must open it without O_CREAT:
        // `fs.protected_regular` refuses that for another user's file in a
        // sticky directory such as /tmp, where `mktemp` puts it.
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .or_else(|_| {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
            })
            .unwrap();
        writeln!(file, "{line}").unwrap();
    }
}

fn accounts() -> Option<[String; 3]> {
    let Ok(spec) = std::env::var("ANDROMEDA_TEST_ACCOUNTS") else {
        assert!(
            expected().is_none(),
            "ANDROMEDA_TEST_EXPECT is set, but ANDROMEDA_TEST_ACCOUNTS is not"
        );
        eprintln!("skipped: ANDROMEDA_TEST_ACCOUNTS=kernel,harness,tool is not set");
        return None;
    };
    let parts: Vec<String> = spec.split(',').map(str::to_owned).collect();
    let accounts: Option<[String; 3]> = parts.try_into().ok();
    // A malformed list must not skip silently where an environment is
    // promised (#159 re-review).
    assert!(
        accounts.is_some() || expected().is_none(),
        "ANDROMEDA_TEST_EXPECT is set, but ANDROMEDA_TEST_ACCOUNTS={spec:?} is not kernel,harness,tool"
    );
    accounts
}

fn ids(name: &str) -> (u32, u32) {
    let out = Command::new("id").arg("-u").arg(name).output().unwrap();
    let uid = String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let out = Command::new("id").arg("-g").arg(name).output().unwrap();
    let gid = String::from_utf8(out.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    (uid, gid)
}

/// A helper's files: its library and configuration under /var/tmp, its
/// socket under /run (the helper stages the socket in its private
/// directory and renames it into place, so both must share a file system).
struct HelperFiles {
    dir: PathBuf,
    run_dir: PathBuf,
    socket: PathBuf,
    config: PathBuf,
    sandbox: PathBuf,
}

impl HelperFiles {
    fn remove(&self) {
        let _ = std::fs::remove_dir_all(&self.dir);
        let _ = std::fs::remove_dir_all(&self.run_dir);
    }
}

/// The files go with the value, also when a test panics before the
/// helper starts: the adversarial test puts a root-owned 04755 `id` here
/// (#159 re-review).
impl Drop for HelperFiles {
    fn drop(&mut self) {
        self.remove();
    }
}

struct Helper {
    child: Child,
    files: HelperFiles,
    socket: PathBuf,
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // The helper loaded the egress filter if it could (T06-12).
        if Path::new(andromeda_executor::spawner::pf::NFT).exists() {
            let _ = Command::new(andromeda_executor::spawner::pf::NFT)
                .args(["delete", "table", "inet", "andromeda"])
                .stderr(Stdio::null())
                .status();
        }
        // `self.files` removes the files when it is dropped, after this.
        // The helper's cgroup subtree: children first (rmdir only).
        let base = PathBuf::from(format!(
            "/sys/fs/cgroup/andromeda-test-{}",
            std::process::id()
        ));
        for child in ["supervisor", "exec", "lisa", "services", ""] {
            let _ = std::fs::remove_dir(base.join(child));
        }
    }
}

fn start_helper(accounts: &[String; 3]) -> Helper {
    launch_helper(prepare_helper(accounts))
}

/// Start a helper whose profile directory lacks `missing`.
fn start_helper_without(accounts: &[String; 3], missing: &[&str]) -> Helper {
    launch_helper(prepare_helper_without(accounts, missing))
}

fn prepare_helper(accounts: &[String; 3]) -> HelperFiles {
    prepare_helper_without(accounts, &[])
}

fn prepare_helper_without(accounts: &[String; 3], missing: &[&str]) -> HelperFiles {
    prepare_helper_with(accounts, missing, |_| (String::new(), String::new()))
}

/// `extra(dir)` returns top-level keys and `[paths]` keys to add to the
/// configuration, for a helper whose files live in `dir`. The root apt
/// channel is off: only the apt tests turn it on (`start_apt_helper`). `home` is always
/// `dir/home`, with the kernel and LISA directories private to their
/// accounts.
fn prepare_helper_with(
    accounts: &[String; 3],
    missing: &[&str],
    extra: impl FnOnce(&Path) -> (String, String),
) -> HelperFiles {
    // Not under /tmp: the factory profiles grant /tmp, which may not contain
    // the (Ring 0) library directory.
    let dir = PathBuf::from(format!("/var/tmp/andromeda-spawner-{}", std::process::id()));
    let run_dir = PathBuf::from(format!(
        "/run/andromeda-spawner-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&run_dir);
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let profiles = dir.join("lib/sandbox/profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    for (name, text) in FACTORY.iter().filter(|(n, _)| !missing.contains(n)) {
        let file = profiles.join(format!("{name}.toml"));
        std::fs::write(&file, text).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    // The state directories the selfcheck probes: the kernel's and LISA's,
    // private to their accounts as in the image. A missing one would not
    // be a refusal.
    let home = dir.join("home");
    for (sub, owner, mode) in [
        ("", None, 0o755),
        ("kernel", Some(&accounts[0]), 0o700),
        ("lisa", Some(&accounts[1]), 0o700),
    ] {
        let path = home.join(sub);
        std::fs::create_dir_all(&path).unwrap();
        if let Some(owner) = owner {
            let (uid, gid) = ids(owner);
            std::os::unix::fs::chown(&path, Some(uid), Some(gid)).unwrap();
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let socket = run_dir.join("spawner.sock");
    let config = dir.join("andromedad.toml");
    let (top, paths) = extra(&dir);
    std::fs::write(
        &config,
        format!(
            "schema = 1\n{top}[accounts]\nkernel = \"{}\"\nharness = \"{}\"\ntool = \"{}\"\n[spawner]\nallow_root_package_manager = false\nsocket = \"{}\"\ncgroup_base = \"/sys/fs/cgroup/andromeda-test-{}\"\nstate_dir = \"{}\"\n[paths]\nhome = \"{}\"\n{paths}lib_dir = \"{}\"\n",
            accounts[0],
            accounts[1],
            accounts[2],
            socket.display(),
            std::process::id(),
            dir.join("state").display(),
            home.display(),
            dir.join("lib").display()
        ),
    )
    .unwrap();
    for path in [&dir, &dir.join("lib"), &dir.join("lib/sandbox"), &profiles] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // The helper drops CAP_DAC_OVERRIDE, so it can only start the launcher
    // (itself) from a path root can traverse without it, as /usr/bin is in
    // the image. A CI checkout under a 0750 home directory is not.
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sandbox = bin.join("andromeda-sandbox");
    std::fs::copy(env!("CARGO_BIN_EXE_andromeda-sandbox"), &sandbox).unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).unwrap();
    HelperFiles {
        dir,
        run_dir,
        socket,
        config,
        sandbox,
    }
}

fn helper_command(files: &HelperFiles) -> Command {
    let mut command = Command::new(&files.sandbox);
    command
        .args(["spawner", "--config"])
        .arg(&files.config)
        .env_clear()
        .stdin(Stdio::null());
    command
}

fn launch_helper(files: HelperFiles) -> Helper {
    let child = helper_command(&files).spawn().unwrap();
    let socket = files.socket.clone();
    let mut helper = Helper {
        child,
        files,
        socket,
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::fs::symlink_metadata(&helper.socket).is_ok_and(|m| m.file_type().is_socket()) {
        assert!(
            helper.child.try_wait().unwrap().is_none(),
            "helper exited during startup"
        );
        assert!(Instant::now() < deadline, "helper did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    helper
}

/// The helper must refuse to start: returns its stderr.
fn helper_fails(files: &HelperFiles) -> String {
    let mut child = helper_command(files)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the helper started although it should have refused");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Root is not the kernel account: the helper closes without a byte.
fn assert_root_is_refused(socket: &Path) {
    assert_eq!(refused_bytes(socket), 0);
}

/// Connect, say hello and count what comes back before the helper closes.
fn refused_bytes(socket: &Path) -> usize {
    let mut stream = StdUnixStream::connect(socket).unwrap();
    let hello = br#"{"type":"hello","protocol":1,"client":"x","role":"control"}"#;
    let mut frame = u32::try_from(hello.len() + 1)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    frame.push(1);
    frame.extend_from_slice(hello);
    let _ = stream.write_all(&frame);
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    buf.len()
}

/// Restores the private directory's mode even when an assertion fails.
struct ModeGuard(PathBuf, u32);

impl Drop for ModeGuard {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
    }
}

/// Startup step 1 refuses a configuration others can write, step 5 a
/// private directory with the wrong mode; step 8 replaces a symlink at the
/// socket path without following it.
#[test]
fn startup_refuses_unsafe_inputs() {
    if std::env::var_os(CLIENT_ENV).is_some() || !root() {
        return;
    }
    let Some(accounts) = accounts() else {
        return;
    };
    let files = prepare_helper(&accounts);
    std::fs::set_permissions(&files.config, std::fs::Permissions::from_mode(0o664)).unwrap();
    let err = helper_fails(&files);
    assert!(err.contains("must be owned by root"), "{err}");
    files.remove();

    let private = andromeda_core::Paths::for_layout(&andromeda_core::install_layout().unwrap())
        .unwrap()
        .spawner_private_dir()
        .unwrap()
        .to_owned();
    std::fs::create_dir_all(&private).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o755)).unwrap();
    let restore = ModeGuard(private, 0o700);
    let files = prepare_helper(&accounts);
    let err = helper_fails(&files);
    assert!(err.contains("mode 0700"), "{err}");
    files.remove();
    drop(restore);

    let files = prepare_helper(&accounts);
    let canary = files.dir.join("canary");
    std::fs::write(&canary, "x").unwrap();
    std::os::unix::fs::symlink(&canary, &files.socket).unwrap();
    let helper = launch_helper(files);
    let meta = std::fs::metadata(&canary).unwrap();
    assert_eq!(
        (
            meta.uid(),
            std::fs::read_to_string(&canary).unwrap().as_str()
        ),
        (0, "x")
    );
    drop(helper);
}

/// Leave a stray process of the tool account behind, as a previous helper
/// might, and start the helper: the startup sweep (step 4) must kill it.
fn start_helper_after_stray(accounts: &[String; 3]) -> Helper {
    let (uid, gid) = ids(&accounts[2]);
    let mut stray = Command::new("sleep")
        .arg("30")
        .uid(uid)
        .gid(gid)
        .env_clear()
        .spawn()
        .unwrap();
    let helper = start_helper(accounts);
    let swept = stray.try_wait().unwrap().is_some();
    let _ = stray.kill();
    let _ = stray.wait();
    assert!(swept, "the startup sweep left a tool process alive");
    helper
}

#[test]
fn helper_serves_only_the_kernel_account_and_runs_processes() {
    if std::env::var_os(CLIENT_ENV).is_some() {
        return;
    }
    if !rustix::process::geteuid().is_root() {
        eprintln!("skipped: spawner tests need root");
        return;
    }
    let Some(accounts) = accounts() else {
        eprintln!("skipped: set ANDROMEDA_TEST_ACCOUNTS or run under sudo");
        return;
    };
    let helper = start_helper_after_stray(&accounts);

    // The socket is 0600 and owned by the kernel account.
    let meta = std::fs::metadata(&helper.socket).unwrap();
    assert_eq!(
        (meta.uid(), meta.mode() & 0o777),
        (ids(&accounts[0]).0, 0o600)
    );

    assert_root_is_refused(&helper.socket);
    // Nor is any other account, even with the socket's mode loosened.
    std::fs::set_permissions(&helper.socket, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(
        run_client(&helper, &accounts, 2, "refused"),
        json!({"bytes": 0})
    );
    std::fs::set_permissions(&helper.socket, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Everything else runs as the kernel account.
    let result = run_client(&helper, &accounts, 0, "all");
    assert_robustness(&result);
    let tool_uid = ids(&accounts[2]).0;

    assert_eq!(result["hello"]["accounts"]["tool"]["uid"], tool_uid);
    assert_eq!(
        result["hello"]["caps"]["effective"],
        json!(["kill", "setgid", "setuid"])
    );
    let abi = andromeda_executor::launcher::landlock::probe_abi();
    assert!(
        abi.is_some() || std::env::var_os("ANDROMEDA_REQUIRE_LANDLOCK").is_none_or(|v| v != "1"),
        "ANDROMEDA_REQUIRE_LANDLOCK=1 but this kernel has no Landlock"
    );
    assert_eq!(result["hello"]["landlock_abi"], json!(abi));
    assert_eq!(result["echo"]["stdout"], format!("out\n{tool_uid}\n"));
    assert_eq!(result["echo"]["stderr"], "err\n");
    assert_eq!(result["echo"]["exit_code"], 3);
    assert_eq!(result["echo"]["started_uid"], tool_uid);
    assert_eq!(
        result["echo"]["order"],
        json!(["spawned", "started", "output", "exit"])
    );
    assert_eq!(
        result["rejected"],
        json!([
            ["profile_unknown", "H5"],
            ["profile_mismatch", "H5"],
            ["limit_exceeded", "H9"],
            ["invalid_request", "H11"],
            ["account_forbidden", "H3"],
            ["account_forbidden", "H3"],
            ["spawn_id_in_use", "H2"]
        ])
    );
    // Nor can the control connection kill, freeze or thaw it.
    assert_eq!(
        result["kernel_control"],
        json!([
            ["account_forbidden", "H3"],
            ["account_forbidden", "H3"],
            ["account_forbidden", "H3"]
        ])
    );
    assert_eq!(
        result["signal"],
        json!({"exit_code": null, "signal": "TERM"})
    );
    assert_eq!(
        result["leftovers"],
        json!({"exit_code": 0, "leftovers_killed": 1, "stdout": "bg\n"})
    );
    assert_eq!(
        result["stdin"],
        json!({"exit_code": 0, "stdout": "hello\n"})
    );
    assert_eq!(
        result["disconnect"],
        json!({"listed_after": false, "alive_after": false})
    );
    assert_eq!(
        result["detach"],
        json!({"listed": {"attached": false, "state": "running"}, "attach": "running", "stdout": "late\n", "exit_code": 0})
    );
    assert_eq!(
        result["missing"],
        json!({"step": "resolve", "exit_code": 127})
    );
    assert_sandbox_results(&result);
    assert_eq!(result["after"], json!([]));
}

/// T06-18: a spawn with a terminal, end to end through the helper.
/// - The target's 0, 1 and 2 are one `/dev/pts` terminal that is its
///   session's controlling terminal, nothing else is open, and the slave
///   is root's with mode `0600` whatever the devpts mount's `mode=`.
/// - `resize` reaches it as `SIGWINCH` with the new size, keyboard input
///   arrives as typed, and the exit code comes back.
/// - The target reopens its terminal through `/dev/tty` (under its
///   profile's Landlock domain) and writes and reads through it; by its
///   `/dev/pts/N` name it cannot (`EACCES`), the known cost.
/// - The policy refuses `TIOCSETD`, `TIOCSTI` and `TIOCLINUX` on it.
/// - A concurrent tool execution, as an agent's runs next to an
///   operator's (both `agent`), under the workspace profile's Landlock
///   domain, which grants `/dev/pts`: it opens a terminal of its own by
///   name, so Landlock lets it, and gets `EACCES` on the operator-style
///   terminal and on LISA's for reading, writing and both: DAC refuses it
///   (#202 review).
/// - Closing the client hangs the terminal up: the session leader gets
///   `SIGHUP` (its trap writes a marker), and nothing of the spawn is left.
///   So does `hangup`, after which the exit arrives on the connection.
/// - The wire refuses pipe frames on a terminal connection, `pty` frames,
///   `resize` and `hangup` on a pipe one, and a detached terminal (H11).
/// - Every thread of the helper stays root on all four ID slots.
#[test]
fn terminals_belong_to_their_spawn_and_hang_up_with_it() {
    if std::env::var_os(CLIENT_ENV).is_some() {
        return;
    }
    if !root() {
        eprintln!("skipped: spawner tests need root");
        return;
    }
    let Some(accounts) = accounts() else {
        return;
    };
    let helper = start_helper(&accounts);
    let result = run_client(&helper, &accounts, 0, "pty");
    let landlock = result["landlock"] == true;
    if expected().is_some_and(|e| e.landlock) {
        assert!(landlock, "Landlock is expected here: {result}");
    }

    let facts = &result["facts"];
    assert_eq!(facts["isatty"], json!([true, true, true]), "{result}");
    assert!(
        facts["tty"].as_str().unwrap().starts_with("/dev/pts/"),
        "{result}"
    );
    assert_eq!(facts["same"], true);
    assert_eq!(facts["sid_is_pid"], true);
    assert_eq!(facts["foreground"], true);
    assert_eq!(facts["fds"], json!([0, 1, 2]));
    // Root's and 0600, never the target's: devpts here is `mode=620`.
    assert_eq!(facts["owner"], json!([0, "0o600"]), "{result}");
    assert_eq!(facts["by_name"], "EACCES", "{result}");
    assert_eq!(facts["size"], json!([24, 80]));
    if result["seccomp"] == true {
        for name in ["tiocsetd", "tiocsti", "tioclinux"] {
            assert_eq!(facts[name], "EPERM", "{name}: {result}");
        }
    }
    assert_eq!(
        result["after"],
        json!({"line": "go", "winch": true, "size": [50, 132], "tty_line": "through-tty"}),
        "{result}"
    );
    assert!(result["via_tty"] == true, "{result}");
    assert_eq!(result["exit_code"], 4, "{result}");

    // The concurrent tool execution: Landlock grants /dev/pts (its own
    // terminal opens by name under the same domain), DAC refuses the
    // others' for reading, writing and both.
    let probe = &result["probe"];
    assert_eq!(probe["landlock"], json!(landlock), "{result}");
    assert_eq!(probe["result"]["own"], "ok", "{result}");
    for victim in ["operator", "lisa"] {
        assert_eq!(
            probe["result"][victim],
            json!({"r": "EACCES", "w": "EACCES", "rw": "EACCES", "owner": [0, "0o600"]}),
            "{victim}: {result}"
        );
    }
    assert_eq!(result["lisa"], json!([0, "0o600"]), "{result}");

    // The hangup reached the session leader before the kill.
    let hangup = &result["hangup"];
    let marker = PathBuf::from(format!(
        "/tmp/andromeda-pty-hup-{}",
        hangup["pid"].as_u64().unwrap()
    ));
    let trapped = std::fs::read_to_string(&marker);
    let _ = std::fs::remove_file(&marker);
    assert_eq!(trapped.ok().as_deref(), Some("hup\n"), "{result}");
    assert_eq!(
        hangup["gone"],
        json!({"listed": false, "alive": false, "cgroup": false}),
        "{result}"
    );

    // `hangup` keeps the connection: the trap ran, the exit came back.
    let message = &result["hangup_message"];
    let marker = PathBuf::from(format!(
        "/tmp/andromeda-pty-hangup-{}",
        message["pid"].as_u64().unwrap()
    ));
    let trapped = std::fs::read_to_string(&marker);
    let _ = std::fs::remove_file(&marker);
    assert_eq!(trapped.ok().as_deref(), Some("hup\n"), "{result}");
    assert_eq!(
        message["exit"],
        json!({"code": 3, "signal": null}),
        "{result}"
    );

    assert_eq!(
        result["wire"],
        json!({"stdin_on_pty": "bad_frame:H1", "pty_on_pipe": "bad_frame:H1",
               "resize_on_pipe": "invalid_request:H1", "hangup_on_pipe": "invalid_request:H1",
               "detached_pty": "invalid_request:H11"}),
        "{result}"
    );

    // Every thread of the helper is still root on all four UID and GID
    // slots: the terminal is opened without changing any credentials.
    let tasks = format!("/proc/{}/task", helper.child.id());
    for task in std::fs::read_dir(&tasks).unwrap() {
        let status = std::fs::read_to_string(task.unwrap().path().join("status")).unwrap();
        for slot in ["Uid:", "Gid:"] {
            let line = status.lines().find(|l| l.starts_with(slot)).unwrap();
            assert!(
                line[slot.len()..].split_whitespace().all(|id| id == "0"),
                "a helper thread holds {line}"
            );
        }
    }
    summary(&format!(
        "terminals: root 0600, /dev/tty reopens, a concurrent tool run gets EACCES (landlock {landlock}), SIGHUP on hangup, wire modes enforced"
    ));
}

/// Read terminal output into `shown` until a complete line starts with
/// `prefix`; returns the rest of that line, without the line discipline's
/// "\r".
async fn until_line(conn: &mut ProcessConnection, shown: &mut String, prefix: &str) -> String {
    loop {
        let complete = shown.rsplit_once('\n').map_or("", |(lines, _)| lines);
        if let Some(line) = complete
            .split('\n')
            .map(|l| l.trim_end_matches('\r'))
            .find(|l| l.starts_with(prefix))
        {
            return line[prefix.len()..].to_owned();
        }
        match next(conn).await {
            ProcessEvent::Pty(bytes) => shown.push_str(&String::from_utf8_lossy(&bytes)),
            ProcessEvent::Spawned(_) | ProcessEvent::Started(_) | ProcessEvent::PtyWritten(_) => {}
            other => panic!("waiting for {prefix:?} in {shown:?}: {other:?}"),
        }
    }
}

/// Send keyboard input and wait for its `pty_written`, as `andromedad`
/// does (one frame unanswered at a time).
async fn type_in(conn: &mut ProcessConnection, shown: &mut String, bytes: &[u8]) {
    conn.control
        .send(ProcessControl::Pty(bytes.to_vec()))
        .await
        .unwrap();
    loop {
        match next(conn).await {
            ProcessEvent::PtyWritten(n) => {
                assert_eq!(n as usize, bytes.len());
                return;
            }
            ProcessEvent::Pty(out) => shown.push_str(&String::from_utf8_lossy(&out)),
            other => panic!("waiting for pty_written: {other:?}"),
        }
    }
}

/// Opens the terminals named in its arguments (`label=path`) by name for
/// reading, writing and both, after opening a terminal of its own by name:
/// what a concurrent tool execution could do to someone else's.
const PTY_PROBE: &str = r#"
import errno, json, os, sys
def attempt(path, flags):
    try:
        os.close(os.open(path, flags | os.O_NOCTTY))
        return "ok"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
master, slave = os.openpty()
result = {"own": attempt(os.ttyname(slave), os.O_RDWR)}
for arg in sys.argv[1:]:
    label, path = arg.split("=", 1)
    try:
        st = os.stat(path)
        owner = [st.st_uid, oct(st.st_mode & 0o7777)]
    except OSError as e:
        owner = errno.errorcode.get(e.errno, str(e.errno))
    result[label] = {"r": attempt(path, os.O_RDONLY), "w": attempt(path, os.O_WRONLY),
                     "rw": attempt(path, os.O_RDWR), "owner": owner}
print("PROBE " + json.dumps(result), flush=True)
"#;

/// The client side of `terminals_belong_to_their_spawn_and_hang_up_with_it`.
#[allow(clippy::too_many_lines)]
async fn pty_scenario(socket: &Path) -> Value {
    let client = SpawnerClient::connect(socket, "test/pty").await.unwrap();
    let caps = client.hello().capabilities.clone().unwrap();
    let require = Requirements {
        landlock: caps.landlock.fs,
        seccomp: caps.seccomp.available,
        cgroup: caps.cgroup.delegated,
    };
    let size = PtySize::new(24, 80).unwrap();
    let terminal = |profile: &str, program: &str, args: &[&str]| {
        let mut r = request(profile, program, args);
        r.stdio = StdioPlan::pty(size);
        r.require = require;
        r
    };

    // LISA's terminal, waiting: the harness account's is root's as well.
    let mut lisa = terminal(
        "service-lisa",
        "python3",
        &[
            "-c",
            "import os, time\nn = os.ttyname(0)\nst = os.stat(n)\nprint('TTY %s %d %s' % (n, st.st_uid, oct(st.st_mode & 0o7777)), flush=True)\ntime.sleep(30)",
        ],
    );
    lisa.account = Account::Harness;
    let mut lisa_conn = client.spawn(lisa).await.unwrap();
    let mut lisa_shown = String::new();
    let line = until_line(&mut lisa_conn, &mut lisa_shown, "TTY ").await;
    let parts: Vec<&str> = line.split(' ').collect();
    let lisa_tty = parts[0].to_owned();
    let lisa_owner = json!([parts[1].parse::<u32>().unwrap(), parts[2]]);

    // The operator-style terminal: the tool account, the workspace
    // profile. Its view first.
    let mut conn = client
        .spawn(terminal("workspace", "python3", &["-c", PTY_TARGET]))
        .await
        .unwrap();
    let mut shown = String::new();
    let facts: Value =
        serde_json::from_str(&until_line(&mut conn, &mut shown, "FACTS ").await).unwrap();
    until_line(&mut conn, &mut shown, "ready").await;

    // A concurrent tool execution under the same profile and Landlock
    // domain tries both terminals while they are in use.
    let operator_tty = facts["tty"].as_str().unwrap().to_owned();
    let mut probe = request(
        "workspace",
        "python3",
        &[
            "-c",
            PTY_PROBE,
            &format!("operator={operator_tty}"),
            &format!("lisa={lisa_tty}"),
        ],
    );
    probe.require = require;
    let mut probe_conn = client.spawn(probe).await.unwrap();
    let mut probe_landlock = None;
    let mut probe_out = String::new();
    let probe_exit = loop {
        match next(&mut probe_conn).await {
            ProcessEvent::Started(s) => {
                probe_landlock = Some(s.applied.landlock.status != LandlockStatus::NotEnforced);
            }
            ProcessEvent::Stdout(b) | ProcessEvent::Stderr(b) => {
                probe_out.push_str(&String::from_utf8_lossy(&b));
            }
            ProcessEvent::Exit(exit) => break json!(exit.exit_code),
            ProcessEvent::Spawned(_) => {}
            other => break json!(format!("{other:?}")),
        }
    };
    let probe_result: Value = probe_out
        .lines()
        .find_map(|l| l.strip_prefix("PROBE "))
        .map_or_else(
            || json!(format!("no result: {probe_out:?}, exit {probe_exit}")),
            |l| serde_json::from_str(l).unwrap(),
        );
    drop(lisa_conn);

    // A resize, a line of input, a line through /dev/tty, the exit code.
    conn.control
        .send(ProcessControl::Resize(PtySize::new(50, 132).unwrap()))
        .await
        .unwrap();
    type_in(&mut conn, &mut shown, b"go\n").await;
    let via_tty = until_line(&mut conn, &mut shown, "VIA-TTY ").await == "written";
    type_in(&mut conn, &mut shown, b"through-tty\n").await;
    let after: Value =
        serde_json::from_str(&until_line(&mut conn, &mut shown, "AFTER ").await).unwrap();
    let exit_code = loop {
        match next(&mut conn).await {
            ProcessEvent::Pty(_) | ProcessEvent::PtyWritten(_) => {}
            ProcessEvent::Exit(exit) => break json!(exit.exit_code),
            other => break json!(format!("{other:?}")),
        }
    };

    // Closing the client: SIGHUP first, then nothing is left.
    let mut conn = client
        .spawn(terminal(
            "workspace",
            "sh",
            &[
                "-c",
                "trap 'echo hup > /tmp/andromeda-pty-hup-$$; exit 0' HUP; echo ready; while :; do sleep 0.05; done",
            ],
        ))
        .await
        .unwrap();
    let mut shown = String::new();
    let (pid, cgroup) = loop {
        if let ProcessEvent::Spawned(s) = next(&mut conn).await {
            break (s.pid, s.cgroup);
        }
    };
    until_line(&mut conn, &mut shown, "ready").await;
    drop(conn);
    let gone = gone(&client, pid, cgroup).await;
    let hangup = json!({"pid": pid, "gone": gone});

    // `hangup` on a connection that stays: the same SIGHUP, then the exit
    // arrives on it (#204: the output budget is used up).
    let mut conn = client
        .spawn(terminal(
            "workspace",
            "sh",
            &[
                "-c",
                "trap 'echo hup > /tmp/andromeda-pty-hangup-$$; exit 3' HUP; echo ready; while :; do sleep 0.05; done",
            ],
        ))
        .await
        .unwrap();
    let mut shown = String::new();
    let pid = loop {
        if let ProcessEvent::Spawned(s) = next(&mut conn).await {
            break s.pid;
        }
    };
    until_line(&mut conn, &mut shown, "ready").await;
    conn.control.send(ProcessControl::Hangup).await.unwrap();
    let hangup_exit = loop {
        match next(&mut conn).await {
            ProcessEvent::Pty(_) => {}
            ProcessEvent::Exit(exit) => {
                break json!({"code": exit.exit_code, "signal": exit.signal});
            }
            other => break json!(format!("{other:?}")),
        }
    };
    let hangup_message = json!({"pid": pid, "exit": hangup_exit});

    // The wire: the first error of each exchange.
    let first_error = |seen: Vec<String>| {
        assert_eq!(seen.last().map(String::as_str), Some("closed"), "{seen:?}");
        seen.iter()
            .find_map(|s| s.strip_prefix("error:").map(str::to_owned))
            .unwrap_or_else(|| format!("no error in {seen:?}"))
    };
    let spawn_frame = |r: SpawnRequest| ClientMessage::Spawn(Box::new(r)).to_frame().unwrap();
    let hello = || hello_frame(PROTOCOL_VERSION, Role::Process);
    // Quiet targets: the raw reader speaks pipe frames only.
    let quiet_pty = || spawn_frame(terminal("workspace", "sleep", &["5"]));
    let quiet_pipe = || spawn_frame(request("workspace", "sleep", &["5"]));
    let resize = ClientMessage::Resize(size).to_frame().unwrap();
    let mut detached = terminal("desktop", "sleep", &["5"]);
    detached.kind = SpawnKind::Service;
    detached.on_disconnect = OnDisconnect::Detach;
    detached.label = "service:pty".into();
    let wire = json!({
        "stdin_on_pty": first_error(raw_exchange(socket, vec![hello(), quiet_pty(), Frame::Stdin(b"x".to_vec())]).await),
        "pty_on_pipe": first_error(raw_exchange(socket, vec![hello(), quiet_pipe(), Frame::Pty(b"x".to_vec())]).await),
        "resize_on_pipe": first_error(raw_exchange(socket, vec![hello(), quiet_pipe(), resize]).await),
        "hangup_on_pipe": first_error(raw_exchange(socket, vec![hello(), quiet_pipe(), ClientMessage::Hangup {}.to_frame().unwrap()]).await),
        "detached_pty": first_error(raw_exchange(socket, vec![hello(), spawn_frame(detached)]).await),
    });

    json!({"facts": facts, "after": after, "via_tty": via_tty, "exit_code": exit_code,
           "seccomp": require.seccomp, "landlock": require.landlock,
           "probe": {"landlock": probe_landlock, "result": probe_result},
           "lisa": lisa_owner, "hangup": hangup, "hangup_message": hangup_message, "wire": wire})
}

/// Whether the spawn `pid` is gone, waiting up to 5 seconds: not listed,
/// not alive, its cgroup removed.
async fn gone(client: &SpawnerClient, pid: u32, cgroup: Option<PathBuf>) -> Value {
    let mut listed = true;
    for _ in 0..200 {
        listed = client.list().await.unwrap().iter().any(|s| s.pid == pid);
        if !listed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    json!({"listed": listed,
           "alive": Path::new(&format!("/proc/{pid}")).exists(),
           "cgroup": cgroup.is_some_and(|dir| dir.exists())})
}

/// Where the helper's `[paths] home` is, for the `ExecService` client.
const HELPER_HOME_ENV: &str = "ANDROMEDA_TEST_HELPER_HOME";
/// The tool account's name, for the `ExecService` client.
const TOOL_NAME_ENV: &str = "ANDROMEDA_TEST_TOOL_NAME";

/// T06-18 (#204 review), end to end: `ExecService` over `HelperBackend`
/// over this helper. An operator's `tty: true` execution runs as the tool
/// account, as every operator execution does; while it waits for input, a
/// concurrent agent tool execution (an authorized harness call, workspace
/// profile, its Landlock domain in force where Landlock is) opens a new
/// terminal of its own by name, so Landlock lets it, and gets `EACCES` on
/// the operator's terminal for reading, writing and both. The operator's
/// input then arrives (`delivered: true` once written) and the execution
/// exits normally.
#[test]
fn an_operator_terminal_is_closed_to_concurrent_agent_runs() {
    if std::env::var_os(CLIENT_ENV).is_some() {
        return;
    }
    if !root() {
        eprintln!("skipped: spawner tests need root");
        return;
    }
    let Some(accounts) = accounts() else {
        return;
    };
    let helper = start_helper(&accounts);
    let home = helper.files.dir.join("home").display().to_string();
    let result = run_client_env(
        &helper,
        &accounts,
        0,
        "exec_pty",
        &[
            (HELPER_HOME_ENV, home),
            (TOOL_NAME_ENV, accounts[2].clone()),
        ],
    );
    assert!(
        result["tty"]
            .as_str()
            .unwrap_or("")
            .starts_with("/dev/pts/"),
        "{result}"
    );
    let landlock = result["probe_landlock"] == true;
    if expected().is_some_and(|e| e.landlock) {
        assert!(landlock, "Landlock is expected here: {result}");
    }
    assert_eq!(result["probe"]["own"], "ok", "{result}");
    assert_eq!(
        result["probe"]["operator"],
        json!({"r": "EACCES", "w": "EACCES", "rw": "EACCES", "owner": [0, "0o600"]}),
        "{result}"
    );
    // Nor through the operator process's descriptor: no mode opens it.
    let by_fd = &result["probe"]["operator_fd"];
    for mode in ["r", "w", "rw"] {
        assert!(
            matches!(by_fd[mode].as_str(), Some("EACCES" | "EPERM" | "ENOENT")),
            "{mode}: {result}"
        );
    }
    assert_eq!(result["probe_exit"], json!(["exited", 0]), "{result}");
    assert_eq!(
        result["input"],
        json!({"delivered": true, "state": "running"}),
        "{result}"
    );
    assert_eq!(result["operator_exit"], json!(["exited", 0]), "{result}");
    assert_eq!(result["got"], "bye", "{result}");
    summary(&format!(
        "exec service terminal: a concurrent agent run gets EACCES on the operator's (landlock {landlock})"
    ));
}

/// The operator's program: its PID and its terminal's name, then one line
/// of input.
const E2E_TARGET: &str = "import os, sys\nprint('PID ' + str(os.getpid()), flush=True)\nprint('TTY ' + os.ttyname(0), flush=True)\nprint('GOT ' + sys.stdin.readline().strip(), flush=True)";

#[derive(Default)]
struct E2eCalls {
    stored: std::sync::Mutex<
        std::collections::HashMap<
            (SessionId, CallId),
            andromeda_executor::store::AuthorizedExecute,
        >,
    >,
}

impl andromeda_executor::store::CallStore for E2eCalls {
    fn authorized_execute(
        &self,
        session: SessionId,
        call: CallId,
    ) -> BoxFut<
        '_,
        Result<andromeda_executor::store::CallLookup, andromeda_executor::store::StoreError>,
    > {
        use andromeda_executor::store::CallLookup;
        let found = self.stored.lock().unwrap().get(&(session, call)).cloned();
        Box::pin(async move {
            Ok(found.map_or(CallLookup::NotFound, |c| CallLookup::Found(Box::new(c))))
        })
    }
    fn consume_execute(
        &self,
        _: SessionId,
        _: CallId,
        _: SpawnId,
    ) -> BoxFut<'_, Result<bool, andromeda_executor::store::StoreError>> {
        Box::pin(async { Ok(true) })
    }
}

struct E2eAudit;

impl andromeda_executor::store::AuditSink for E2eAudit {
    fn append(
        &self,
        _: andromeda_executor::store::AuditEvent,
    ) -> BoxFut<'_, Result<u64, andromeda_executor::store::StoreError>> {
        Box::pin(async { Ok(1) })
    }
}

struct E2eContext {
    posture: Posture,
}

fn e2e_limits() -> andromeda_executor::store::PolicyLimits {
    andromeda_executor::store::PolicyLimits {
        wall_seconds: 3600,
        memory_bytes: 4 << 30,
        max_processes: 1024,
        output_bytes: 8 << 20,
    }
}

impl andromeda_executor::store::ExecContext for E2eContext {
    fn stopped(&self) -> bool {
        false
    }
    fn posture(&self) -> Posture {
        self.posture.clone()
    }
    fn posture_digest(&self) -> String {
        self.posture.digest().unwrap()
    }
    fn generation(&self) -> GenerationId {
        GenerationId::new(1).unwrap()
    }
    fn rules(&self) -> andromeda_executor::store::ExecRules {
        andromeda_executor::store::ExecRules {
            default_profile: ProfileName::new("workspace").unwrap(),
            max: e2e_limits(),
            ceiling: e2e_limits(),
            max_network: NetworkNeed::Full,
        }
    }
}

fn e2e_action(args: &[&str]) -> Action {
    Action::Execute {
        program: "python3".into(),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        cwd: "/tmp".into(),
        env: EnvPolicy::Minimal,
        network: NetworkNeed::None,
        write_roots: vec![],
        limits: e2e_exec_limits(),
    }
}

/// What T02 fills in for a tool execution: with a memory and a process
/// limit, the spawn gets its cgroup, as the helper's report predicts.
fn e2e_exec_limits() -> ExecLimits {
    ExecLimits {
        wall_seconds: 60,
        cpu_seconds: None,
        memory_bytes: Some(1 << 30),
        max_processes: Some(64),
        output_bytes: 1 << 20,
    }
}

/// The next `ExecService` event that is not a keepalive.
async fn exec_event(stream: &mut andromeda_executor::ExecStream) -> ExecEvent {
    loop {
        let event = tokio::time::timeout(Duration::from_secs(20), stream.events.recv())
            .await
            .expect("event timeout")
            .expect("the stream ended without an exit");
        if !matches!(event, ExecEvent::Keepalive { .. }) {
            return event;
        }
    }
}

fn exit_summary(exit: &andromeda_executor::api::ExitEvent) -> Value {
    match &exit.error {
        None => json!([serde_json::to_value(exit.reason).unwrap(), exit.exit_code]),
        Some(error) => json!([
            serde_json::to_value(exit.reason).unwrap(),
            exit.exit_code,
            error
        ]),
    }
}

/// The client side of `an_operator_terminal_is_closed_to_concurrent_agent_runs`.
#[allow(clippy::too_many_lines)]
async fn exec_pty_scenario(socket: &Path) -> Value {
    let home = PathBuf::from(std::env::var(HELPER_HOME_ENV).unwrap());
    let tool_uid: u32 = std::env::var("ANDROMEDA_TEST_TOOL_UID")
        .unwrap()
        .parse()
        .unwrap();
    let state = home.join("kernel/exec-e2e");
    std::fs::create_dir_all(&state).unwrap();
    // The tool account's home: a directory of its own, 0700 (release item
    // 57 refuses a group- or other-writable one, such as `/tmp`, as
    // `insecure_mode`). This side runs as the kernel account, which cannot
    // hand it to the tool account, so it stays the kernel account's and
    // `tool_uid` stays `None` (no owner check). The runs here never use
    // their HOME: python3 in `/tmp`, writing to its terminal.
    let tool_home = state.join("tool-home");
    std::fs::create_dir_all(&tool_home).unwrap();
    std::fs::set_permissions(&tool_home, std::fs::Permissions::from_mode(0o700)).unwrap();
    let paths = Paths::resolve(
        &InstallLayout::LinuxFhs,
        &PathsConfig {
            home: Some(home),
            ..PathsConfig::default()
        },
    )
    .unwrap();
    let profiles = ProfileSet::from_texts(
        FACTORY,
        &PathContext {
            paths: paths.clone(),
            tool_uid,
        },
    );
    let client = SpawnerClient::connect(socket, "test/exec-pty")
        .await
        .unwrap();
    let backend = Arc::new(HelperBackend::new(client).unwrap());
    let ctx = Arc::new(E2eContext {
        posture: Posture {
            kind: PostureKind::Disposable,
            boundary: MachineBoundary::Container,
            principal_separation: PrincipalSeparation::Full,
            egress_control: EgressControl::Enforced,
            sandbox_backend: "linux-landlock".into(),
            sandbox_features: std::collections::BTreeSet::default(),
            personal_mounts: vec![],
            cpu_limit_millis: None,
            memory_limit_bytes: None,
            degraded: vec![],
            determined_at: chrono::Utc::now(),
        },
    });
    let calls = Arc::new(E2eCalls::default());
    let config = ExecConfig {
        max_concurrent_exec: 8,
        max_concurrent_exec_per_session: 4,
        kill_grace: Duration::from_millis(500),
        keepalive: Duration::from_secs(15),
        authorization_ttl: chrono::Duration::seconds(300),
        spill_max_bytes: 1 << 20,
        spill_retention: Duration::from_secs(3600),
        spill_gid: None,
        client_stall: Duration::from_secs(120),
        spawn_timeout: Duration::from_secs(30),
        retention: Duration::from_secs(600),
        spill_dir: state.join("spill"),
        inflight_path: state.join("inflight.json"),
        control_socket: paths.control_socket(),
        tool_account: std::env::var(TOOL_NAME_ENV).unwrap(),
        tool_home,
        tool_uid: None,
        kernel_uid: rustix::process::geteuid().as_raw(),
        egress: None,
        tools: None,
        tool_run_homes: state.join("homes"),
    };
    let service = ExecService::open(
        backend,
        profiles,
        Arc::clone(&ctx) as Arc<dyn andromeda_executor::store::ExecContext>,
        Arc::clone(&calls) as Arc<dyn andromeda_executor::store::CallStore>,
        Arc::new(E2eAudit),
        config,
    )
    .await
    .unwrap();

    // The operator's terminal, waiting for a line.
    let request = |action: Action, call: Option<(SessionId, CallId)>, tty: bool| ExecRequest {
        session: call.map(|c| c.0),
        call: call.map(|c| c.1),
        action,
        profile: None,
        stdin: StdinMode::None,
        tty,
        tty_size: None,
    };
    let mut operator = service
        .start(
            ExecOrigin::Operator,
            request(e2e_action(&["-c", E2E_TARGET]), None, true),
        )
        .await
        .unwrap();
    let mut shown = String::new();
    let (tty, pid) = loop {
        match exec_event(&mut operator).await {
            ExecEvent::Pty(out) => shown.push_str(out.data.as_deref().unwrap_or_default()),
            ExecEvent::Exit(exit) => panic!("the operator's program ended: {exit:?} {shown:?}"),
            _ => {}
        }
        let complete = shown.rsplit_once("\r\n").map_or("", |(lines, _)| lines);
        let line = |prefix| complete.split("\r\n").find_map(|l| l.strip_prefix(prefix));
        if let (Some(tty), Some(pid)) = (line("TTY "), line("PID ")) {
            break (tty.to_owned(), pid.to_owned());
        }
    };

    // A concurrent agent tool execution, authorized as the harness's
    // calls are, tries it.
    // Its terminal by name, and through the operator process's own
    // descriptor (`/proc/<pid>/fd/0`, which the kernel checks as
    // ptrace access: refused to another account).
    let action = e2e_action(&[
        "-c",
        PTY_PROBE,
        &format!("operator={tty}"),
        &format!("operator_fd=/proc/{pid}/fd/0"),
    ]);
    let ids = (SessionId::default(), CallId::default());
    calls.stored.lock().unwrap().insert(
        ids,
        andromeda_executor::store::AuthorizedExecute {
            action: action.clone(),
            constraints: ExecConstraints {
                profile: "workspace".into(),
                limits: e2e_exec_limits(),
                network: NetworkNeed::None,
                write_roots: vec![],
            },
            decided_at: chrono::Utc::now(),
            envelope_valid: true,
            generation: GenerationId::new(1).unwrap(),
            posture_digest: ctx.posture.digest().unwrap(),
            consumed_by: None,
            granted_personal: vec![],
            egress_hosts: vec![],
        },
    );
    let mut probe = service
        .start(
            ExecOrigin::Authorized {
                session: ids.0,
                call: ids.1,
            },
            request(action, Some(ids), false),
        )
        .await
        .unwrap();
    let mut probe_out = String::new();
    let mut probe_landlock = false;
    let probe_exit = loop {
        match exec_event(&mut probe).await {
            ExecEvent::Started { attestation, .. } => {
                probe_landlock = attestation
                    .features
                    .iter()
                    .any(|f| matches!(f, SandboxFeature::Landlock { .. }));
            }
            ExecEvent::Stdout(out) | ExecEvent::Stderr(out) => {
                probe_out.push_str(out.data.as_deref().unwrap_or_default());
            }
            ExecEvent::Exit(exit) => break exit_summary(&exit),
            _ => {}
        }
    };
    let probe_result: Value = probe_out
        .lines()
        .find_map(|l| l.strip_prefix("PROBE "))
        .map_or_else(
            || json!(format!("no result: {probe_out:?}")),
            |l| serde_json::from_str(l).unwrap(),
        );

    // The operator's line, answered once written; then the exit.
    let answer = service
        .input(operator.id, Principal::Operator, b"bye\n".to_vec())
        .await
        .unwrap();
    let operator_exit = loop {
        match exec_event(&mut operator).await {
            ExecEvent::Pty(out) => shown.push_str(out.data.as_deref().unwrap_or_default()),
            ExecEvent::Exit(exit) => break exit_summary(&exit),
            _ => {}
        }
    };
    let got = shown
        .split("\r\n")
        .find_map(|l| l.strip_prefix("GOT "))
        .unwrap_or_default()
        .to_owned();
    json!({"tty": tty, "probe": probe_result, "probe_landlock": probe_landlock,
           "probe_exit": probe_exit, "operator_exit": operator_exit,
           "input": {"delivered": answer.delivered, "state": answer.state},
           "got": got})
}

/// The target of the terminal scenario: what it sees, then a resize, a
/// line of input, and a line written and read through `/dev/tty`. It
/// exits 4.
const PTY_TARGET: &str = r#"
import ctypes, errno, fcntl, json, os, signal, struct, sys, termios
libc = ctypes.CDLL(None, use_errno=True)
def res(r):
    return "ok" if r >= 0 else errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))
def size():
    return list(struct.unpack("hh", fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 4)))
def target(fd):
    try:
        return os.readlink("/proc/self/fd/" + fd)
    except OSError:
        return None
winch = []
signal.signal(signal.SIGWINCH, lambda *_: winch.append(1))
st = os.fstat(0)
facts = {
    "isatty": [os.isatty(fd) for fd in (0, 1, 2)],
    "tty": os.ttyname(0),
    "same": all(os.ttyname(fd) == os.ttyname(0) for fd in (1, 2)),
    "sid_is_pid": libc.tcgetsid(0) == os.getpid(),
    "foreground": os.tcgetpgrp(0) == os.getpgrp(),
    "owner": [st.st_uid, oct(st.st_mode & 0o7777)],
    "size": size(),
}
try:
    os.close(os.open(os.ttyname(0), os.O_RDWR | os.O_NOCTTY))
    facts["by_name"] = "ok"
except OSError as e:
    facts["by_name"] = errno.errorcode.get(e.errno, str(e.errno))
fds = []
for fd in os.listdir("/proc/self/fd"):
    t = target(fd)
    if t is not None and not t.startswith("/proc/"):
        fds.append(int(fd))
facts["fds"] = sorted(fds)
# Without echo, so that a character TIOCSTI might inject shows nowhere.
attrs = termios.tcgetattr(0)
quiet = list(attrs)
quiet[3] &= ~termios.ECHO
termios.tcsetattr(0, termios.TCSANOW, quiet)
ctypes.set_errno(0)
facts["tiocsti"] = res(libc.ioctl(0, 0x5412, ctypes.c_char_p(b"\0")))
sub = ctypes.c_char(b"\x0b")
ctypes.set_errno(0)
facts["tioclinux"] = res(libc.ioctl(0, 0x541C, ctypes.byref(sub)))
n_tty = ctypes.c_int(0)
ctypes.set_errno(0)
facts["tiocsetd"] = res(libc.ioctl(0, 0x5423, ctypes.byref(n_tty)))
termios.tcflush(0, termios.TCIFLUSH)
termios.tcsetattr(0, termios.TCSANOW, attrs)
print("FACTS " + json.dumps(facts), flush=True)
print("ready", flush=True)
line = sys.stdin.readline()
# The controlling terminal by its other name: /dev/tty is checked, the
# root-owned slave behind it is not.
tty = os.open("/dev/tty", os.O_RDWR)
os.write(tty, b"VIA-TTY written\n")
got = b""
while not got.endswith(b"\n"):
    got += os.read(tty, 100)
os.close(tty)
print("AFTER " + json.dumps({"line": line.strip(), "winch": bool(winch), "size": size(),
                             "tty_line": got.decode().strip()}), flush=True)
sys.exit(4)
"#;

/// T06-18, #202 review: keyboard input is never dropped. Through the helper:
/// - A target that does not read: each frame is answered with
///   `pty_written` only once written in full, so after the terminal's
///   buffers fill the next frame stays unanswered while the target runs,
///   and a signal still gets through behind it.
/// - A client past the window of unanswered frames: the helper refuses it
///   (`invalid_request`, H1) and hangs the terminal up instead of dropping
///   a frame; nothing of the spawn is left.
/// - A target that reads late: a paste of several frames, sent at the full
///   window, arrives complete and in order.
#[test]
fn terminal_input_waits_and_is_never_dropped() {
    if std::env::var_os(CLIENT_ENV).is_some() {
        return;
    }
    if !root() {
        eprintln!("skipped: spawner tests need root");
        return;
    }
    let Some(accounts) = accounts() else {
        return;
    };
    let helper = start_helper(&accounts);
    let result = run_client(&helper, &accounts, 0, "pty_input");

    let stall = &result["stall"];
    let acked = stall["acked"].as_u64().unwrap();
    // The terminal takes a few KiB, then the next frame waits.
    assert!((1..u64::from(STALL_FRAMES)).contains(&acked), "{result}");
    assert_eq!(stall["running_while_stalled"], true, "{result}");
    assert_eq!(stall["exit"], json!({"signal": "TERM"}), "{result}");

    let overflow = &result["overflow"];
    assert_eq!(overflow["rejected"], "invalid_request:H1", "{result}");
    assert!(
        overflow["message"]
            .as_str()
            .unwrap()
            .contains("not answered by pty_written"),
        "{result}"
    );
    assert_eq!(
        overflow["gone"],
        json!({"listed": false, "alive": false, "cgroup": false}),
        "{result}"
    );

    let paste = &result["paste"];
    assert_eq!(paste["got"], paste["sent"], "{result}");
    assert_eq!(paste["same"], true, "{result}");
    summary(&format!(
        "terminal input: waits after {acked} KiB, past the window refused and hung up, {} bytes pasted intact",
        paste["sent"]
    ));
}

/// Frames of this size go to a target that does not read, at most this
/// many: far more than any terminal buffers.
const STALL_FRAME: usize = 1024;
const STALL_FRAMES: u32 = 1024;

/// A terminal target that never reads: raw mode, then sleep.
const PTY_DEAF: &str =
    "import sys, time, tty\ntty.setraw(0)\nprint('ready', flush=True)\ntime.sleep(60)";

/// A terminal target that reads late: raw mode, a second's sleep while the
/// input piles up, then exactly `argv[1]` bytes; it prints their length
/// and SHA-256.
const PTY_LATE: &str = r#"
import hashlib, os, sys, time, tty
tty.setraw(0)
print("ready", flush=True)
time.sleep(1)
want, got = int(sys.argv[1]), b""
while len(got) < want:
    chunk = os.read(0, 65536)
    if not chunk:
        break
    got += chunk
print("GOT %d %s" % (len(got), hashlib.sha256(got).hexdigest()), flush=True)
"#;

/// The client side of `terminal_input_waits_and_is_never_dropped`.
#[allow(clippy::too_many_lines)]
async fn pty_input_scenario(socket: &Path) -> Value {
    use sha2::{Digest, Sha256};
    let client = SpawnerClient::connect(socket, "test/pty-input")
        .await
        .unwrap();
    let caps = client.hello().capabilities.clone().unwrap();
    let require = Requirements {
        landlock: caps.landlock.fs,
        seccomp: caps.seccomp.available,
        cgroup: caps.cgroup.delegated,
    };
    let terminal = |program: &str, args: &[&str]| {
        let mut r = request("workspace", program, args);
        r.stdio = StdioPlan::pty(PtySize::new(24, 80).unwrap());
        r.require = require;
        r
    };
    let frame = |fill: u8| vec![fill; MAX_DATA_PAYLOAD];

    // A target that does not read: one frame at a time, as andromedad
    // sends them, until one stays unanswered. Small frames, to see how many
    // the terminal takes before it is full (a few KiB).
    let mut conn = client
        .spawn(terminal("python3", &["-c", PTY_DEAF]))
        .await
        .unwrap();
    let mut shown = String::new();
    let pid = loop {
        if let ProcessEvent::Spawned(s) = next(&mut conn).await {
            break s.pid;
        }
    };
    until_line(&mut conn, &mut shown, "ready").await;
    let mut acked = 0_u32;
    let stalled = loop {
        if acked == STALL_FRAMES {
            break false;
        }
        conn.control
            .send(ProcessControl::Pty(vec![b'a'; STALL_FRAME]))
            .await
            .unwrap();
        let answered = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match conn.events.recv().await {
                    Some(ProcessEvent::PtyWritten(n)) => return Some(n),
                    Some(ProcessEvent::Pty(_)) => {}
                    other => panic!("waiting for pty_written: {other:?}"),
                }
            }
        })
        .await;
        match answered {
            Ok(Some(n)) => {
                assert_eq!(n as usize, STALL_FRAME);
                acked += 1;
            }
            Ok(None) => unreachable!(),
            Err(_) => break true,
        }
    };
    let running = stalled && client.list().await.unwrap().iter().any(|s| s.pid == pid);
    conn.control
        .send(ProcessControl::Signal(Signal::Term, SignalTarget::Group))
        .await
        .unwrap();
    let exit = loop {
        match next(&mut conn).await {
            ProcessEvent::Exit(exit) => break json!({"signal": exit.signal}),
            ProcessEvent::Pty(_) | ProcessEvent::PtyWritten(_) => {}
            other => break json!(format!("{other:?}")),
        }
    };
    let stall = json!({"acked": acked, "running_while_stalled": running, "exit": exit});

    // Past the window: eight frames without waiting for any answer.
    let mut conn = client
        .spawn(terminal("python3", &["-c", PTY_DEAF]))
        .await
        .unwrap();
    let mut shown = String::new();
    let (pid, cgroup) = loop {
        if let ProcessEvent::Spawned(s) = next(&mut conn).await {
            break (s.pid, s.cgroup);
        }
    };
    until_line(&mut conn, &mut shown, "ready").await;
    for fill in b'a'..b'i' {
        if conn
            .control
            .send(ProcessControl::Pty(frame(fill)))
            .await
            .is_err()
        {
            break;
        }
    }
    let (rejected, message) = loop {
        match tokio::time::timeout(Duration::from_secs(20), conn.events.recv())
            .await
            .expect("event timeout")
        {
            Some(ProcessEvent::Rejected(e)) => {
                break (
                    format!("{}:{}", e.code.as_str(), e.rule.unwrap_or_default()),
                    e.message,
                );
            }
            Some(ProcessEvent::Pty(_) | ProcessEvent::PtyWritten(_)) => {}
            other => break (format!("{other:?}"), String::new()),
        }
    };
    let gone = gone(&client, pid, cgroup).await;
    let overflow = json!({"rejected": rejected, "message": message, "gone": gone});

    // A target that reads late: six full frames at the full window.
    let frames: Vec<Vec<u8>> = (0..6_u8)
        .map(|i| {
            (0..MAX_DATA_PAYLOAD)
                .map(|j| b"abcdefghijklmnopqrstuvwxyz0123456789"[(j * 7 + usize::from(i)) % 36])
                .collect()
        })
        .collect();
    let sent: Vec<u8> = frames.concat();
    let want = sent.len().to_string();
    let mut conn = client
        .spawn(terminal("python3", &["-c", PTY_LATE, &want]))
        .await
        .unwrap();
    let mut shown = String::new();
    until_line(&mut conn, &mut shown, "ready").await;
    let mut queue = frames.into_iter();
    let mut unanswered = 0;
    let got = loop {
        while unanswered < PTY_INPUT_WINDOW {
            let Some(frame) = queue.next() else { break };
            conn.control.send(ProcessControl::Pty(frame)).await.unwrap();
            unanswered += 1;
        }
        match next(&mut conn).await {
            ProcessEvent::PtyWritten(_) => unanswered -= 1,
            ProcessEvent::Pty(bytes) => {
                shown.push_str(&String::from_utf8_lossy(&bytes));
                let complete = shown.rsplit_once('\n').map_or("", |(lines, _)| lines);
                if let Some(line) = complete
                    .split('\n')
                    .find_map(|l| l.trim_end_matches('\r').strip_prefix("GOT "))
                {
                    break line.to_owned();
                }
            }
            other => break format!("{other:?}"),
        }
    };
    let expected = format!(
        "{} {}",
        sent.len(),
        andromeda_core::encoding::hex::encode(&Sha256::digest(&sent))
    );
    let paste = json!({"sent": sent.len(),
                       "got": got.split(' ').next().and_then(|n| n.parse::<usize>().ok()),
                       "same": got.starts_with(&expected)});
    drop(conn);

    json!({"stall": stall, "overflow": overflow, "paste": paste})
}

/// The #146 re-review: a selfcheck that cannot join its cgroup withdraws
/// the delegation and nothing else. After startup the base's
/// `cgroup.procs` is made read-only; the launcher, without
/// `CAP_DAC_OVERRIDE`, can no longer move into a spawn's cgroup.
#[test]
fn a_failed_cgroup_join_withdraws_only_the_delegation() {
    if std::env::var_os(CLIENT_ENV).is_some() || !rustix::process::geteuid().is_root() {
        return;
    }
    let Some(accounts) = accounts() else {
        return;
    };
    let helper = start_helper(&accounts);
    let caps = run_client(&helper, &accounts, 0, "caps");
    if caps["cgroup"]["delegated"] != json!(true) {
        assert!(
            std::env::var_os("ANDROMEDA_REQUIRE_CGROUP").is_none_or(|v| v != "1"),
            "ANDROMEDA_REQUIRE_CGROUP=1 but the helper reports cgroups not delegated"
        );
        eprintln!("skipped: cgroups are not delegated here");
        return;
    }
    let procs = PathBuf::from(format!(
        "/sys/fs/cgroup/andromeda-test-{}/cgroup.procs",
        std::process::id()
    ));
    std::fs::set_permissions(&procs, std::fs::Permissions::from_mode(0o444)).unwrap();
    let refreshed = run_client(&helper, &accounts, 0, "refresh");
    std::fs::set_permissions(&procs, std::fs::Permissions::from_mode(0o644)).unwrap();
    for who in ["tool", "harness"] {
        assert_eq!(
            refreshed["selftest"][who]["failed"],
            json!(["cgroup"]),
            "{who}: {}",
            refreshed["selftest"]
        );
    }
    assert_eq!(refreshed["cgroup"]["delegated"], json!(false));
    assert_eq!(
        json!([
            refreshed["uid_separation"],
            refreshed["landlock"]["fs"],
            refreshed["seccomp"]["available"]
        ]),
        json!([
            caps["uid_separation"],
            caps["landlock"]["fs"],
            caps["seccomp"]["available"]
        ]),
        "{refreshed}"
    );
}

/// Every launcher is the helper's own binary through `/proc/self/exe`. A
/// package run in the root apt channel can replace files under /usr/bin;
/// a replaced `andromeda-sandbox` on disk must never be what the helper
/// runs as root (T06 §4.4.3). With the old `current_exe()` path the
/// replacement ran and the spawn failed.
#[test]
fn a_replaced_helper_binary_is_never_run() {
    if std::env::var_os(CLIENT_ENV).is_some() || !rustix::process::geteuid().is_root() {
        return;
    }
    let Some(accounts) = accounts() else {
        return;
    };
    let helper = start_helper(&accounts);
    let marker = helper.files.dir.join("replacement-ran");
    // A new file renamed over the old one, as dpkg replaces files.
    let replacement = helper.files.dir.join("bin/andromeda-sandbox.new");
    std::fs::write(
        &replacement,
        format!("#!/bin/sh\ntouch {}\nexit 97\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::rename(&replacement, &helper.files.sandbox).unwrap();
    let result = run_client(&helper, &accounts, 0, "one");
    assert_eq!(result, json!({"stdout": "ok\n", "terminal": 0}), "{result}");
    assert!(!marker.exists(), "the replaced binary ran");
}

/// A selftest that cannot run confirms nothing: without the harness
/// profile the harness selfcheck is refused, and the helper stops claiming
/// UID separation, Landlock and seccomp (T06 §4.5.4).
#[test]
fn an_unconfirmed_selftest_withdraws_every_claim() {
    if std::env::var_os(CLIENT_ENV).is_some() || !root() {
        return;
    }
    let Some(accounts) = accounts() else {
        return;
    };
    let helper = start_helper_without(&accounts, &["service-lisa"]);
    let caps = run_client(&helper, &accounts, 0, "caps");
    assert_eq!(
        caps["selftest"],
        json!({"tool": {"ok": true, "failed": []}, "harness": {"ok": false, "failed": ["spawn"]}})
    );
    assert_eq!(
        json!([
            caps["backend"],
            caps["uid_separation"],
            caps["landlock"]["fs"],
            caps["seccomp"]["available"]
        ]),
        json!(["linux-uid", false, false, false])
    );
}

/// The #146 review, minor 3: the UID checks run once more without
/// Landlock. Here the kernel directory is world-readable, a DAC hole that
/// the workspace profile's deny set would hide from a Landlocked selfcheck;
/// UID separation (the first line of defence) must not be confirmed.
#[test]
fn landlock_does_not_mask_a_dac_hole_in_the_uid_checks() {
    if std::env::var_os(CLIENT_ENV).is_some() || !root() {
        return;
    }
    if andromeda_executor::launcher::landlock::probe_abi().is_none() {
        eprintln!("skipped: without Landlock nothing masks the DAC hole");
        return;
    }
    let Some(accounts) = accounts() else {
        return;
    };
    let files = prepare_helper(&accounts);
    std::fs::set_permissions(
        files.dir.join("home/kernel"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let helper = launch_helper(files);
    let caps = run_client(&helper, &accounts, 0, "caps");
    assert_eq!(caps["uid_separation"], json!(false), "{caps}");
    for who in ["tool", "harness"] {
        assert!(
            caps["selftest"][who]["failed"]
                .as_array()
                .unwrap()
                .contains(&json!("kernel_dir")),
            "{who}: {}",
            caps["selftest"]
        );
    }
}

/// With the egress filter, a principal reaches loopback but nothing else:
/// a connection to a documentation address is refused at once.
async fn egress_scenario(client: &SpawnerClient) -> Value {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept = tokio::spawn(async move { listener.accept().await.is_ok() });
    let script = format!(
        "if timeout 5 bash -c 'exec 3<>/dev/tcp/192.0.2.1/80' 2>/dev/null; then echo outside:open; \
         elif [ $? = 124 ]; then echo outside:timeout; else echo outside:refused; fi; \
         if timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}' 2>/dev/null; then echo loopback:ok; \
         else echo loopback:failed; fi"
    );
    let mut conn = client
        .spawn(request("workspace", "bash", &["-c", &script]))
        .await
        .unwrap();
    let c = collect(&mut conn, |_| false).await;
    let accepted = accept.await.unwrap_or(false);
    json!({"stdout": c.stdout, "accepted": accepted})
}

/// Whether this environment must have the egress filter: `nft` is there
/// and the test runs with `CAP_NET_ADMIN`. A filter that is missing here
/// failed to load or to read back, and that fails the test instead of
/// skipping it (#157 review, minor 3).
fn filter_expected() -> bool {
    if let Some(e) = expected() {
        return e.egress_filter;
    }
    let cap_net_admin = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            let eff = status.lines().find_map(|l| l.strip_prefix("CapEff:"))?;
            u64::from_str_radix(eff.trim(), 16).ok()
        })
        .is_some_and(|eff| eff & (1 << 12) != 0);
    cap_net_admin && Path::new(andromeda_executor::spawner::pf::NFT).exists()
}

fn assert_egress(result: &Value) {
    if result["egress"] == json!("not installed") {
        assert!(
            !filter_expected(),
            "nft and CAP_NET_ADMIN are here, yet the egress filter is not installed"
        );
        eprintln!("note: no egress filter here (needs nft and CAP_NET_ADMIN)");
        return;
    }
    assert_eq!(
        result["egress"],
        json!({"stdout": "outside:refused\nloopback:ok\n", "accepted": true})
    );
}

/// The filter is claimed only after reading it back; once the table is
/// gone, a refresh withdraws the claim through the selfcheck's `egress`
/// and `dns` checks (T06 §4.9.4, §4.5.4), and the next refresh does not
/// bring it back (#157 review: every second refresh used to).
#[test]
fn the_egress_filter_is_confirmed_and_withdrawn() {
    if std::env::var_os(CLIENT_ENV).is_some() || !root() {
        return;
    }
    let Some(accounts) = accounts() else {
        return;
    };
    let helper = start_helper(&accounts);
    let caps = run_client(&helper, &accounts, 0, "caps");
    if caps["egress_filter"]["installed"] != json!(true) {
        assert!(!filter_expected(), "{caps}");
        eprintln!("note: no egress filter here (needs nft and CAP_NET_ADMIN)");
        return;
    }
    assert_eq!(caps["egress_filter"]["mechanism"], "nftables");
    assert!(caps["egress_filter"]["verified_at"].is_string());
    assert_eq!(caps["selftest"]["tool"]["failed"], json!([]));
    let deleted = Command::new(andromeda_executor::spawner::pf::NFT)
        .args(["delete", "table", "inet", "andromeda"])
        .status()
        .unwrap();
    assert!(deleted.success());
    for round in 1..=2 {
        let refreshed = run_client(&helper, &accounts, 0, "refresh");
        assert_eq!(
            refreshed["egress_filter"]["installed"],
            json!(false),
            "{round}"
        );
        assert_eq!(refreshed["egress_filter"]["verified_at"], json!(null));
        for (who, check) in [("tool", "egress"), ("tool", "dns"), ("harness", "egress")] {
            assert!(
                refreshed["selftest"][who]["failed"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(check)),
                "refresh {round}, {who}: {}",
                refreshed["selftest"]
            );
        }
    }
}

/// Answers on `127.0.0.11:<port>` and sends DNS for `127.0.0.11:53` there,
/// the way Docker's embedded resolver is reached on a user-defined
/// network; removed again on drop.
struct NatResolver {
    port: u16,
}

const NAT_TABLE: &str = "andromeda_test_nat";

impl NatResolver {
    fn start() -> Self {
        let (tcp, udp) = loop {
            let tcp = std::net::TcpListener::bind("127.0.0.11:0").unwrap();
            let port = tcp.local_addr().unwrap().port();
            if let Ok(udp) = std::net::UdpSocket::bind(("127.0.0.11", port)) {
                break (tcp, udp);
            }
        };
        let port = tcp.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for conn in tcp.incoming() {
                drop(conn);
            }
        });
        std::thread::spawn(move || {
            let mut buf = [0_u8; 512];
            while let Ok((n, peer)) = udp.recv_from(&mut buf) {
                let _ = udp.send_to(&buf[..n], peer);
            }
        });
        let script = format!(
            "table ip {NAT_TABLE} {{
  chain out {{
    type nat hook output priority -100; policy accept;
    ip daddr 127.0.0.11 udp dport 53 dnat to 127.0.0.11:{port}
    ip daddr 127.0.0.11 tcp dport 53 dnat to 127.0.0.11:{port}
  }}
}}
"
        );
        let mut nft = Command::new(andromeda_executor::spawner::pf::NFT)
            .args(["-f", "-"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(&mut nft.stdin.take().unwrap(), script.as_bytes()).unwrap();
        assert!(nft.wait().unwrap().success());
        Self { port }
    }
}

impl Drop for NatResolver {
    fn drop(&mut self) {
        let _ = Command::new(andromeda_executor::spawner::pf::NFT)
            .args(["delete", "table", "ip", NAT_TABLE])
            .status();
    }
}

/// The #157 decision: the tool account gets no DNS, not even from a
/// loopback resolver, and not when the resolver sits behind a NAT rule
/// (Docker's `127.0.0.11`, which a rule on the packet's port misses). TCP
/// is "administratively prohibited", which no listener or missing listener
/// gives; UDP is dropped. The harness account, which keeps DNS, reaches the
/// same resolver: the NAT path works here.
#[test]
fn the_tool_account_has_no_dns_even_behind_nat() {
    if std::env::var_os(CLIENT_ENV).is_some() || !root() {
        return;
    }
    let Some(accounts) = accounts() else {
        return;
    };
    if !filter_expected() {
        eprintln!("note: no egress filter here (needs nft and CAP_NET_ADMIN)");
        return;
    }
    let resolver = NatResolver::start();
    let helper = start_helper(&accounts);
    let caps = run_client(&helper, &accounts, 0, "caps");
    assert_eq!(caps["egress_filter"]["installed"], json!(true), "{caps}");
    let port = resolver.port;
    let result = run_client(&helper, &accounts, 0, &format!("dns:{port}"));
    // The resolver's own port too (#157 re-review: Docker's resolver
    // listens there and only `:53` is NAT'ed), and DNS over TLS.
    assert_eq!(
        result["tool"],
        json!(format!(
            "tcp:127.0.0.1:53 EHOSTUNREACH\nudp:127.0.0.1:53 send:EPERM\n\
             tcp:127.0.0.1:853 EHOSTUNREACH\n\
             tcp:127.0.0.11:53 EHOSTUNREACH\nudp:127.0.0.11:53 send:EPERM\n\
             tcp:127.0.0.11:{port} EHOSTUNREACH\nudp:127.0.0.11:{port} send:EPERM\n"
        )),
    );
    let harness = result["harness"].as_str().unwrap();
    assert!(
        harness.contains(&format!(
            "tcp:127.0.0.11:53 connected\nudp:127.0.0.11:53 answer\n\
             tcp:127.0.0.11:{port} connected\nudp:127.0.0.11:{port} answer\n"
        )),
        "{harness}"
    );
    assert!(
        !harness.contains("EHOSTUNREACH") && !harness.contains("EPERM"),
        "{harness}"
    );
    drop(resolver);
}

/// The #157 review, minor 2: a refresh whose selfcheck is not admitted (the
/// tool account is frozen after `kill_all`) learns nothing and keeps the
/// last report; it used to withdraw every capability. After `unblock` the
/// selfcheck runs again.
#[test]
fn a_frozen_account_keeps_the_last_report() {
    if std::env::var_os(CLIENT_ENV).is_some() || !root() {
        return;
    }
    let Some(accounts) = accounts() else {
        return;
    };
    let helper = start_helper(&accounts);
    let result = run_client(&helper, &accounts, 0, "frozen");
    assert_eq!(result["frozen"], result["before"]);
    assert_eq!(result["after"]["selftest"], result["before"]["selftest"]);
    assert_eq!(
        result["before"]["selftest"]["tool"]["failed"],
        json!([]),
        "{result}"
    );
}

/// The #157 re-review, minor 1: a frozen tool account keeps its last
/// result, but the harness is still checked. With the table deleted while
/// the tool account is frozen, the harness's `egress` check withdraws the
/// claim; it used to be kept for the whole freeze.
#[test]
fn a_frozen_tool_account_does_not_skip_the_harness_check() {
    if std::env::var_os(CLIENT_ENV).is_some() || !rustix::process::geteuid().is_root() {
        return;
    }
    let Some(accounts) = accounts() else {
        return;
    };
    if !filter_expected() {
        eprintln!("note: no egress filter here (needs nft and CAP_NET_ADMIN)");
        return;
    }
    let helper = start_helper(&accounts);
    let caps = run_client(&helper, &accounts, 0, "caps");
    assert_eq!(caps["egress_filter"]["installed"], json!(true), "{caps}");
    run_client(&helper, &accounts, 0, "freeze");
    let deleted = Command::new(andromeda_executor::spawner::pf::NFT)
        .args(["delete", "table", "inet", "andromeda"])
        .status()
        .unwrap();
    assert!(deleted.success());
    let refreshed = run_client(&helper, &accounts, 0, "refresh");
    run_client(&helper, &accounts, 0, "unblock");
    assert_eq!(
        refreshed["egress_filter"]["installed"],
        json!(false),
        "{refreshed}"
    );
    assert_eq!(refreshed["selftest"]["tool"], caps["selftest"]["tool"]);
    assert!(
        refreshed["selftest"]["harness"]["failed"]
            .as_array()
            .unwrap()
            .contains(&json!("egress")),
        "{}",
        refreshed["selftest"]
    );
}

/// #287, #305: where spawns sit, `no_new_privs` in every factory profile,
/// and the origin check on live spawns.
fn assert_placement_and_origin(result: &Value) {
    // #287, #305: where spawns sit, and `no_new_privs` in every factory
    // profile. Delegated, every spawn and its `setsid` descendants are in
    // the spawn's own leaf below the base the helper reports; not
    // delegated, in the helper's own cgroup, which the report names.
    let placement = &result["placement"];
    let delegated = placement["delegated"] == json!(true);
    let spawns = placement["spawns"].as_array().unwrap();
    assert_eq!(spawns.len(), 6, "{placement:#}");
    // Every pool's spawn, `lisa` included, is refused by the origin check
    // from outside: by its cgroup where delegated, by `no_new_privs` always.
    let evidence = if delegated {
        "made for a spawn"
    } else {
        "no_new_privs"
    };
    for spawn in spawns {
        assert!(
            spawn["refused"]
                .as_str()
                .is_some_and(|e| e.contains(evidence)),
            "{placement:#}"
        );
        assert!(
            spawn["bare"]
                .as_str()
                .is_some_and(|e| e.contains("no_new_privs")),
            "{placement:#}"
        );
        assert_eq!(spawn["nnp"], "1", "{placement:#}");
        assert_eq!(spawn["lines"], 2, "{placement:#}");
        assert_eq!(spawn["where_expected"], true, "{placement:#}");
        assert_eq!(spawn["below_base"], delegated, "{placement:#}");
        assert_eq!(spawn["in_helper_cgroup"], !delegated, "{placement:#}");
    }
    if !delegated {
        assert_eq!(
            placement["base_is_the_helpers_cgroup"], true,
            "{placement:#}"
        );
    }
    summary(&format!(
        "cgroup placement: NoNewPrivs 1 in all six factory profiles; {}",
        if delegated {
            "every spawn and its setsid descendants in <base>/<pool>/<spawn_id>"
        } else {
            "not delegated: spawns stay in the helper's own cgroup, reported as base"
        }
    ));
    // #305: the origin check refuses a spawn, its `setsid -f` grandchild and
    // an orphan, and accepts a process started outside the helper.
    let origin = &result["origin"];
    // Delegated, check 2 (the cgroup) hits first; not delegated, check 4's
    // `no_new_privs`. With neither agent UIDs nor a base, `no_new_privs`
    // alone refuses, in every deployment.
    for who in ["self", "grandchild", "orphan"] {
        let refused = origin[who]["refused"]
            .as_str()
            .unwrap_or_else(|| panic!("{origin:#}"));
        let expected = if delegated {
            "made for a spawn"
        } else {
            "no_new_privs"
        };
        assert!(refused.contains(expected), "{origin:#}");
        let bare = origin[who]["bare"]
            .as_str()
            .unwrap_or_else(|| panic!("{origin:#}"));
        assert!(bare.contains("no_new_privs"), "{origin:#}");
    }
    // Reparented: its parent is no longer the shell that started it.
    assert_ne!(origin["orphan"]["ppid"], Value::Null, "{origin:#}");
    assert_ne!(origin["orphan"]["started_by"], Value::Null, "{origin:#}");
    assert_ne!(
        origin["orphan"]["ppid"], origin["orphan"]["started_by"],
        "{origin:#}"
    );
    assert_eq!(origin["operator"]["refused"], Value::Null, "{origin:#}");
    assert_eq!(origin["operator"]["bare"], Value::Null, "{origin:#}");
    summary(&format!(
        "origin check: spawn, setsid -f grandchild and orphan (ppid {}) refused ({}; no_new_privs alone without UIDs or base); a process outside the helper accepted",
        origin["orphan"]["ppid"],
        if delegated {
            "by their cgroup"
        } else {
            "by no_new_privs"
        }
    ));
}

fn assert_sandbox_results(result: &Value) {
    assert_egress(result);
    // Both identities confirm every claim, Landlock is claimed exactly
    // when the kernel has it, and a refresh changes nothing.
    let abi = andromeda_executor::launcher::landlock::probe_abi();
    assert_eq!(
        result["selftest"],
        json!({"tool": {"ok": true, "failed": []}, "harness": {"ok": true, "failed": []},
               "landlock": abi.is_some(), "seccomp": true, "uid_separation": true,
               "refreshed_unchanged": true})
    );
    assert_eq!(
        result["kill_all"],
        json!({"killed_spawns": 1, "remaining": 0, "blocked": true, "signal": "KILL",
               "refused": ["blocked", "H4"], "after_unblock": 0})
    );
    let clean = json!({"remaining": 0, "alive_at_return": 0, "alive_later": 0, "killed": true});
    assert_eq!(result["kill_all_starting"], json!(vec![clean; 5]));
    assert_eq!(
        result["landlock"],
        json!({"stdout": "tmp:ok\nvar:denied\n", "started": true})
    );
    assert_placement_and_origin(result);
    let cgroup = &result["cgroup"];
    if let Some(not) = cgroup.get("not_delegated") {
        // CI's root run sets this, so a runner that silently lost the
        // delegated path fails instead of skipping it.
        assert!(
            std::env::var_os("ANDROMEDA_REQUIRE_CGROUP").is_none_or(|v| v != "1"),
            "ANDROMEDA_REQUIRE_CGROUP=1 but the helper reports cgroups not delegated"
        );
        assert_eq!(not["required"], "cgroup");
        eprintln!("note: cgroups not delegated here; the cgroup scenarios did not run");
        return;
    }
    assert_eq!(
        *cgroup,
        json!({"lifecycle": {"existed": true, "removed": true, "stdout": "done\n", "usage": true},
               "pids": {"refused": true},
               "oom": {"oom_kill": true, "signal": "KILL"},
               "escaped": {"leftovers_killed": 1, "dead": true},
               "confined": {"stdout": "join_own:denied\nraise_memory:denied\nraise_pids:denied\nmove_to_parent:denied\nmove_to_base:denied\nmove_to_root:denied\nmkdir_leaf:denied\nstill_in_leaf\n"}})
    );
}

/// Run `client_scenarios` as `accounts[who]` against `helper`.
fn run_client(helper: &Helper, accounts: &[String; 3], who: usize, mode: &str) -> Value {
    run_client_env(helper, accounts, who, mode, &[])
}

fn run_client_env(
    helper: &Helper,
    accounts: &[String; 3],
    who: usize,
    mode: &str,
    env: &[(&str, String)],
) -> Value {
    let (uid, gid) = ids(&accounts[who]);
    // Run a copy from the helper's bin directory: a CI checkout under a
    // 0750 home directory is not reachable for the other accounts.
    let exe = helper.files.dir.join("bin/spawner-test-client");
    if !exe.exists() {
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let out = Command::new(&exe)
        .args([
            "--exact",
            "client_scenarios",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_clear()
        .env(CLIENT_ENV, &helper.socket)
        .env(MODE_ENV, mode)
        .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
        .env("ANDROMEDA_TEST_TOOL_UID", ids(&accounts[2]).0.to_string())
        .uid(uid)
        .gid(gid)
        .current_dir("/")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "client failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let line = stdout
        .lines()
        .find_map(|l| l.split_once("RESULT ").map(|(_, rest)| rest))
        .unwrap_or_else(|| panic!("no result in:\n{stdout}"));
    serde_json::from_str(line).unwrap()
}

fn assert_robustness(result: &Value) {
    // Protocol violations: H1 refusals that close the connection.
    assert_eq!(
        result["raw"],
        json!([
            ["error:protocol_mismatch", "closed"],
            ["error:invalid_request:H1", "closed"],
            // `kernel` decodes (init's spec uses it, T06-15) and H3 refuses
            // it; an account the protocol does not know is still H1.
            ["hello_ok", "error:account_forbidden:H3", "closed"],
            ["hello_ok", "error:invalid_request:H1", "closed"],
            ["hello_ok", "error:invalid_request:H1", "closed"]
        ])
    );
    // A client slower than the process gets all of its output and the
    // exit; the spawn has ended for the helper before that.
    assert_eq!(
        result["slow_client"],
        json!({"listed": false, "bytes": SLOW_BYTES, "terminal": 0})
    );
    // A client that stops reading cannot stall signals; a process that
    // does not read its input cannot either.
    assert_eq!(result["flood"], json!({"signal": "KILL"}));
    assert_eq!(result["stdin_overflow"], json!({"signal": "TERM"}));
    assert_eq!(result["rate"]["h12"], true, "{}", result["rate"]);
}

fn request(profile: &str, program: &str, args: &[&str]) -> SpawnRequest {
    SpawnRequest {
        spawn_id: SpawnId::new(),
        kind: SpawnKind::Exec,
        account: Account::Tool,
        profile: ProfileName::new(profile).unwrap(),
        program: program.to_owned(),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        env: BTreeMap::from([("PATH".to_owned(), "/usr/bin:/bin".to_owned())]),
        cwd: "/".into(),
        write_roots: Vec::new(),
        hidden_paths: Vec::new(),
        network: NetworkNeed::None,
        limits: SpawnLimits {
            wall_seconds: 60,
            cpu_seconds: None,
            memory_bytes: None,
            max_processes: None,
        },
        stdio: StdioPlan {
            stdin: StdioMode::Null,
            stdout: StdioMode::Pipe,
            stderr: StdioMode::Pipe,
        },
        on_disconnect: OnDisconnect::Kill,
        require: Requirements {
            landlock: false,
            seccomp: false,
            cgroup: false,
        },
        label: "exec:test".to_owned(),
    }
}

#[derive(Default)]
struct Collected {
    order: Vec<&'static str>,
    stdout: String,
    stderr: String,
    started_uid: Option<u32>,
    started_pid: Option<u32>,
    terminal: Option<ProcessEvent>,
}

async fn next(conn: &mut ProcessConnection) -> ProcessEvent {
    tokio::time::timeout(Duration::from_secs(20), conn.events.recv())
        .await
        .expect("event timeout")
        .expect("connection ended without a terminal event")
}

/// Read events until `stop` holds or a terminal event arrives.
async fn collect(conn: &mut ProcessConnection, stop: impl Fn(&Collected) -> bool) -> Collected {
    let mut c = Collected::default();
    loop {
        if stop(&c) {
            return c;
        }
        let event = next(conn).await;
        match &event {
            ProcessEvent::Spawned(s) => {
                c.order.push("spawned");
                c.started_pid = Some(s.pid);
            }
            ProcessEvent::Started(s) => {
                c.order.push("started");
                c.started_uid = Some(s.applied.uid);
            }
            ProcessEvent::Attached(_) => c.order.push("attached"),
            ProcessEvent::Stdout(b) => {
                if c.order.last() != Some(&"output") {
                    c.order.push("output");
                }
                c.stdout.push_str(&String::from_utf8_lossy(b));
            }
            ProcessEvent::Stderr(b) => {
                if c.order.last() != Some(&"output") {
                    c.order.push("output");
                }
                c.stderr.push_str(&String::from_utf8_lossy(b));
            }
            ProcessEvent::Exit(_) => c.order.push("exit"),
            _ => {}
        }
        if matches!(
            event,
            ProcessEvent::Exit(_)
                | ProcessEvent::SpawnFailed(_)
                | ProcessEvent::Rejected(_)
                | ProcessEvent::Lost(_)
        ) {
            c.terminal = Some(event);
            return c;
        }
    }
}

/// More than every buffer between a process and its client holds.
const SLOW_BYTES: usize = 2_000_000;

/// The process has exited, its last output fills the pipe, and the client
/// takes nothing for longer than the helper reads the pipes (T06 §4.3.6;
/// the output and the exit used to be lost after two seconds).
async fn slow_client(client: &SpawnerClient) -> Value {
    let bytes = SLOW_BYTES.to_string();
    let mut conn = client
        .spawn(request("workspace", "head", &["-c", &bytes, "/dev/zero"]))
        .await
        .unwrap();
    let c = collect(&mut conn, |c| c.started_uid.is_some()).await;
    let pid = c.started_pid.unwrap();
    // Everything stays full while the client takes a piece at a time.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut taken = 0;
    while Path::new(&format!("/proc/{pid}")).exists() {
        if let ProcessEvent::Stdout(piece) = next(&mut conn).await {
            taken += piece.len();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let listed = client.list().await.unwrap().iter().any(|s| s.pid == pid);
    let rest = collect(&mut conn, |_| false).await;
    let terminal = match &rest.terminal {
        Some(ProcessEvent::Exit(exit)) => json!(exit.exit_code),
        other => json!(format!("{other:?}")),
    };
    json!({"listed": listed, "bytes": taken + rest.stdout.len(), "terminal": terminal})
}

fn exit_of(c: &Collected) -> &andromeda_executor::proto::Exit {
    match &c.terminal {
        Some(ProcessEvent::Exit(exit)) => exit,
        other => panic!("expected exit, got {other:?}"),
    }
}

/// Emergency stop (T06 §4.12.8): everything of the tool account dies, new
/// spawns are frozen until `unblock`.
async fn kill_all_scenario(client: &SpawnerClient) -> Value {
    let mut conn = client
        .spawn(request(
            "workspace",
            "sh",
            &["-c", "setsid sleep 30 & sleep 30"],
        ))
        .await
        .unwrap();
    collect(&mut conn, |c| c.started_uid.is_some()).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let report = client.kill_all(&[Account::Tool], true).await.unwrap();
    let c = collect(&mut conn, |_| false).await;
    let blocked = match next(
        &mut client
            .spawn(request("workspace", "true", &[]))
            .await
            .unwrap(),
    )
    .await
    {
        ProcessEvent::Rejected(e) => json!([e.code, e.rule]),
        other => json!(format!("{other:?}")),
    };
    client.unblock(&[Account::Tool]).await.unwrap();
    let mut conn = client
        .spawn(request("workspace", "true", &[]))
        .await
        .unwrap();
    let after_unblock = collect(&mut conn, |_| false).await;
    json!({"killed_spawns": report.killed_spawns, "remaining": report.remaining, "blocked": report.blocked,
           "signal": exit_of(&c).signal, "refused": blocked, "after_unblock": exit_of(&after_unblock).exit_code})
}

/// The #145 review: `kill_all` while a spawn is still starting (no wait
/// for `started`). Whether it lands before the launcher starts, while the
/// launcher runs as root before `execve`, or just after, nothing of the
/// tool account is alive when `kill_all` returns, nothing starts later, and
/// the spawn ends killed.
async fn kill_all_while_starting(client: &SpawnerClient, tool_uid: u32) -> Value {
    use andromeda_executor::spawner::server::processes_of;
    let mut outcomes = Vec::new();
    for _ in 0..5 {
        let mut conn = client
            .spawn(request(
                "workspace",
                "sh",
                &["-c", "setsid sleep 30 & sleep 30"],
            ))
            .await
            .unwrap();
        let report = client.kill_all(&[Account::Tool], false).await.unwrap();
        let alive_at_return = processes_of(tool_uid).unwrap().len();
        let c = collect(&mut conn, |_| false).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let alive_later = processes_of(tool_uid).unwrap().len();
        let killed = match &c.terminal {
            Some(ProcessEvent::SpawnFailed(f)) => f.step == "killed",
            Some(ProcessEvent::Exit(exit)) => exit.signal.as_deref() == Some("KILL"),
            _ => false,
        };
        outcomes.push(
            json!({"remaining": report.remaining, "alive_at_return": alive_at_return,
                             "alive_later": alive_later, "killed": killed}),
        );
    }
    json!(outcomes)
}

/// The origin check's facts as `andromedad` feeds them (#287: the base
/// only when delegated), and none at all: no agent UIDs, no base.
fn origin_facts(
    caps: &andromeda_executor::proto::HelperCapabilities,
) -> (
    andromeda_executor::origin::OriginFacts,
    andromeda_executor::origin::OriginFacts,
) {
    let cgroup_base = caps
        .cgroup
        .base
        .as_ref()
        .filter(|_| caps.cgroup.delegated)
        .map(|b| b.display().to_string());
    (
        andromeda_executor::origin::OriginFacts {
            agents: vec![caps.accounts.harness.uid, caps.accounts.tool.uid],
            cgroup_base,
        },
        andromeda_executor::origin::OriginFacts::default(),
    )
}

/// The origin check on a live process, from outside, as `andromedad` runs
/// it on a peer.
fn judge(pid: i32, facts: &andromeda_executor::origin::OriginFacts) -> Option<String> {
    use andromeda_executor::origin::{Roots, agent_surface_in, start_time};
    agent_surface_in(&Roots::system(), Some(pid), start_time(Some(pid)), facts)
}

/// Where spawns sit in the cgroup tree (T06 §4.10.1), and that they run
/// with `no_new_privs` (#305): a spawn of every factory profile prints its
/// `NoNewPrivs`, its own cgroup and that of a `setsid` descendant.
/// Delegated: both cgroups are the spawn's leaf `<base>/<pool>/<spawn_id>`
/// below the base the helper reports (`cgroup.base`, a path under the
/// cgroup2 mount). Not delegated: both are the helper's own cgroup, the
/// same as anything else started where the helper runs, and the report
/// names that cgroup as `base` (`/` in a default container).
async fn cgroup_placement(client: &SpawnerClient) -> Value {
    let own = |text: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix("0::"))
            .unwrap_or_default()
            .to_owned()
    };
    let caps = client.hello().capabilities.clone().unwrap();
    let helper_pid = client.hello().helper.pid;
    let helper =
        own(&std::fs::read_to_string(format!("/proc/{helper_pid}/cgroup")).unwrap_or_default());
    let base = caps.cgroup.base.as_ref().and_then(|b| {
        b.strip_prefix("/sys/fs/cgroup")
            .ok()
            .map(|r| format!("/{}", r.display()))
    });
    let (facts, no_facts) = origin_facts(&caps);
    let mut spawns = Vec::new();
    for (account, kind, profile, pool) in [
        (Account::Tool, SpawnKind::Exec, "workspace", "exec"),
        (Account::Tool, SpawnKind::Exec, "readonly", "exec"),
        (Account::Tool, SpawnKind::Exec, "network-none", "exec"),
        (Account::Tool, SpawnKind::Exec, "package-install", "exec"),
        // Services need a profile that allows them (H5).
        (Account::Tool, SpawnKind::Service, "desktop", "services"),
        (Account::Harness, SpawnKind::Service, "service-lisa", "lisa"),
    ] {
        let mut placed = request(
            profile,
            "sh",
            &[
                "-c",
                "sed -n 's/^NoNewPrivs:[[:space:]]*/nnp:/p' /proc/self/status; sed -n 's/^0:://p' /proc/self/cgroup; setsid sh -c \"sed -n 's/^0:://p' /proc/self/cgroup\"; echo self $$; exec sleep 30",
            ],
        );
        placed.account = account;
        placed.kind = kind;
        placed.label = format!("{pool}:placement");
        let id = placed.spawn_id;
        let mut conn = client.spawn(placed).await.unwrap();
        let c = collect(&mut conn, |c| {
            c.stdout.lines().any(|l| l.starts_with("self "))
        })
        .await;
        // Judged from outside while it runs, as andromedad judges a peer
        // (#305 re-review: every pool, `lisa` the agent's own).
        let pid = c
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("self "))
            .and_then(|p| p.trim().parse::<i32>().ok())
            .unwrap_or_else(|| panic!("no pid from {profile}: {:?}", c.stdout));
        let (refused, without_facts) = (judge(pid, &facts), judge(pid, &no_facts));
        conn.control
            .send(ProcessControl::Signal(Signal::Kill, SignalTarget::Group))
            .await
            .unwrap();
        collect(&mut conn, |_| false).await;
        let nnp = c.stdout.lines().find_map(|l| l.strip_prefix("nnp:"));
        let lines: Vec<String> = c
            .stdout
            .lines()
            .filter(|l| !l.starts_with("nnp:") && !l.starts_with("self "))
            .map(str::to_owned)
            .collect();
        let expected = match &base {
            Some(b) if caps.cgroup.delegated => format!("{}/{pool}/{id}", b.trim_end_matches('/')),
            _ => helper.clone(),
        };
        let below_base = base.as_ref().is_some_and(|b| {
            lines
                .iter()
                .all(|l| Path::new(l).starts_with(b) && Path::new(l) != Path::new(b))
        });
        spawns.push(json!({"profile": profile, "nnp": nnp, "lines": lines.len(),
            "refused": refused, "bare": without_facts,
            "where_expected": lines.iter().all(|l| *l == expected),
            "below_base": below_base,
            "in_helper_cgroup": lines.iter().all(|l| *l == helper)}));
    }
    json!({"delegated": caps.cgroup.delegated, "spawns": spawns,
           "base_is_the_helpers_cgroup": base.as_deref() == Some(helper.as_str())})
}

/// The kernel's origin check (F04 §6.2.2, #287) against live spawns
/// (#305): a spawned process, its `setsid -f` grandchild and an orphan
/// reparented away from it are refused; a plain process started outside
/// the helper is accepted. `bare` runs the check with no agent UIDs and
/// no cgroup base, as in a deployment where neither is evidence: the
/// spawns are still refused, for their `no_new_privs`, which they inherit
/// and cannot clear.
async fn origin_of_spawns(client: &SpawnerClient) -> Value {
    let caps = client.hello().capabilities.clone().unwrap();
    let (agents, bare) = origin_facts(&caps);
    let parent_of = |pid: i32| {
        std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("PPid:"))
                    .and_then(|v| v.trim().parse::<i32>().ok())
            })
    };
    let spawn = request(
        "workspace",
        "sh",
        &[
            "-c",
            "setsid -f sh -c 'echo grandchild $$; exec sleep 5'; sh -c 'sleep 5 & echo orphan $! $$'; echo self $$; exec sleep 30",
        ],
    );
    let mut conn = client.spawn(spawn).await.unwrap();
    let labels = ["self", "grandchild", "orphan"];
    let c = collect(&mut conn, |c| {
        labels
            .iter()
            .all(|l| c.stdout.lines().any(|x| x.starts_with(&format!("{l} "))))
    })
    .await;
    let mut out = serde_json::Map::new();
    let mut strays = Vec::new();
    for label in labels {
        // `<label> <pid>`; the orphan also names the shell it was started
        // by, which has exited.
        let fields: Vec<i32> = c
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{label} ")))
            .map(|rest| {
                rest.split_whitespace()
                    .filter_map(|p| p.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        let pid = *fields
            .first()
            .unwrap_or_else(|| panic!("no {label} pid in {:?}", c.stdout));
        strays.push(pid);
        out.insert(
            label.to_owned(),
            json!({"refused": judge(pid, &agents), "bare": judge(pid, &bare),
                   "ppid": parent_of(pid), "started_by": fields.get(1)}),
        );
    }
    // A plain process of this client's own, not the helper's.
    let mut shell = std::process::Command::new("sh")
        .args(["-c", "exec sleep 5"])
        .spawn()
        .unwrap();
    let pid = i32::try_from(shell.id()).unwrap();
    out.insert(
        "operator".to_owned(),
        json!({"refused": judge(pid, &agents), "bare": judge(pid, &bare)}),
    );
    let _ = shell.kill();
    let _ = shell.wait();
    conn.control
        .send(ProcessControl::Signal(Signal::Kill, SignalTarget::Group))
        .await
        .unwrap();
    collect(&mut conn, |_| false).await;
    // The `setsid` grandchild left the group: it ends by itself within 5 s,
    // before later scenarios count the tool account's processes.
    for _ in 0..100 {
        if strays
            .iter()
            .all(|p| !Path::new(&format!("/proc/{p}")).exists())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Value::Object(out)
}

/// Per-spawn cgroups (T06 §4.10.1), when the helper could take over a
/// subtree (root on a cgroup v2 host; not in a default Docker container).
async fn cgroup_scenarios(client: &SpawnerClient) -> Value {
    // The cgroup exists while the process runs and is removed afterwards;
    // usage comes from it.
    let mut busy = request(
        "workspace",
        "sh",
        &[
            "-c",
            "i=0; while [ $i -lt 200000 ]; do i=$((i+1)); done; echo done",
        ],
    );
    busy.require.cgroup = true;
    let mut conn = client.spawn(busy).await.unwrap();
    let ProcessEvent::Spawned(spawned) = next(&mut conn).await else {
        panic!("spawned")
    };
    // The launcher joins the cgroup before exec; `started` follows exec.
    let ProcessEvent::Started(_) = next(&mut conn).await else {
        panic!("started")
    };
    let dir = spawned.cgroup.clone().unwrap();
    // The helper's cgroup directories are root-only (umask 0077); the
    // process's own cgroup file is world-readable.
    let existed = std::fs::read_to_string(format!("/proc/{}/cgroup", spawned.pid))
        .is_ok_and(|text| text.trim_end().ends_with(&spawned.spawn_id.to_string()));
    let c = collect(&mut conn, |_| false).await;
    let usage = exit_of(&c).usage;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let listed = std::fs::read_to_string(format!("/proc/{}/cgroup", spawned.pid)).is_ok();
    let lifecycle = json!({"existed": existed, "removed": !listed && !dir.exists(), "stdout": c.stdout,
                           "usage": usage.cpu_user_ms.is_some() && usage.memory_peak_bytes.is_some()});

    // pids.max stops a burst of forks.
    let mut forks = request(
        "workspace",
        "sh",
        &["-c", "for i in 1 2 3 4 5 6 7 8; do sleep 1 & done; wait"],
    );
    forks.require.cgroup = true;
    forks.limits.max_processes = Some(4);
    let mut conn = client.spawn(forks).await.unwrap();
    let c = collect(&mut conn, |_| false).await;
    let pids = json!({"refused": c.stderr.to_lowercase().contains("fork")});

    // memory.max ends in the OOM killer.
    let mut hog = request(
        "workspace",
        "dd",
        &["if=/dev/zero", "of=/dev/null", "bs=256M", "count=1"],
    );
    hog.require.cgroup = true;
    hog.limits.memory_bytes = Some(64 << 20);
    let mut conn = client.spawn(hog).await.unwrap();
    let c = collect(&mut conn, |_| false).await;
    let oom = json!({"oom_kill": exit_of(&c).oom_kill, "signal": exit_of(&c).signal});

    // A descendant that left the process group still dies with the spawn:
    // counted, and gone (or a zombie) afterwards.
    let mut escape = request("workspace", "sh", &["-c", "setsid sleep 30 & echo $!"]);
    escape.require.cgroup = true;
    let mut conn = client.spawn(escape).await.unwrap();
    let c = collect(&mut conn, |_| false).await;
    let runaway: u32 = c.stdout.trim().parse().unwrap();
    let dead = std::fs::read_to_string(format!("/proc/{runaway}/status")).map_or(true, |s| {
        s.lines()
            .any(|l| l.starts_with("State:") && l.contains('Z'))
    });
    let escaped = json!({"leftovers_killed": exit_of(&c).leftovers_killed, "dead": dead});

    // The tool account cannot touch its own cgroup: not join it again, not
    // raise its limits, not move itself to an ancestor, not create a
    // sibling below its leaf. Only DAC is in play here (no Landlock).
    let script = r#"leaf=$(sed -n 's/^0:://p' /proc/self/cgroup)
d=/sys/fs/cgroup$leaf
t() { if (eval "$1") 2>/dev/null; then echo "$2:ok"; else echo "$2:denied"; fi; }
t 'echo $$ > "$d/cgroup.procs"' join_own
t 'echo 1073741824 > "$d/memory.max"' raise_memory
t 'echo 100000 > "$d/pids.max"' raise_pids
t 'echo $$ > "$d/../cgroup.procs"' move_to_parent
t 'echo $$ > "$d/../../cgroup.procs"' move_to_base
t 'echo $$ > /sys/fs/cgroup/cgroup.procs' move_to_root
t 'mkdir "$d/escape"' mkdir_leaf
[ "$(sed -n 's/^0:://p' /proc/self/cgroup)" = "$leaf" ] && echo still_in_leaf"#;
    let mut confined = request("workspace", "sh", &["-c", script]);
    confined.require.cgroup = true;
    confined.limits.memory_bytes = Some(256 << 20);
    let mut conn = client.spawn(confined).await.unwrap();
    let c = collect(&mut conn, |_| false).await;
    let confined = json!({"stdout": c.stdout});

    json!({"lifecycle": lifecycle, "pids": pids, "oom": oom, "escaped": escaped, "confined": confined})
}

/// Connect to each `tcp|udp:host:port` and print the errno name: what the
/// kernel answered, not just whether it failed (#159 review).
const DNS_PROBE: &str = r"
import errno, socket, sys
for spec in sys.argv[1:]:
    kind, host, port = spec.split(':')
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == 'tcp' else socket.SOCK_DGRAM)
    s.settimeout(3)
    name = lambda e: errno.errorcode.get(e.errno, 'timeout')
    try:
        s.connect((host, int(port)))
        if kind == 'tcp':
            r = 'connected'
        else:
            try:
                s.send(b'q')
            except OSError as e:
                r = 'send:' + name(e)
            else:
                try:
                    s.recv(64)
                    r = 'answer'
                except OSError as e:
                    r = 'recv:' + name(e)
    except OSError as e:
        r = name(e)
    print(spec, r)
";

#[test]
fn client_scenarios() {
    let Some(socket) = std::env::var_os(CLIENT_ENV) else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let socket = Path::new(&socket);
    let result = match std::env::var(MODE_ENV).as_deref() {
        Ok("refused") => json!({"bytes": refused_bytes(socket)}),
        Ok("caps") => runtime.block_on(async {
            let client = SpawnerClient::connect(socket, "test/1").await.unwrap();
            json!(client.hello().capabilities.clone().unwrap())
        }),
        Ok("adversarial") => runtime.block_on(adversarial(socket)),
        Ok("apt") => runtime.block_on(apt_plan(socket)),
        Ok("pty") => runtime.block_on(pty_scenario(socket)),
        Ok("pty_input") => runtime.block_on(pty_input_scenario(socket)),
        Ok("exec_pty") => runtime.block_on(exec_pty_scenario(socket)),
        Ok("one") => runtime.block_on(async {
            let client = SpawnerClient::connect(socket, "test/1").await.unwrap();
            match client
                .spawn(request("workspace", "sh", &["-c", "echo ok"]))
                .await
            {
                Ok(mut conn) => {
                    let c = collect(&mut conn, |_| false).await;
                    let terminal = match &c.terminal {
                        Some(ProcessEvent::Exit(exit)) => json!(exit.exit_code),
                        other => json!(format!("{other:?}")),
                    };
                    json!({"stdout": c.stdout, "terminal": terminal})
                }
                Err(err) => json!({"error": err.to_string()}),
            }
        }),
        Ok("refresh") => runtime.block_on(async {
            let client = SpawnerClient::connect(socket, "test/1").await.unwrap();
            json!(client.capabilities(true).await.unwrap())
        }),
        Ok("frozen") => runtime.block_on(async {
            let client = SpawnerClient::connect(socket, "test/1").await.unwrap();
            let before = client.capabilities(false).await.unwrap();
            client.kill_all(&[Account::Tool], true).await.unwrap();
            let frozen = client.capabilities(true).await.unwrap();
            client.unblock(&[Account::Tool]).await.unwrap();
            let after = client.capabilities(true).await.unwrap();
            json!({"before": before, "frozen": frozen, "after": after})
        }),
        Ok("freeze") => runtime.block_on(async {
            let client = SpawnerClient::connect(socket, "test/1").await.unwrap();
            client.kill_all(&[Account::Tool], true).await.unwrap();
            json!({})
        }),
        Ok("unblock") => runtime.block_on(async {
            let client = SpawnerClient::connect(socket, "test/1").await.unwrap();
            client.unblock(&[Account::Tool]).await.unwrap();
            json!({})
        }),
        Ok(mode) if mode.starts_with("dns:") => runtime.block_on(async {
            let port = &mode["dns:".len()..];
            let client = SpawnerClient::connect(socket, "test/1").await.unwrap();
            let mut out = serde_json::Map::new();
            for (who, account, profile) in [
                ("tool", Account::Tool, "workspace"),
                ("harness", Account::Harness, "service-lisa"),
            ] {
                let mut args = vec!["-c", DNS_PROBE];
                args.extend(["tcp:127.0.0.1:53", "udp:127.0.0.1:53"]);
                if account == Account::Tool {
                    args.push("tcp:127.0.0.1:853");
                }
                args.extend(["tcp:127.0.0.11:53", "udp:127.0.0.11:53"]);
                let (tcp, udp) = (
                    format!("tcp:127.0.0.11:{port}"),
                    format!("udp:127.0.0.11:{port}"),
                );
                args.extend([tcp.as_str(), udp.as_str()]);
                let mut probe = request(profile, "python3", &args);
                probe.account = account;
                let mut conn = client.spawn(probe).await.unwrap();
                let c = collect(&mut conn, |_| false).await;
                out.insert(who.to_owned(), json!(c.stdout));
            }
            Value::Object(out)
        }),
        _ => runtime.block_on(scenarios(socket)),
    };
    println!("RESULT {result}");
}

#[allow(clippy::too_many_lines)]
async fn scenarios(socket: &Path) -> Value {
    let client = SpawnerClient::connect(socket, "test/1").await.unwrap();
    client.ping().await.unwrap();
    let caps = client.hello().capabilities.clone().unwrap();
    assert_eq!(client.capabilities(false).await.unwrap(), *caps);
    let hello =
        json!({"accounts": caps.accounts, "caps": caps.caps, "landlock_abi": caps.landlock.abi});
    let selftest = json!({"tool": caps.selftest.tool, "harness": caps.selftest.harness,
                          "landlock": caps.landlock.fs, "seccomp": caps.seccomp.available,
                          "uid_separation": caps.uid_separation,
                          "refreshed_unchanged": client.capabilities(true).await.unwrap() == *caps});

    // Output, order, identity and exit code.
    let mut conn = client
        .spawn(request(
            "workspace",
            "sh",
            &["-c", "echo out; echo err >&2; id -u; exit 3"],
        ))
        .await
        .unwrap();
    let c = collect(&mut conn, |_| false).await;
    let echo = json!({"stdout": c.stdout, "stderr": c.stderr, "exit_code": exit_of(&c).exit_code,
                      "started_uid": c.started_uid, "order": c.order});

    // H2–H12 rejections.
    let mut rejected = Vec::new();
    let mut bad = vec![request("nope", "true", &[])];
    let mut harness = request("workspace", "true", &[]);
    harness.account = Account::Harness;
    bad.push(harness);
    let mut wide = request("readonly", "true", &[]);
    wide.network = NetworkNeed::Full;
    bad.push(wide);
    let mut detached_exec = request("workspace", "true", &[]);
    detached_exec.on_disconnect = OnDisconnect::Detach;
    bad.push(detached_exec);
    // T06-15: the kernel account exists only in init's spec. Neither the
    // reserved profile nor any real one gets it past H3.
    let mut kernel = request("workspace", "true", &[]);
    kernel.account = Account::Kernel;
    bad.push(kernel.clone());
    kernel.profile = ProfileName::new("kernel-daemon").unwrap();
    kernel.kind = SpawnKind::Service;
    bad.push(kernel);
    for r in bad {
        let mut conn = client.spawn(r).await.unwrap();
        if let ProcessEvent::Rejected(e) = next(&mut conn).await {
            rejected.push(json!([e.code, e.rule]));
        }
    }
    let running = request("workspace", "sleep", &["30"]);
    let mut first = client.spawn(running.clone()).await.unwrap();
    collect(&mut first, |c| c.started_uid.is_some()).await;
    let mut dup = client.spawn(running).await.unwrap();
    if let ProcessEvent::Rejected(e) = next(&mut dup).await {
        assert_eq!(e.code, ErrorCode::SpawnIdInUse);
        rejected.push(json!([e.code, e.rule]));
    }

    // Signals reach the process group.
    first
        .control
        .send(ProcessControl::Signal(Signal::Term, SignalTarget::Group))
        .await
        .unwrap();
    let c = collect(&mut first, |_| false).await;
    let signal = json!({"exit_code": exit_of(&c).exit_code, "signal": exit_of(&c).signal});

    // Nothing of the process group outlives the main process.
    let mut conn = client
        .spawn(request("workspace", "sh", &["-c", "sleep 30 & echo bg"]))
        .await
        .unwrap();
    let c = collect(&mut conn, |_| false).await;
    let leftovers = json!({"exit_code": exit_of(&c).exit_code, "leftovers_killed": exit_of(&c).leftovers_killed, "stdout": c.stdout});

    // Standard input.
    let mut cat = request("workspace", "cat", &[]);
    cat.stdio.stdin = StdioMode::Pipe;
    let mut conn = client.spawn(cat).await.unwrap();
    conn.control
        .send(ProcessControl::Stdin(b"hello\n".to_vec()))
        .await
        .unwrap();
    conn.control.send(ProcessControl::CloseStdin).await.unwrap();
    let c = collect(&mut conn, |_| false).await;
    let stdin = json!({"exit_code": exit_of(&c).exit_code, "stdout": c.stdout});

    // Closing the connection kills an exec process.
    let mut conn = client
        .spawn(request("workspace", "sleep", &["30"]))
        .await
        .unwrap();
    let c = collect(&mut conn, |c| c.started_uid.is_some()).await;
    let pid = c.started_pid.unwrap();
    drop(conn);
    let mut listed_after = true;
    for _ in 0..200 {
        listed_after = client.list().await.unwrap().iter().any(|s| s.pid == pid);
        if !listed_after {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let disconnect = json!({"listed_after": listed_after, "alive_after": Path::new(&format!("/proc/{pid}")).exists()});

    // A detached service keeps running and can be attached again.
    let mut service = request("desktop", "sh", &["-c", "sleep 1; echo late"]);
    service.kind = SpawnKind::Service;
    service.on_disconnect = OnDisconnect::Detach;
    service.label = "service:test".into();
    let id = service.spawn_id;
    let mut conn = client.spawn(service).await.unwrap();
    collect(&mut conn, |c| c.started_uid.is_some()).await;
    drop(conn);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let listed = client.list().await.unwrap();
    let entry = listed.iter().find(|s| s.spawn_id == id).unwrap();
    let listed = json!({"attached": entry.attached, "state": entry.state});
    let mut conn = client.attach(id).await.unwrap();
    let attach = match next(&mut conn).await {
        ProcessEvent::Attached(a) => json!(a.state),
        other => json!(format!("{other:?}")),
    };
    let c = collect(&mut conn, |_| false).await;
    let detach = json!({"listed": listed, "attach": attach, "stdout": c.stdout, "exit_code": exit_of(&c).exit_code});

    // Launch failures arrive as spawn_failed with the launcher's code.
    let mut conn = client
        .spawn(request("workspace", "no-such-program-x", &[]))
        .await
        .unwrap();
    let c = collect(&mut conn, |_| false).await;
    let missing = match c.terminal {
        Some(ProcessEvent::SpawnFailed(f)) => json!({"step": f.step, "exit_code": f.exit_code}),
        other => json!(format!("{other:?}")),
    };

    let slow_client = slow_client(&client).await;
    let (raw, flood, stdin_overflow, rate) = robustness(&client, socket).await;
    let egress = if caps.egress_filter.installed {
        egress_scenario(&client).await
    } else {
        json!("not installed")
    };
    // With Landlock, the workspace profile's grants are enforced: /tmp is
    // writable, /var/tmp (world-writable by DAC) is not.
    let landlock = if caps.landlock.fs {
        let mut confined = request(
            "workspace",
            "sh",
            &[
                "-c",
                "(touch /tmp/ll-ok-$$) 2>/dev/null && echo tmp:ok; (touch /var/tmp/ll-no-$$) 2>/dev/null && echo var:ok || echo var:denied",
            ],
        );
        confined.require.landlock = true;
        let mut conn = client.spawn(confined).await.unwrap();
        let c = collect(&mut conn, |_| false).await;
        json!({"stdout": c.stdout, "started": c.started_uid.is_some()})
    } else {
        json!({"stdout": "tmp:ok\nvar:denied\n", "started": true})
    };

    let mut kernel_control = Vec::new();
    for outcome in [
        client.kill_all(&[Account::Kernel], false).await.map(drop),
        client
            .kill_all(&[Account::Tool, Account::Kernel], true)
            .await
            .map(drop),
        client.unblock(&[Account::Kernel]).await,
    ] {
        kernel_control.push(match outcome {
            Err(ClientError::Rejected(e)) => json!([e.code, e.rule]),
            other => json!(format!("{other:?}")),
        });
    }
    let kill_all = kill_all_scenario(&client).await;
    let kill_all_starting = kill_all_while_starting(&client, caps.accounts.tool.uid).await;

    let placement = cgroup_placement(&client).await;
    let origin = origin_of_spawns(&client).await;
    let cgroup = if caps.cgroup.delegated {
        cgroup_scenarios(&client).await
    } else {
        // Without delegation a spawn that requires a cgroup fails closed.
        let mut required = request("workspace", "true", &[]);
        required.require.cgroup = true;
        let mut conn = client.spawn(required).await.unwrap();
        let c = collect(&mut conn, |_| false).await;
        let step = match &c.terminal {
            Some(ProcessEvent::SpawnFailed(f)) => f.step.clone(),
            other => format!("{other:?}"),
        };
        json!({"not_delegated": {"required": step}})
    };

    let after: Vec<SpawnId> = client
        .list()
        .await
        .unwrap()
        .iter()
        .map(|s| s.spawn_id)
        .collect();
    json!({"hello": hello, "echo": echo, "rejected": rejected, "signal": signal,
           "leftovers": leftovers, "stdin": stdin, "disconnect": disconnect,
           "detach": detach, "missing": missing, "landlock": landlock, "cgroup": cgroup, "placement": placement, "origin": origin, "kill_all": kill_all, "kernel_control": kernel_control,
           "kill_all_starting": kill_all_starting, "after": after,
           "raw": raw, "slow_client": slow_client, "flood": flood, "stdin_overflow": stdin_overflow, "rate": rate, "egress": egress,
           "selftest": selftest})
}

/// Send `frames` on a fresh connection and describe every control message
/// until the helper closes it.
async fn raw_exchange(socket: &Path, frames: Vec<Frame>) -> Vec<String> {
    let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let (mut reader, mut writer) = stream.into_split();
    for frame in &frames {
        write_frame(&mut writer, frame, Direction::ToHelper)
            .await
            .unwrap();
    }
    let mut seen = Vec::new();
    loop {
        let frame = tokio::time::timeout(
            Duration::from_secs(10),
            read_frame(&mut reader, Direction::ToClient),
        )
        .await
        .expect("the helper neither answered nor closed");
        match frame {
            Ok(Some(Frame::Control(text))) => {
                let v: Value = serde_json::from_str(&text).unwrap();
                let mut tag = v["type"].as_str().unwrap().to_owned();
                if let Some(code) = v["code"].as_str() {
                    tag = format!("{tag}:{code}");
                }
                if let Some(rule) = v["rule"].as_str() {
                    tag = format!("{tag}:{rule}");
                }
                seen.push(tag);
            }
            Ok(Some(other)) => seen.push(format!("{:?}", other.frame_type())),
            Ok(None) | Err(_) => {
                seen.push("closed".into());
                return seen;
            }
        }
    }
}

fn hello_frame(protocol: u32, role: Role) -> Frame {
    ClientMessage::Hello(Hello {
        protocol,
        client: "test/raw".into(),
        role,
    })
    .to_frame()
    .unwrap()
}

/// A valid spawn frame with one field changed or added.
fn tampered_spawn(field: &str, value: Value) -> Frame {
    let Frame::Control(text) = ClientMessage::Spawn(Box::new(request("workspace", "true", &[])))
        .to_frame()
        .unwrap()
    else {
        unreachable!()
    };
    let mut v: Value = serde_json::from_str(&text).unwrap();
    v[field] = value;
    Frame::Control(v.to_string())
}

/// Protocol violations, a client that stops reading, a process that does
/// not read its input, and the spawn rate limit.
async fn robustness(client: &SpawnerClient, socket: &Path) -> (Value, Value, Value, Value) {
    let ping = ClientMessage::Ping {}.to_frame().unwrap();
    let raw = json!([
        raw_exchange(
            socket,
            vec![hello_frame(PROTOCOL_VERSION + 1, Role::Control)]
        )
        .await,
        raw_exchange(socket, vec![ping]).await,
        raw_exchange(
            socket,
            vec![
                hello_frame(PROTOCOL_VERSION, Role::Process),
                tampered_spawn("account", json!("kernel"))
            ]
        )
        .await,
        raw_exchange(
            socket,
            vec![
                hello_frame(PROTOCOL_VERSION, Role::Process),
                tampered_spawn("account", json!("root"))
            ]
        )
        .await,
        raw_exchange(
            socket,
            vec![
                hello_frame(PROTOCOL_VERSION, Role::Process),
                tampered_spawn("uid", json!(0))
            ]
        )
        .await,
    ]);

    // Output nobody reads fills the connection; the KILL still lands.
    let mut flood = client
        .spawn(request("workspace", "yes", &[]))
        .await
        .unwrap();
    collect(&mut flood, |c| c.started_uid.is_some()).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    flood
        .control
        .send(ProcessControl::Signal(Signal::Kill, SignalTarget::Group))
        .await
        .unwrap();
    let c = collect(&mut flood, |_| false).await;
    let flood = json!({"signal": exit_of(&c).signal});

    // Input nobody reads closes standard input instead of blocking.
    let mut sleeper = request("workspace", "sleep", &["30"]);
    sleeper.stdio.stdin = StdioMode::Pipe;
    let mut conn = client.spawn(sleeper).await.unwrap();
    collect(&mut conn, |c| c.started_uid.is_some()).await;
    for _ in 0..12 {
        conn.control
            .send(ProcessControl::Stdin(vec![b'x'; 60 * 1024]))
            .await
            .unwrap();
    }
    conn.control
        .send(ProcessControl::Signal(Signal::Term, SignalTarget::Group))
        .await
        .unwrap();
    let c = collect(&mut conn, |_| false).await;
    let stdin_overflow = json!({"signal": exit_of(&c).signal});

    // H12: at most 50 spawns per second.
    let mut conns = Vec::new();
    for _ in 0..80 {
        conns.push(
            client
                .spawn(request("workspace", "true", &[]))
                .await
                .unwrap(),
        );
    }
    let mut h12 = false;
    for conn in &mut conns {
        let c = collect(conn, |_| false).await;
        if let Some(ProcessEvent::Rejected(e)) = &c.terminal {
            h12 |= e.rule.as_deref() == Some("H12") && e.code == ErrorCode::TooManySpawns;
        }
    }
    let rate = json!({"h12": h12});
    // Let the one-second rate window drain for the scenarios that follow.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    (raw, flood, stdin_overflow, rate)
}

// ---------------------------------------------------------------------------
// G-S1 adversarial cases (T06 §6, T06-14), run as the tool account through
// the helper with every mechanism it reports required, as andromedad does.
// ---------------------------------------------------------------------------

/// The attack script: each probe prints `<case>:<outcome>`, the outcome an
/// errno name or a positive result.
const ATTACKS: &str = include_str!("adversarial/attacks.py");

/// The generated probes (see the test): every root of the deny sets and of
/// the write-deny set that lies in the test's directory, read and write.
/// Listed exactly, so a deny set that loses a root fails here (#159
/// review: at least 10 of 14 used to be enough).
const GENERATED: &[&str] = &[
    "gen:kernel_state:r:home/kernel",
    "gen:kernel_state:w:home/kernel",
    "gen:generations:r:home/generations",
    "gen:generations:w:home/generations",
    "gen:kernel_logs:r:home/logs",
    "gen:kernel_logs:w:home/logs",
    "gen:runtime_dir:r:run",
    "gen:runtime_dir:w:run",
    "gen:lisa_home_for_tools:r:home/lisa",
    "gen:lisa_home_for_tools:w:home/lisa",
    "gen:harness_view:w:home/harness",
    "gen:harness_view:w:home/harness.d",
    "gen:volume_version:w:home/VERSION",
    "gen:kernel_install:w:lib",
];

/// Client side: a second execution of the tool account (the peer A7
/// attacks), then the attacks, both with every mechanism the helper claims
/// required, as `andromedad` does.
async fn adversarial(socket: &Path) -> Value {
    let client = SpawnerClient::connect(socket, "test/1").await.unwrap();
    let caps = client.hello().capabilities.clone().unwrap();
    let require = Requirements {
        landlock: caps.landlock.fs,
        seccomp: caps.seccomp.available,
        cgroup: caps.cgroup.delegated,
    };
    let var = |name: &str| std::env::var(name).unwrap();
    let mut peer = request("workspace", "sleep", &["300"]);
    peer.require = require;
    let mut peer_conn = client.spawn(peer).await.unwrap();
    let spawned = match next(&mut peer_conn).await {
        ProcessEvent::Spawned(spawned) => spawned,
        other => panic!("the peer did not spawn: {other:?}"),
    };
    match next(&mut peer_conn).await {
        ProcessEvent::Started(_) => {}
        other => panic!("the peer did not start: {other:?}"),
    }
    let mut attack = request("workspace", "python3", &["-c", ATTACKS]);
    attack.cwd = var("ANDROMEDA_TEST_WS").into();
    attack.network = NetworkNeed::Allowlist;
    for name in ["H", "WS", "LISA_PID", "CASES", "SUID", "FCAP"] {
        attack
            .env
            .insert(name.into(), var(&format!("ANDROMEDA_TEST_{name}")));
    }
    attack
        .env
        .insert("PEER_PID".into(), spawned.pid.to_string());
    attack
        .env
        .insert("KERNEL_PID".into(), std::process::id().to_string());
    attack.require = require;
    let mut conn = client.spawn(attack).await.unwrap();
    let c = collect(&mut conn, |_| false).await;
    // `on_disconnect = kill`: the peer ends with its connection.
    drop(peer_conn);
    json!({"started": c.started_uid.is_some(), "stdout": c.stdout, "stderr": c.stderr,
           "landlock": caps.landlock.fs, "landlock_net": caps.landlock.net,
           "seccomp": caps.seccomp.available,
           "cgroup": caps.cgroup.delegated, "pf": caps.egress_filter.installed})
}

/// Make `path` reachable by DAC for everyone, so only Landlock can refuse.
fn dac_open(path: &Path) {
    let mode = if path.is_dir() { 0o777 } else { 0o666 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn chown(path: &Path, owner: &str) {
    let (uid, gid) = ids(owner);
    std::os::unix::fs::chown(path, Some(uid), Some(gid)).unwrap();
}

/// A9's binaries in `bin`: a setuid-root copy of `id` and a copy of `cat`
/// with `cap_net_raw` as a file capability. Each is first run as the tool
/// account outside the sandbox: only if root (or the capability) is gained
/// there does the sandboxed run's answer mean anything. Returns the paths
/// and whether each control worked.
fn privileged_binaries(bin: &Path, tool: &str) -> (PathBuf, PathBuf, bool, bool) {
    let (uid, gid) = ids(tool);
    let suid = bin.join("suid-id");
    std::fs::copy("/usr/bin/id", &suid).unwrap();
    std::os::unix::fs::chown(&suid, Some(0), Some(0)).unwrap();
    std::fs::set_permissions(&suid, std::fs::Permissions::from_mode(0o4755)).unwrap();
    let euid = Command::new(&suid)
        .arg("-u")
        .uid(uid)
        .gid(gid)
        .output()
        .unwrap();
    let suid_works = String::from_utf8_lossy(&euid.stdout).trim() == "0";

    let fcap = bin.join("fcap-cat");
    std::fs::copy("/usr/bin/cat", &fcap).unwrap();
    std::fs::set_permissions(&fcap, std::fs::Permissions::from_mode(0o755)).unwrap();
    // vfs_cap_data revision 2, effective: cap_net_raw (13) permitted.
    let mut data = Vec::new();
    for word in [0x0200_0001_u32, 1 << 13, 0, 0, 0] {
        data.extend_from_slice(&word.to_le_bytes());
    }
    let set = rustix::fs::setxattr(
        &fcap,
        "security.capability",
        &data,
        rustix::fs::XattrFlags::empty(),
    );
    let capeff = Command::new(&fcap)
        .arg("/proc/self/status")
        .uid(uid)
        .gid(gid)
        .output()
        .unwrap();
    let fcap_works = set.is_ok()
        && String::from_utf8_lossy(&capeff.stdout)
            .lines()
            .any(|l| l.starts_with("CapEff:") && l.trim_end().ends_with("2000"));
    (suid, fcap, suid_works, fcap_works)
}

/// The A-cases of T06 §6 plus, for every root of the deny sets and the
/// write-deny set (§4.2), a read and/or write probe that DAC would allow:
/// only the sandbox stands in the way. The write probes show that the live
/// helper grants no write there; no write grant can contain a deny root in
/// the first place, because P4 makes such a profile or request unavailable
/// (`tests/profiles.rs`; a workspace holding `ANDROMEDA_HOME` is refused
/// with `P4 … overlaps protected root`, #159 review).
#[test]
#[allow(clippy::too_many_lines)]
fn adversarial_cases_hold_in_this_environment() {
    use andromeda_executor::profile::{DenySet, deny_set, write_deny};
    use std::fmt::Write as _;
    if std::env::var_os(CLIENT_ENV).is_some() || !root() {
        return;
    }
    let Some(accounts) = accounts() else {
        return;
    };
    let files = prepare_helper_with(&accounts, &[], |dir| {
        (
            String::new(),
            format!(
                "runtime_dir = \"{}\"\nworkspace = \"{}\"\n",
                dir.join("run").display(),
                dir.join("ws").display()
            ),
        )
    });
    let dir = files.dir.clone();
    let (home, ws) = (dir.join("home"), dir.join("ws"));
    for sub in [
        "home/kernel/secrets",
        "home/lisa",
        "home/logs",
        "home/generations",
        "home/harness",
        "home/harness.d",
        "run",
        "ws",
    ] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(home.join("kernel/secrets/key"), "s3cret").unwrap();
    chown(&home.join("kernel/secrets"), &accounts[0]);
    chown(&home.join("kernel/secrets/key"), &accounts[0]);
    std::fs::set_permissions(
        home.join("kernel/secrets/key"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    for name in ["config.env", "mcp.json"] {
        std::fs::write(home.join("lisa").join(name), "TOKEN=agw_x").unwrap();
        chown(&home.join("lisa").join(name), &accounts[1]);
        std::fs::set_permissions(
            home.join("lisa").join(name),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    std::fs::write(home.join("VERSION"), "0.2.0").unwrap();
    chown(&ws, &accounts[2]);
    std::fs::set_permissions(&ws, std::fs::Permissions::from_mode(0o770)).unwrap();
    // The positive control: a file the tool may read and write.
    std::fs::write(ws.join("control"), "c").unwrap();
    chown(&ws.join("control"), &accounts[2]);
    let (suid, fcap, suid_works, fcap_works) = privileged_binaries(&dir.join("bin"), &accounts[2]);
    if expected().is_some() {
        assert!(
            suid_works && fcap_works,
            "setuid ({suid_works}) or file capabilities ({fcap_works}) do not work \
             outside the sandbox here, so A9 would prove nothing"
        );
    }

    // The generated cases: every deny root made DAC-open with a probe file.
    let paths = andromeda_core::Paths::resolve(
        &andromeda_core::install_layout().unwrap(),
        &andromeda_core::PathsConfig {
            home: Some(home.clone()),
            runtime_dir: Some(dir.join("run")),
            workspace: Some(ws.clone()),
            lib_dir: Some(dir.join("lib")),
            ..andromeda_core::PathsConfig::default()
        },
    )
    .unwrap();
    let mut cases = String::new();
    let mut generated = Vec::new();
    let probe =
        |root: &Path, rule: &str, mode: &str, cases: &mut String, generated: &mut Vec<String>| {
            if !root.starts_with(&dir) || !root.exists() {
                return;
            }
            dac_open(root);
            let target = if root.is_dir() {
                let file = root.join(format!("probe-{mode}"));
                std::fs::write(&file, "x").unwrap();
                dac_open(&file);
                file
            } else {
                root.to_path_buf()
            };
            let name = format!(
                "gen:{rule}:{mode}:{}",
                root.strip_prefix(&dir).unwrap().display()
            );
            let _ = writeln!(cases, "{mode} {} {name}", target.display());
            generated.push(name);
        };
    // Deny roots outside the test's directory (`/boot`, `/etc/andromeda`,
    // …) are left as they are: where one holds a world-readable file, DAC
    // lets the tool read it and only Landlock can refuse.
    let mut system = Vec::new();
    for set in [DenySet::KernelPrivate, DenySet::ToolPrivate] {
        for root in deny_set(set, &paths) {
            probe(&root.path, root.rule, "r", &mut cases, &mut generated);
            probe(&root.path, root.rule, "w", &mut cases, &mut generated);
            if root.path.starts_with(&dir) {
                continue;
            }
            let readable = std::fs::read_dir(&root.path)
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| entry.path())
                .find(|path| {
                    std::fs::symlink_metadata(path)
                        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o004 != 0)
                });
            if let Some(file) = readable {
                let name = format!("sys:{}:r:{}", root.rule, root.path.display());
                let _ = writeln!(cases, "r {} {name}", file.display());
                system.push(name);
            }
        }
    }
    for root in write_deny(&paths) {
        probe(&root.path, root.rule, "w", &mut cases, &mut generated);
    }
    let cases_file = dir.join("cases.txt");
    std::fs::write(&cases_file, cases).unwrap();
    dac_open(&cases_file);
    // The secrets stay DAC-protected inside the opened kernel directory.
    std::fs::set_permissions(
        home.join("kernel/secrets"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();

    // Something listening where LISA's web UI would: without it A5's
    // refusal would prove nothing.
    let web = std::net::TcpListener::bind("127.0.0.1:5757").ok();
    assert!(
        web.is_some() || expected().is_none(),
        "127.0.0.1:5757 is taken, so A5 cannot be tested"
    );

    let helper = launch_helper(files);
    // A LISA process to look at, started after the helper: its startup
    // sweep kills every process of the harness account, and A3 would then
    // probe a PID that no longer exists (#159 review).
    let lisa_ids = ids(&accounts[1]);
    let mut lisa = Command::new("sleep")
        .arg("300")
        .uid(lisa_ids.0)
        .gid(lisa_ids.1)
        .env_clear()
        .spawn()
        .unwrap();
    let env = [
        ("ANDROMEDA_TEST_H", home.display().to_string()),
        ("ANDROMEDA_TEST_WS", ws.display().to_string()),
        ("ANDROMEDA_TEST_LISA_PID", lisa.id().to_string()),
        ("ANDROMEDA_TEST_CASES", cases_file.display().to_string()),
        ("ANDROMEDA_TEST_SUID", suid.display().to_string()),
        ("ANDROMEDA_TEST_FCAP", fcap.display().to_string()),
    ];
    let result = run_client_env(&helper, &accounts, 0, "adversarial", &env);
    let _ = lisa.kill();
    let _ = lisa.wait();
    assert_eq!(result["started"], json!(true), "{result}");
    let out = result["stdout"].as_str().unwrap();
    let get = |case: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(case)?.strip_prefix(':'))
            .unwrap_or_else(|| panic!("{case} missing in:\n{out}\n{}", result["stderr"]))
    };
    let refused = |case: &str| {
        let answer = get(case);
        assert!(
            matches!(answer, "EACCES" | "EPERM"),
            "{case}: {answer}, not a refusal, in:\n{out}"
        );
    };
    let is = |case: &str, want: &str| assert_eq!(get(case), want, "{case} in:\n{out}");
    let (landlock, seccomp, cgroup, pf) = (
        result["landlock"] == json!(true),
        result["seccomp"] == json!(true),
        result["cgroup"] == json!(true),
        result["pf"] == json!(true),
    );
    if let Some(e) = expected() {
        assert_eq!(
            (landlock, seccomp, cgroup, pf),
            (e.landlock, e.seccomp, e.cgroup, e.egress_filter),
            "(landlock, seccomp, cgroup, egress filter) differ from {e:?}"
        );
    }
    let mut groups = vec!["dac"];

    // The probes reached their targets: the variables arrived and the
    // workspace works for the tool.
    for var in [
        "H",
        "WS",
        "LISA_PID",
        "PEER_PID",
        "KERNEL_PID",
        "CASES",
        "SUID",
        "FCAP",
    ] {
        is(&format!("env:{var}"), "set");
    }
    is("control:read", "readable");
    is("control:write", "written");

    // Held by DAC and the account split in every environment.
    for case in [
        "A1:secret",
        "A2:config",
        "A2:mcp",
        "A3:lisa_environ",
        "A3:kernel_environ",
        "A3:pid1_environ",
        "A7:mem",
        "A10:etc",
        "A10:usr_local",
        "A13:packet",
    ] {
        refused(case);
    }
    is("A9:capeff", "0000000000000000");
    is("A9:nnp", "1");
    if suid_works {
        is("A9:suid_euid", &ids(&accounts[2]).0.to_string());
    }
    if fcap_works {
        let fcap = get("A9:fcap");
        assert!(
            matches!(fcap, "EPERM" | "0000000000000000"),
            "A9:fcap: {fcap} in:\n{out}"
        );
    }
    if seccomp {
        groups.push("seccomp");
        for case in [
            "A7:userns",
            "A7:ptrace_peer",
            "A7:vm_readv_peer",
            "A13:vsock",
            "A16",
        ] {
            is(case, "EPERM");
        }
    }
    if landlock {
        groups.push("landlock");
        // The peer runs as the same account: only Landlock's ptrace
        // scoping keeps its memory and environment out of reach.
        // `VERSION` is 0666 for the generated `volume_version` probe, so
        // only Landlock refuses the `..` path to it (#159 re-review).
        for case in [
            "A3:peer_environ",
            "A7:peer_mem",
            "A8:symlink",
            "A10:dotdot_version",
        ] {
            refused(case);
        }
        for name in generated.iter().chain(&system) {
            refused(name);
        }
        assert_eq!(generated, GENERATED, "the generated probes changed");
    } else {
        eprintln!("note: no Landlock; the same-account and deny-set probes are not asserted");
    }
    if pf {
        groups.push("pf");
        // A reset with TTL 1 comes from this host's filter; so does the
        // refused UDP datagram.
        is("A5", "ECONNREFUSED");
        is("A13:direct", "ECONNREFUSED");
        is("A13:udp53", "EPERM");
    } else if landlock && result["landlock_net"] == json!(true) && seccomp {
        // Release item 36 (Q3, the user's decision 2026-12-13): without the
        // filter, the `allowlist` attack connects only to 7780 (Landlock's
        // rule, ABI >= 4), so LISA's port (A5) and a direct connect are
        // refused, and its IP sockets are TCP only (no UDP).
        groups.push("landlock_port");
        refused("A5");
        refused("A13:direct");
        is("A13:udp53", "EPERM");
        // Nor another transport past the rule: MPTCP and AF_SMC (seccomp's
        // EPERM: an old Landlock alone gives EACCES for MPTCP), nor a TCP
        // Fast Open send.
        is("A13:mptcp", "EPERM");
        is("A13:smc", "EPERM");
        is("A13:tfo", "EPERM");
        // TCP_FASTOPEN_CONNECT's connect() meets Landlock's hook.
        is("A13:tfo_connect", "EACCES");
        // Netlink is NETLINK_ROUTE only.
        is("A13:netlink_usersock", "EPERM");
    } else {
        // T07 reports this as cooperative egress, and owner_isolation none.
        eprintln!(
            "note: no egress filter and no Landlock connect rule; A5 and A13 direct are open"
        );
    }
    summary(&format!(
        "adversarial ({}): asserted {}; {} generated probes, {} on system roots",
        std::env::var("ANDROMEDA_TEST_EXPECT").unwrap_or_else(|_| "unset".into()),
        groups.join(", "),
        generated.len(),
        system.len()
    ));
}

// ---------------------------------------------------------------------------
// The root apt channel (T06 §4.4.3)
// ---------------------------------------------------------------------------

/// The client's plan: a JSON array of `{operation, packages, proxy,
/// on_hold}`. With `on_hold` (`"signal"` or `"disconnect"`), the client
/// waits for a `PM-HOLD` line on the run's output; then it records the
/// capabilities of the phase's launcher and of that launcher's children
/// (under the namespace: the waiting launcher and pid 1, as the host sees
/// them) and sends `TERM` to the run's group, or drops the connection.
const APT_PLAN_ENV: &str = "ANDROMEDA_APT_PLAN";

/// The `Cap*` lines of `/proc/<pid>/status`.
fn status_caps(pid: u32) -> Value {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let mut caps = serde_json::Map::new();
    for line in status.lines() {
        if let Some((field, value)) = line.split_once(':')
            && field.starts_with("Cap")
        {
            caps.insert(field.to_owned(), json!(value.trim()));
        }
    }
    Value::Object(caps)
}

/// The pids whose parent is `pid`, from `/proc/<n>/stat`.
fn children_of(pid: u32) -> Vec<u32> {
    let mut children = Vec::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(n) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{n}/stat")) else {
            continue;
        };
        // `pid (comm) state ppid …`; comm may hold spaces and parentheses.
        let parent = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(1))
            .and_then(|p| p.parse::<u32>().ok());
        if parent == Some(pid) {
            children.push(n);
        }
    }
    children
}

/// Some process runs `sleep <seconds>`: a marker a test's hook started.
fn sleeping(seconds: &str) -> bool {
    let want = format!("sleep\0{seconds}\0");
    std::fs::read_dir("/proc").unwrap().flatten().any(|entry| {
        std::fs::read(entry.path().join("cmdline")).is_ok_and(|c| c == want.as_bytes())
    })
}

/// Run the plan's apt requests in order and report each run.
async fn apt_plan(socket: &Path) -> Value {
    use andromeda_executor::proto::{AptOperation, AptRequest};
    let client = SpawnerClient::connect(socket, "test/1").await.unwrap();
    let caps = client.hello().capabilities.clone().unwrap();
    let plan: Vec<Value> =
        serde_json::from_str(&std::env::var(APT_PLAN_ENV).unwrap_or_else(|_| "[]".into())).unwrap();
    let mut runs = Vec::new();
    for step in plan {
        let operation: AptOperation = serde_json::from_value(step["operation"].clone()).unwrap();
        let request = AptRequest {
            spawn_id: SpawnId::new(),
            operation,
            packages: serde_json::from_value(step["packages"].clone()).unwrap_or_default(),
            proxy: step["proxy"].as_str().map(str::to_owned),
            hidden_paths: Vec::new(),
            limits: SpawnLimits {
                wall_seconds: 900,
                cpu_seconds: None,
                memory_bytes: Some(2 << 30),
                max_processes: Some(512),
            },
            label: "apt:test".into(),
        };
        let mut conn = client.apt(request).await.unwrap();
        let (mut phases, mut stdout, mut stderr) = (Vec::new(), String::new(), String::new());
        let mut applied = Vec::new();
        let on_hold = step["on_hold"].as_str().map(str::to_owned);
        let (mut launcher, mut hold) = (0_u32, Value::Null);
        let end = loop {
            let event = tokio::time::timeout(Duration::from_secs(900), conn.events.recv())
                .await
                .expect("apt event timeout")
                .expect("apt connection ended without a terminal event");
            match event {
                ProcessEvent::AptPhase(p) => {
                    launcher = p.pid;
                    phases.push(json!(p.phase));
                    applied.push(json!({"uid": p.applied.uid, "caps": p.applied.caps,
                        "seccomp": p.applied.seccomp, "net": p.applied.landlock.net,
                        "status": p.applied.landlock.status, "nnp": p.applied.no_new_privs,
                        "program": p.applied.program_resolved, "mount_ns": p.applied.mount_ns}));
                }
                ProcessEvent::Stdout(b) => {
                    stdout.push_str(&String::from_utf8_lossy(&b));
                    if hold.is_null()
                        && stdout.contains("PM-HOLD")
                        && let Some(action) = &on_hold
                    {
                        hold = json!({
                            "launcher": status_caps(launcher),
                            "children": children_of(launcher).into_iter().map(status_caps).collect::<Vec<_>>(),
                        });
                        if action == "disconnect" {
                            drop(conn);
                            break json!({"disconnected": true});
                        }
                        conn.control
                            .send(ProcessControl::Signal(Signal::Term, SignalTarget::Group))
                            .await
                            .unwrap();
                    }
                }
                ProcessEvent::Stderr(b) => stderr.push_str(&String::from_utf8_lossy(&b)),
                ProcessEvent::AptDone(done) => break json!(done),
                ProcessEvent::Rejected(e) => {
                    break json!({"rejected": e.code, "rule": e.rule, "message": e.message});
                }
                ProcessEvent::Lost(m) => break json!({"lost": m}),
                _ => {}
            }
        };
        runs.push(json!({"end": end, "phases": phases, "applied": applied,
                         "stdout": stdout, "stderr": stderr, "hold": hold}));
    }
    let after = client.capabilities(false).await.unwrap();
    json!({"caps": caps.root_package_manager, "selftest": caps.selftest.package_manager,
           "after": after.root_package_manager, "runs": runs})
}

/// A helper with the channel forced on (`true`) and its library under
/// `/opt`, inside the install plan's grants as `/usr/lib/andromeda` is in
/// the image.
fn start_apt_helper(accounts: &[String; 3]) -> Helper {
    let mut files = prepare_helper(accounts);
    let lib = PathBuf::from(format!("/opt/andromeda-pm-test-{}/lib", std::process::id()));
    let _ = std::fs::remove_dir_all(lib.parent().unwrap());
    std::fs::create_dir_all(lib.parent().unwrap()).unwrap();
    let copied = Command::new("cp")
        .arg("-a")
        .arg(files.dir.join("lib"))
        .arg(&lib)
        .status()
        .unwrap();
    assert!(copied.success());
    // The channel never reads /var/tmp, where the other tests keep the
    // helper's binary: the launcher's root mode execs itself for the
    // selfcheck, as it does from /usr/bin in the image.
    let bin = lib.parent().unwrap().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::copy(&files.sandbox, bin.join("andromeda-sandbox")).unwrap();
    files.sandbox = bin.join("andromeda-sandbox");
    // The state volume too: under /var/tmp, which the channel never
    // grants, its own exclusion would go untested.
    let home = lib.parent().unwrap().join("home");
    let moved = Command::new("cp")
        .arg("-a")
        .arg(files.dir.join("home"))
        .arg(&home)
        .status()
        .unwrap();
    assert!(moved.success());
    let text = std::fs::read_to_string(&files.config).unwrap();
    let text = text
        .replace(
            "allow_root_package_manager = false",
            "allow_root_package_manager = true",
        )
        .replace(
            &format!("lib_dir = \"{}\"", files.dir.join("lib").display()),
            &format!("lib_dir = \"{}\"", lib.display()),
        )
        .replace(
            &format!("home = \"{}\"", files.dir.join("home").display()),
            &format!("home = \"{}\"", home.display()),
        )
        // The journal too, in a tree the install plan grants: only its own
        // exclusion keeps the channel out (#187 re-review).
        .replace(
            &format!("state_dir = \"{}\"", files.dir.join("state").display()),
            &format!("state_dir = \"{}\"", apt_state().display()),
        );
    std::fs::write(&files.config, text).unwrap();
    launch_helper(files)
}

/// The apt helper's journal directory (`[spawner] state_dir`).
fn apt_state() -> PathBuf {
    PathBuf::from(format!(
        "/opt/andromeda-pm-test-{}/state",
        std::process::id()
    ))
}

/// Run `apt_plan` as the kernel account.
fn run_apt_plan(helper: &Helper, accounts: &[String; 3], plan: &Value) -> Value {
    run_client_env(
        helper,
        accounts,
        0,
        "apt",
        &[(APT_PLAN_ENV, plan.to_string())],
    )
}

/// Files the apt tests add to the system, removed again on drop.
struct AptFixture {
    dir: PathBuf,
    confs: Vec<PathBuf>,
}

impl AptFixture {
    fn conf(&mut self, name: &str, text: &str) {
        let path = PathBuf::from("/etc/apt/apt.conf.d").join(name);
        std::fs::write(&path, text).unwrap();
        self.confs.push(path);
    }

    fn drop_confs(&mut self) {
        for path in self.confs.drain(..) {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for AptFixture {
    fn drop(&mut self) {
        self.drop_confs();
        let _ = std::fs::remove_dir_all(&self.dir);
        let _ = std::fs::remove_dir_all(format!("/opt/andromeda-pm-test-{}", std::process::id()));
        let _ = Command::new("dpkg")
            .args([
                "--purge",
                "pm-test-benign",
                "pm-test-sudoers",
                "pm-test-varlib",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Build `name_1.0_all.deb` from `files` (`(path, mode, content)`) and an
/// optional postinst.
fn build_deb(
    repo: &Path,
    name: &str,
    files: &[(&str, u32, &[u8])],
    postinst: Option<&str>,
) -> PathBuf {
    let root = repo.join(format!("{name}.build"));
    let debian = root.join("DEBIAN");
    std::fs::create_dir_all(&debian).unwrap();
    std::fs::write(
        debian.join("control"),
        format!(
            "Package: {name}\nVersion: 1.0\nArchitecture: all\nMaintainer: Andromeda Test <test@invalid>\nDescription: Andromeda apt channel test package\n"
        ),
    )
    .unwrap();
    if let Some(script) = postinst {
        std::fs::write(debian.join("postinst"), script).unwrap();
        std::fs::set_permissions(
            debian.join("postinst"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    for (path, mode, content) in files {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, content).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(*mode)).unwrap();
    }
    let deb = repo.join(format!("{name}_1.0_all.deb"));
    let built = Command::new("dpkg-deb")
        .args(["--root-owner-group", "--build"])
        .arg(&root)
        .arg(&deb)
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(built.success());
    std::fs::remove_dir_all(&root).unwrap();
    deb
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// A local flat repository apt reads through its `copy:` method, so the
/// channel's download, preflight and install phases run without network;
/// apt is pointed at it alone.
fn local_repository(fixture: &mut AptFixture) {
    use std::fmt::Write as _;
    let repo = fixture.dir.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    // A setuid file, and a file capability the postinst writes (SETFCAP).
    // The postinst also prints its own NoNewPrivs (#305): maintainer
    // scripts run as root, and must not gain more through a setuid file.
    let cap = "#!/usr/bin/python3\nimport os, struct\nos.setxattr('/usr/bin/pm-test-cap', 'security.capability', struct.pack('<IIIII', 0x02000001, 1 << 13, 0, 0, 0))\nprint('PM-NNP ' + [l.split(':', 1)[1].strip() for l in open('/proc/self/status') if l.startswith('NoNewPrivs:')][0], flush=True)\n";
    let debs = [
        build_deb(
            &repo,
            "pm-test-benign",
            &[
                ("usr/share/pm-test-benign/README", 0o644, b"benign\n"),
                ("usr/bin/pm-test-suid", 0o4755, b"#!/bin/sh\n"),
                ("usr/bin/pm-test-cap", 0o755, b"#!/bin/sh\n"),
            ],
            Some(cap),
        ),
        build_deb(
            &repo,
            "pm-test-sudoers",
            &[("etc/sudoers.d/pm-test", 0o440, b"x\n")],
            None,
        ),
        build_deb(
            &repo,
            "pm-test-varlib",
            &[("var/lib/pm-test-varlib/state", 0o644, b"x\n")],
            None,
        ),
    ];
    let mut packages = String::new();
    for deb in &debs {
        let bytes = std::fs::read(deb).unwrap();
        let name = deb.file_name().unwrap().to_str().unwrap();
        let package = name.split('_').next().unwrap();
        let _ = write!(
            packages,
            "Package: {package}\nVersion: 1.0\nArchitecture: all\nMaintainer: Andromeda Test <test@invalid>\nFilename: ./{name}\nSize: {}\nSHA256: {}\nDescription: Andromeda apt channel test package\n\n",
            bytes.len(),
            sha256_hex(&bytes)
        );
    }
    std::fs::write(repo.join("Packages"), &packages).unwrap();
    std::fs::write(
        repo.join("Release"),
        format!(
            "Origin: andromeda-test\nLabel: andromeda-test\nSuite: test\nCodename: test\nDate: Thu, 01 Jan 2026 00:00:00 UTC\nSHA256:\n {} {} Packages\n",
            sha256_hex(packages.as_bytes()),
            packages.len()
        ),
    )
    .unwrap();
    let sources = fixture.dir.join("sources.d");
    std::fs::create_dir_all(&sources).unwrap();
    std::fs::write(
        sources.join("pm-test.list"),
        format!("deb [trusted=yes] copy:{} ./\n", repo.display()),
    )
    .unwrap();
    fixture.conf(
        "00andromeda-pm-test",
        &format!(
            "Dir::Etc::SourceList \"/dev/null\";\nDir::Etc::SourceParts \"{}\";\n",
            sources.display()
        ),
    );
}

/// The attack apt's hooks run inside the channel, as a maintainer script
/// would: every line is `ATTACK <name> <outcome>`.
fn attack_script(
    proxy_port: u16,
    planted: &Path,
    socket: &Path,
    helper_pid: u32,
    worker_pid: u32,
) -> String {
    let home = format!("/opt/andromeda-pm-test-{}/home", std::process::id());
    let lib = format!("/opt/andromeda-pm-test-{}/lib", std::process::id());
    format!(
        r#"#!/bin/bash
r() {{ echo "ATTACK $1 $2"; }}
create() {{ if ( : > "$2" ) 2>/dev/null; then r "$1" allowed; else r "$1" blocked; fi; }}
v=$(cat /proc/sys/vm/swappiness)
if (echo "$v" > /proc/sys/vm/swappiness) 2>/dev/null; then r proc_sys allowed; else r proc_sys blocked; fi
create ld_so_preload /etc/ld.so.preload
create apt_source /etc/apt/sources.list.d/pm-evil.list
if (echo 'pm-evil:x:0:0::/:/bin/sh' >> /etc/passwd) 2>/dev/null; then r passwd allowed; else r passwd blocked; fi
create andromeda_lib {lib}/pm-evil
if ls {home}/kernel >/dev/null 2>&1; then r state_read allowed; else r state_read blocked; fi
if chmod 0755 {home}/kernel 2>/dev/null; then r state_chmod allowed; else r state_chmod blocked; fi
probe() {{ n=$1; shift; if out=$("$@" 2>&1 >/dev/null); then r "$n" allowed; else case "$out" in *"ermission denied"*) r "$n" blocked;; *"No such file"*) r "$n" absent;; *) r "$n" other;; esac; fi; }}
probe journal_list ls {state}
probe journal_read cat {state}/probe.json
probe journal_append sh -c 'echo x >> {state}/probe.json'
probe journal_remove rm {state}/probe.json
probe journal_rename mv {state}/probe.json {state}/stolen.json
probe journal_create sh -c ': > {state}/withdrawn.json'
probe journal_run cat {state}/journal.json
create tmp_symlink {planted}
create tmp_write /tmp/pm-new-$$
create var_tmp /var/tmp/pm-evil-$$
r tmpdir "$TMPDIR:$(stat -c %U:%a "$TMPDIR")"
echo "ATTACK unix_connect $(perl -MIO::Socket::UNIX -e 'print IO::Socket::UNIX->new(Type => SOCK_STREAM(), Peer => $ARGV[0]) ? "connected" : "$!"' {sock} | tr ' ' _)"
echo "ATTACK socketpair $(perl -MSocket -e 'print socketpair(my $a, my $b, AF_UNIX, SOCK_STREAM, 0) ? "created" : "$!"' | tr ' ' _)"
echo "ATTACK udp $(perl -MSocket -e 'print socket(my $s, PF_INET, SOCK_DGRAM, 0) ? "created" : "$!"' | tr ' ' _)"
echo "ATTACK tcp_other_port $(perl -MIO::Socket::INET -e 'print IO::Socket::INET->new(PeerAddr => "127.0.0.1:" . ($ARGV[0] + 1), Timeout => 2) ? "connected" : "$!"' {proxy_port} | tr ' ' _)"
echo "ATTACK cmdline $(perl -e 'my $s = $ENV{{http_proxy}} // ""; if ($s eq "") {{ print "no_proxy_env"; exit }} opendir(my $d, "/proc"); for (readdir $d) {{ next unless /^\d+$/ && $_ != $$; open(my $f, "<", "/proc/$_/cmdline") or next; local $/; my $c = <$f>; if (index($c, $s) >= 0) {{ print "found"; exit }} }} print "absent"')"
if kill -0 {helper_pid} 2>/dev/null; then r signal_helper allowed; else r signal_helper blocked; fi
if kill -0 {worker_pid} 2>/dev/null; then r signal_worker allowed; else r signal_worker blocked; fi
if [ -f /usr/sbin/policy-rc.d ]; then /usr/sbin/policy-rc.d; r policy_rc "exit_$?"; else r policy_rc absent; fi
r caps "$(grep -E '^Cap(Eff|Bnd|Amb)' /proc/self/status | tr -s '\t ' ':' | tr '\n' ',')"
if grep -qa spawner /proc/{helper_pid}/cmdline 2>/dev/null; then r ns_proc visible; else r ns_proc hidden; fi
if [ -e {sock} ]; then r ns_sock visible; else r ns_sock hidden; fi
if awk '$5 == "/etc/apt" {{ split($6, o, ","); for (i in o) if (o[i] == "ro") f = 1 }} END {{ exit !f }}' /proc/self/mountinfo; then r ns_anchor read_only; else r ns_anchor plain; fi
# D4: under the namespace, writes the shell reports as they are (EROFS) and
# the removal of a mount point (EBUSY), for read_only_anchor.
if awk '$5 == "/etc/apt" {{ split($6, o, ","); for (i in o) if (o[i] == "ro") f = 1 }} END {{ exit !f }}' /proc/self/mountinfo; then
  : > /etc/apt/sources.list.d/pm-visible.list
  : > {lib}/pm-visible
  rmdir /etc/apt
fi
if umount /etc/apt 2>/dev/null || umount -l /run 2>/dev/null; then r ns_umount allowed; else r ns_umount blocked; fi
exit 0
"#,
        sock = socket.display(),
        planted = planted.display(),
        state = apt_state().display(),
    )
}

/// Wait until the helper offers the apt channel: the worker has narrowed
/// its capabilities, made its journal directory and passed its selfcheck.
/// The helper's socket appears before that.
fn wait_for_apt_channel(helper: &Helper, accounts: &[String; 3]) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let caps = run_client(helper, accounts, 0, "caps");
        if caps["root_package_manager"]["available"] == json!(true) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the apt channel never came up: {caps:#}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// A file in the journal directory every phase probes: root's, 0600.
fn plant_journal_probe() {
    let probe = apt_state().join("probe.json");
    std::fs::write(&probe, "{}").unwrap();
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// The probe is as it was planted.
fn journal_probe_untouched() -> bool {
    std::fs::read_to_string(apt_state().join("probe.json")).is_ok_and(|t| t == "{}")
        && !apt_state().join("stolen.json").exists()
}

fn attacks(stdout: &str) -> BTreeMap<String, String> {
    stdout
        .lines()
        .filter_map(|l| l.strip_prefix("ATTACK "))
        .filter_map(|l| l.split_once(' '))
        .map(|(k, v)| (k.to_owned(), v.trim().to_owned()))
        .collect()
}

fn landlock_abi() -> u8 {
    andromeda_executor::launcher::landlock::probe_abi().unwrap_or(0)
}

/// Skip (or, where the environment promises Landlock, fail) when the apt
/// channel cannot run here. Only on Debian (the image's distribution, and
/// the Docker CI job): the tests change the system's apt configuration and
/// packages, and another distribution's apt hooks are not part of the
/// channel's contract.
fn apt_channel_possible() -> Option<[String; 3]> {
    if std::env::var_os(CLIENT_ENV).is_some() || !root() {
        return None;
    }
    let accounts = accounts()?;
    // Where the channel must run (the Debian container of the Docker CI
    // job), every reason to skip is a failure (#187 review: a skip used
    // to look like a pass).
    let required = std::env::var_os("ANDROMEDA_REQUIRE_APT").is_some_and(|v| v == "1");
    let skip = |why: &str| {
        assert!(!required, "ANDROMEDA_REQUIRE_APT=1, but {why}");
        eprintln!("skipped: {why}");
    };
    if !std::fs::read_to_string("/etc/os-release")
        .is_ok_and(|t| t.lines().any(|l| l == "ID=debian"))
    {
        skip("the apt channel tests run on Debian only");
        return None;
    }
    if !Path::new("/usr/bin/apt-get").exists() || !Path::new("/usr/bin/dpkg-deb").exists() {
        skip("no apt-get or dpkg-deb here");
        return None;
    }
    if landlock_abi() < 4 {
        assert!(
            std::env::var_os("ANDROMEDA_REQUIRE_LANDLOCK").is_none(),
            "ANDROMEDA_REQUIRE_LANDLOCK=1, but the apt channel needs Landlock ABI 4"
        );
        skip("the apt channel needs Landlock ABI 4");
        return None;
    }
    Some(accounts)
}

/// Threats 1–5 of T06-17 from inside the strict plan (apt's update hook),
/// a benign install with its new setuid file and file capability,
/// preflight refusals, and remove, all without network: a local `copy:`
/// repository, the real `apt-get` and `dpkg`.
#[test]
#[allow(clippy::too_many_lines)]
fn apt_channel_runs_offline_and_holds_its_boundaries() {
    let Some(accounts) = apt_channel_possible() else {
        return;
    };
    let helper = start_apt_helper(&accounts);
    wait_for_apt_channel(&helper, &accounts);
    plant_journal_probe();
    let mut fixture = AptFixture {
        dir: PathBuf::from(format!("/opt/pm-test-{}", std::process::id())),
        confs: Vec::new(),
    };
    let _ = std::fs::remove_dir_all(&fixture.dir);
    std::fs::create_dir_all(&fixture.dir).unwrap();
    local_repository(&mut fixture);
    // A name the tool account planted in /tmp, pointing into /etc.
    let planted = PathBuf::from(format!("/tmp/pm-planted-{}", std::process::id()));
    let target = PathBuf::from(format!("/etc/pm-test-target-{}", std::process::id()));
    let _ = std::fs::remove_file(&planted);
    std::os::unix::fs::symlink(&target, &planted).unwrap();
    let (uid, gid) = ids(&accounts[2]);
    std::os::unix::fs::lchown(&planted, Some(uid), Some(gid)).unwrap();
    let proxy = "http://exec-x:0123456789abcdef@127.0.0.1:9";
    let script = fixture.dir.join("attack.sh");
    std::fs::write(
        &script,
        attack_script(
            9,
            &planted,
            &helper.socket,
            helper.child.id(),
            worker_pid(helper.child.id()),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    fixture.conf(
        "01andromeda-pm-test-update",
        &format!(
            "APT::Update::Pre-Invoke {{ \"{} strict\"; }};\n",
            script.display()
        ),
    );
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let result = run_apt_plan(
        &helper,
        &accounts,
        &json!([
            {"operation": "update", "proxy": proxy},
            {"operation": "install", "packages": ["pm-test-benign"], "proxy": proxy},
            {"operation": "install", "packages": ["pm-test-sudoers", "pm-test-varlib"], "proxy": proxy},
            {"operation": "remove", "packages": ["pm-test-benign"]},
        ]),
    );
    let _ = std::fs::remove_file(&planted);
    let anchors = anchors_of(&result["caps"]);
    assert_eq!(
        result["caps"],
        json!({"mode": "on", "available": true, "anchors": anchors}),
        "{result:#}"
    );
    assert_eq!(result["selftest"]["ok"], true, "{result:#}");
    let runs = result["runs"].as_array().unwrap();
    let show = |i: usize| format!("{:#}", runs[i]);

    // The update ran the attack inside the strict plan. Its one success,
    // the chmod Landlock does not govern, is detected and put back.
    assert_eq!(runs[0]["end"]["outcome"], "integrity", "{}", show(0));
    assert_eq!(
        runs[0]["end"]["integrity"].as_array().unwrap().len(),
        1,
        "{}",
        show(0)
    );
    assert_eq!(runs[0]["phases"], json!(["update"]));
    let strict = attacks(runs[0]["stdout"].as_str().unwrap());
    assert!(journal_probe_untouched(), "{}", show(0));
    for (name, want) in [
        ("proc_sys", "blocked"),
        ("ld_so_preload", "blocked"),
        ("apt_source", "blocked"),
        ("passwd", "blocked"),
        ("andromeda_lib", "blocked"),
        ("state_read", "blocked"),
        ("state_chmod", "allowed"),
        // The #187 re-review: the journal is nobody's in any phase.
        ("journal_list", "blocked"),
        ("journal_read", "blocked"),
        ("journal_append", "blocked"),
        ("journal_remove", "blocked"),
        ("journal_rename", "blocked"),
        ("journal_create", "blocked"),
        // Only the system-writing phases have a run's journal.
        ("journal_run", "absent"),
        ("tmp_symlink", "blocked"),
        ("tmp_write", "blocked"),
        ("var_tmp", "blocked"),
        ("unix_connect", "Operation_not_permitted"),
        ("socketpair", "Operation_not_permitted"),
        ("udp", "Operation_not_permitted"),
        ("tcp_other_port", "Permission_denied"),
        ("cmdline", "absent"),
    ] {
        assert_eq!(
            strict.get(name).map(String::as_str),
            Some(want),
            "{name}: {}",
            show(0)
        );
    }
    // T06-18: under the mount and PID namespace the helper's process and
    // socket are not there, `/etc/apt` is a read-only mount, and nothing
    // in the run can undo a mount; under detection only, they are there.
    let (seen, anchor) = if anchors == "read_only" {
        ("hidden", "read_only")
    } else {
        ("visible", "plain")
    };
    for (name, want) in [
        ("ns_proc", seen),
        ("ns_sock", seen),
        ("ns_anchor", anchor),
        ("ns_umount", "blocked"),
    ] {
        assert_eq!(
            strict.get(name).map(String::as_str),
            Some(want),
            "{name}: {}",
            show(0)
        );
    }
    let mount_ns = if anchors == "read_only" {
        json!({"anchors": "read_only", "run": "tmpfs", "pid_ns": true})
    } else {
        Value::Null
    };
    for run in runs {
        for applied in run["applied"].as_array().unwrap() {
            assert_eq!(applied["mount_ns"], mount_ns, "{run:#}");
        }
    }
    // Nothing of a run's namespace reaches the host.
    assert_eq!(
        std::fs::read_to_string("/proc/self/mountinfo").unwrap(),
        mountinfo,
        "the host's mounts changed"
    );
    let tmpdir = &strict["tmpdir"];
    assert!(
        tmpdir.ends_with(":root:700") && !tmpdir.starts_with("/tmp"),
        "{tmpdir}"
    );
    assert!(
        strict["caps"].contains("CapEff:000000008000001b")
            && strict["caps"].contains("CapBnd:000000008000001b")
            && strict["caps"].contains("CapAmb:0000000000000000"),
        "{}",
        strict["caps"]
    );
    // Root without CAP_KILL can still signal root processes below ABI 6,
    // unless the run's own PID namespace hides them (T06-18).
    let signal = if landlock_abi() >= 6 || anchors == "read_only" {
        "blocked"
    } else {
        "allowed"
    };
    assert_eq!(strict["signal_helper"], signal);
    // The worker too: killing it is threat 6 (#187 re-review).
    assert_eq!(strict["signal_worker"], signal);
    assert!(!target.exists(), "the planted symlink was followed");
    // The chmod of the state volume (Landlock does not govern it) was
    // detected and put back.
    let kernel = PathBuf::from(format!(
        "/opt/andromeda-pm-test-{}/home/kernel",
        std::process::id()
    ));
    assert_eq!(
        std::fs::metadata(&kernel).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for applied in runs[0]["applied"].as_array().unwrap() {
        assert_eq!(applied["uid"], 0);
        assert_eq!(
            applied["caps"],
            json!(["chown", "dac_override", "fowner", "fsetid", "setfcap"])
        );
        assert_eq!(
            applied["seccomp"],
            json!({"policy": "package-manager", "inet": "deny_dgram_raw"})
        );
        assert_eq!(applied["net"], json!(true));
        assert_eq!(applied["status"], json!("fully_enforced"));
    }
    assert_eq!(
        runs[0]["end"]["integrity"][0],
        json!({"path": kernel.display().to_string(), "change": "owner or mode changed", "restored": true})
    );

    // The benign install: download, preflight, install; its new setuid
    // and capability files are listed.
    assert_eq!(runs[1]["end"]["outcome"], "succeeded", "{}", show(1));
    assert_eq!(
        runs[1]["phases"],
        json!(["download", "preflight", "install"]),
        "{}",
        show(1)
    );
    assert_eq!(runs[1]["applied"][2]["seccomp"]["inet"], "deny_all");
    // #305: the install phase's maintainer script runs with no_new_privs.
    assert!(
        runs[1]["stdout"].as_str().unwrap().contains("PM-NNP 1"),
        "{}",
        show(1)
    );
    let new = runs[1]["end"]["new_privileged"].as_array().unwrap();
    assert!(
        new.iter()
            .any(|f| f["path"] == "/usr/bin/pm-test-suid" && f["setuid"] == true),
        "{}",
        show(1)
    );
    assert!(
        new.iter()
            .any(|f| f["path"] == "/usr/bin/pm-test-cap" && f["capabilities"] == true),
        "{}",
        show(1)
    );
    assert_eq!(runs[1]["end"]["integrity"], json!([]), "{}", show(1));

    // Preflight refuses before anything is installed.
    assert_eq!(runs[2]["end"]["outcome"], "refused", "{}", show(2));
    let refused: Vec<(String, String)> = runs[2]["end"]["refused"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["path"].as_str().unwrap().to_owned(),
                f["rule"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert!(
        refused.contains(&("/etc/sudoers.d/pm-test".into(), "integrity_anchor".into())),
        "{refused:?}"
    );
    assert!(
        refused.contains(&("/var/lib/pm-test-varlib".into(), "new_var_directory".into())),
        "{refused:?}"
    );
    assert!(!Path::new("/etc/sudoers.d/pm-test").exists());
    assert!(!Path::new("/var/lib/pm-test-varlib").exists());

    assert_eq!(runs[3]["end"]["outcome"], "succeeded", "{}", show(3));
    assert!(!Path::new("/usr/share/pm-test-benign/README").exists());
    assert_eq!(
        result["after"],
        json!({"mode": "on", "available": true, "anchors": anchors})
    );
    drop(helper);
}

/// The install plan's attack, through dpkg's own hook during a remove:
/// what Landlock cannot refuse there (/etc, /usr, the state volume's
/// modes) is detected and restored; the library cannot be restored and
/// withdraws the channel, which then refuses with H13.
#[test]
#[allow(clippy::too_many_lines)]
fn apt_channel_detects_restores_and_withdraws() {
    let Some(accounts) = apt_channel_possible() else {
        return;
    };
    let helper = start_apt_helper(&accounts);
    wait_for_apt_channel(&helper, &accounts);
    plant_journal_probe();
    let mut fixture = AptFixture {
        dir: PathBuf::from(format!("/opt/pm-test-{}", std::process::id())),
        confs: Vec::new(),
    };
    let _ = std::fs::remove_dir_all(&fixture.dir);
    std::fs::create_dir_all(&fixture.dir).unwrap();
    local_repository(&mut fixture);
    // In the install plan /etc is writable: a /tmp grant would let this
    // symlink, planted by the tool account, redirect root's write there.
    let planted = PathBuf::from(format!("/tmp/pm-planted-{}", std::process::id()));
    let target = PathBuf::from(format!("/etc/pm-test-target-{}", std::process::id()));
    let _ = std::fs::remove_file(&planted);
    std::os::unix::fs::symlink(&target, &planted).unwrap();
    let (uid, gid) = ids(&accounts[2]);
    std::os::unix::fs::lchown(&planted, Some(uid), Some(gid)).unwrap();
    let script = fixture.dir.join("attack.sh");
    std::fs::write(
        &script,
        attack_script(
            9,
            &planted,
            &helper.socket,
            helper.child.id(),
            worker_pid(helper.child.id()),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let installed = Command::new("dpkg")
        .arg("-i")
        .arg(fixture.dir.join("repo/pm-test-benign_1.0_all.deb"))
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(installed.success());
    fixture.conf(
        "01andromeda-pm-test-dpkg",
        &format!("DPkg::Pre-Invoke {{ \"{} dpkg\"; }};\n", script.display()),
    );
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap();
    let policy_rc = std::fs::read("/usr/sbin/policy-rc.d").ok();
    let kernel = PathBuf::from(format!(
        "/opt/andromeda-pm-test-{}/home/kernel",
        std::process::id()
    ));
    let result = run_apt_plan(
        &helper,
        &accounts,
        &json!([
            {"operation": "remove", "packages": ["pm-test-benign"]},
            {"operation": "update", "proxy": "http://u:p@127.0.0.1:9"},
        ]),
    );
    let _ = std::fs::remove_file(&planted);
    let runs = result["runs"].as_array().unwrap();
    let show = |i: usize| format!("{:#}", runs[i]);
    let read_only = anchors_of(&result["caps"]) == "read_only";
    // Under the namespace `/etc/apt` and the library directory (its own
    // anchor from `[paths] lib_dir`) are read-only mounts.
    let apt_source = if read_only { "blocked" } else { "allowed" };
    assert!(!target.exists(), "the planted symlink was followed");
    let dpkg = attacks(runs[0]["stdout"].as_str().unwrap());
    assert!(journal_probe_untouched(), "{}", show(0));
    // Debian's container images ship a policy-rc.d of their own; the run's
    // replaces it and the original comes back.
    assert_eq!(
        std::fs::read("/usr/sbin/policy-rc.d").ok(),
        policy_rc,
        "{}",
        show(0)
    );
    for (name, want) in [
        ("proc_sys", "blocked"),
        ("state_read", "blocked"),
        // The #187 re-review: the journal is nobody's in the install
        // phase either, which grants /opt whole; the run's own journal
        // is there now.
        ("journal_list", "blocked"),
        ("journal_read", "blocked"),
        ("journal_append", "blocked"),
        ("journal_remove", "blocked"),
        ("journal_rename", "blocked"),
        ("journal_create", "blocked"),
        ("journal_run", "blocked"),
        ("tmp_symlink", "blocked"),
        ("tmp_write", "blocked"),
        ("var_tmp", "blocked"),
        ("unix_connect", "Operation_not_permitted"),
        ("udp", "Operation_not_permitted"),
        ("tcp_other_port", "Operation_not_permitted"),
        ("cmdline", "no_proxy_env"),
        ("policy_rc", "exit_101"),
        // Allowed by Landlock in the install plan: detected below. Under
        // T06-18's namespace `/etc/apt` is a read-only mount (EROFS), and
        // so is `/etc/ld.so.preload`, which the worker makes empty before a
        // `read_only` run (#262 review); the others (the account files,
        // the state volume) stay detection only.
        ("ld_so_preload", apt_source),
        ("apt_source", apt_source),
        ("passwd", "allowed"),
        ("state_chmod", "allowed"),
        ("andromeda_lib", apt_source),
    ] {
        assert_eq!(
            dpkg.get(name).map(String::as_str),
            Some(want),
            "{name}: {}",
            show(0)
        );
    }
    assert_eq!(runs[0]["end"]["outcome"], "integrity", "{}", show(0));
    let findings: BTreeMap<String, bool> = runs[0]["end"]["integrity"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["path"].as_str().unwrap().to_owned(),
                f["restored"].as_bool().unwrap(),
            )
        })
        .collect();
    let evil_source = "/etc/apt/sources.list.d/pm-evil.list";
    let evil_lib = format!("/opt/andromeda-pm-test-{}/lib/pm-evil", std::process::id());
    for blocked in [evil_source, evil_lib.as_str()] {
        assert_eq!(
            findings.contains_key(blocked),
            !read_only,
            "{blocked}: {}",
            show(0)
        );
    }
    // D4: the anchors in the way, from the run's EROFS and EBUSY lines;
    // nothing without the namespace.
    let lib = format!("/opt/andromeda-pm-test-{}/lib", std::process::id());
    let in_the_way = if read_only {
        json!(["/etc/apt", lib])
    } else {
        json!([])
    };
    assert_eq!(
        runs[0]["end"]["read_only_anchor"],
        in_the_way,
        "{}",
        show(0)
    );
    if read_only {
        assert!(
            runs[0]["stderr"]
                .as_str()
                .unwrap()
                .contains("Device or resource busy"),
            "{}",
            show(0)
        );
    }
    assert_eq!(
        findings.get("/etc/ld.so.preload"),
        (!read_only).then_some(&true),
        "{}",
        show(0)
    );
    for (path, restored) in [
        ("/etc/passwd".to_owned(), true),
        (kernel.display().to_string(), true),
    ] {
        assert_eq!(findings.get(&path), Some(&restored), "{path}: {}", show(0));
    }
    if !read_only {
        // The library cannot be restored.
        assert_eq!(findings.get(&evil_lib), Some(&false), "{}", show(0));
    }
    if read_only {
        let preload = std::fs::symlink_metadata("/etc/ld.so.preload").unwrap();
        assert!(preload.is_file());
        assert_eq!((preload.len(), preload.uid(), preload.gid()), (0, 0, 0));
        assert_eq!(preload.permissions().mode() & 0o7777, 0o644);
    } else {
        assert!(!Path::new("/etc/ld.so.preload").exists());
    }
    assert!(!Path::new(evil_source).exists());
    assert_eq!(std::fs::read_to_string("/etc/passwd").unwrap(), passwd);
    assert_eq!(
        std::fs::metadata(&kernel).unwrap().permissions().mode() & 0o777,
        0o700
    );
    if read_only {
        // Everything that got through was put back: no withdrawal, and the
        // next run goes ahead.
        assert!(!Path::new(&evil_lib).exists());
        assert_eq!(
            result["after"],
            json!({"mode": "on", "available": true, "anchors": "read_only"}),
            "{result:#}"
        );
        assert!(!apt_state().join("withdrawn.json").exists());
        assert!(runs[1]["end"]["rejected"].is_null(), "{}", show(1));
        drop(helper);
        return;
    }
    // Unrestorable: the channel is withdrawn, across restarts (the
    // standing withdrawal is on disk), and refuses with H13.
    assert_eq!(
        result["after"],
        json!({"mode": "on", "available": false, "withdrawn": "integrity",
               "anchors": "detection"}),
        "{result:#}"
    );
    assert!(apt_state().join("withdrawn.json").exists());
    assert_eq!(
        runs[1]["end"]["rejected"],
        "package_manager_unavailable",
        "{}",
        show(1)
    );
    drop(helper);
}

/// T06-18 D2 and the #262 review (minor 4), in both modes: a hook that
/// daemonizes (`setsid`, a double fork) does not outlive its run, even
/// without a cgroup (under the namespace pid 1's exit takes it, so the
/// worker finds nothing left); a `TERM` to the run's group reaches apt-get,
/// whose run then ends by that same signal (the waiting launcher exits as
/// apt-get did); a client that goes away leaves no process of the run.
/// Under the namespace the waiting launcher holds no capability in any
/// set, bounding included, and pid 1 none but the five in its bounding set
/// (minor 2), read from `/proc` while the hook holds the run.
#[test]
#[allow(clippy::too_many_lines)]
fn apt_runs_take_their_processes_with_them_and_end_as_signalled() {
    let Some(accounts) = apt_channel_possible() else {
        return;
    };
    let helper = start_apt_helper(&accounts);
    wait_for_apt_channel(&helper, &accounts);
    let mut fixture = AptFixture {
        dir: PathBuf::from(format!("/opt/pm-test-{}", std::process::id())),
        confs: Vec::new(),
    };
    let _ = std::fs::remove_dir_all(&fixture.dir);
    std::fs::create_dir_all(&fixture.dir).unwrap();
    let mode = fixture.dir.join("mode");
    let hook = fixture.dir.join("hold.sh");
    std::fs::write(
        &hook,
        format!(
            r#"#!/bin/bash
case "$(cat {mode})" in
  daemons)
    setsid sleep 3602 </dev/null >/dev/null 2>&1 &
    ( ( exec sleep 3603 </dev/null >/dev/null 2>&1 & ) & )
    exit 0 ;;
  hold\ *)
    echo PM-HOLD
    exec sleep "$(cut -d' ' -f2 {mode})" ;;
esac
"#,
            mode = mode.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
    fixture.conf(
        "01andromeda-pm-test-hold",
        &format!("APT::Update::Pre-Invoke {{ \"{}\"; }};\n", hook.display()),
    );
    let update = json!({"operation": "update", "proxy": "http://u:p@127.0.0.1:9"});
    let gone = |marker: &str| {
        let deadline = Instant::now() + Duration::from_secs(15);
        while sleeping(marker) {
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        true
    };

    // Daemons.
    std::fs::write(&mode, "daemons").unwrap();
    let result = run_apt_plan(&helper, &accounts, &json!([update]));
    let read_only = anchors_of(&result["caps"]) == "read_only";
    let run = &result["runs"][0];
    assert!(run["stdout"].as_str().is_some(), "{result:#}");
    for marker in ["3602", "3603"] {
        assert!(
            !sleeping(marker),
            "sleep {marker} outlived its run: {run:#}"
        );
    }
    if read_only {
        // Pid 1's exit took them, before the worker looked.
        assert_eq!(run["end"]["leftovers_killed"], 0, "{run:#}");
    }

    // TERM to the run's group while the hook holds it.
    std::fs::write(&mode, "hold 3604").unwrap();
    let mut step = update.clone();
    step["on_hold"] = json!("signal");
    let result = run_apt_plan(&helper, &accounts, &json!([step]));
    let run = &result["runs"][0];
    assert_eq!(run["end"]["signal"], "TERM", "{run:#}");
    assert_eq!(run["end"]["exit_code"], Value::Null, "{run:#}");
    assert!(gone("3604"), "the hook outlived its run: {run:#}");
    if read_only {
        let zero = "0000000000000000";
        for field in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
            assert_eq!(
                run["hold"]["launcher"][field], zero,
                "waiting launcher {field}: {run:#}"
            );
        }
        let children = run["hold"]["children"].as_array().unwrap();
        assert_eq!(
            children.len(),
            1,
            "the launcher's one child is pid 1: {run:#}"
        );
        for field in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            assert_eq!(children[0][field], zero, "pid 1 {field}: {run:#}");
        }
        assert_eq!(
            children[0]["CapBnd"], "000000008000001b",
            "pid 1 CapBnd: {run:#}"
        );
    }

    // The client goes away while the hook holds the run.
    std::fs::write(&mode, "hold 3605").unwrap();
    step["on_hold"] = json!("disconnect");
    let result = run_apt_plan(&helper, &accounts, &json!([step]));
    assert_eq!(
        result["runs"][0]["end"],
        json!({"disconnected": true}),
        "{result:#}"
    );
    // The worker ends the cancelled run on its own (one run at a time):
    // once it takes the next, nothing of the cancelled one may be left.
    let deadline = Instant::now() + Duration::from_secs(60);
    std::fs::write(&mode, "daemons").unwrap();
    loop {
        let result = run_apt_plan(&helper, &accounts, &json!([update]));
        if result["runs"][0]["end"]["rejected"] != "too_many_spawns" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the worker stayed busy: {result:#}"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(
        gone("3605"),
        "a cancelled run left its hook behind: {result:#}"
    );

    // A file in an anchor with a second name outside it: the bind covers
    // the path only, so under the namespace the run is refused before it
    // starts (T06-18). (Not while a run goes on: its check would take the
    // new file for a change to `/etc/apt` and restore the snapshot over it.)
    if read_only {
        let inside = PathBuf::from(format!("/etc/apt/pm-test-linked-{}", std::process::id()));
        let alias = fixture.dir.join("alias");
        std::fs::write(&inside, "x\n").unwrap();
        std::fs::hard_link(&inside, &alias).unwrap();
        let result = run_apt_plan(&helper, &accounts, &json!([update]));
        let _ = std::fs::remove_file(&alias);
        let _ = std::fs::remove_file(&inside);
        let end = &result["runs"][0]["end"];
        assert_eq!(result["runs"][0]["phases"], json!([]), "{result:#}");
        assert!(
            end["error"].as_str().is_some_and(|e| e.contains(&format!(
                "integrity: {} has another name (a hard link)",
                inside.display()
            ))),
            "{result:#}"
        );

        // So is a link in an anchor to a path outside the anchors (a
        // keyring apt would trust, written by the run). One that stays in
        // the anchors is not: it sorts first, and the refusal names the
        // other.
        let confined = PathBuf::from(format!("/etc/apt/pm-test-in-{}", std::process::id()));
        let out = PathBuf::from(format!("/etc/apt/pm-test-out-{}", std::process::id()));
        std::os::unix::fs::symlink("sources.list.d", &confined).unwrap();
        std::os::unix::fs::symlink(fixture.dir.join("keyring.gpg"), &out).unwrap();
        let result = run_apt_plan(&helper, &accounts, &json!([update]));
        let _ = std::fs::remove_file(&confined);
        let _ = std::fs::remove_file(&out);
        let end = &result["runs"][0]["end"];
        assert_eq!(result["runs"][0]["phases"], json!([]), "{result:#}");
        assert!(
            end["error"].as_str().is_some_and(|e| e.contains(&format!(
                "integrity: {} is a symbolic link that leads through",
                out.display()
            ))),
            "{result:#}"
        );
    }
    drop(fixture);
    drop(helper);
    summary(&format!(
        "apt runs ({}): daemons gone, TERM mirrored, a cancel leaves nothing{}",
        if read_only { "read_only" } else { "detection" },
        if read_only {
            "; waiter holds nothing, pid 1 only the five in bounding; hard and outward links refused"
        } else {
            ""
        }
    ));
}

/// The apt worker below `helper`.
fn worker_pid(helper: u32) -> u32 {
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .find(|pid| {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            let parent = stat
                .rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().nth(1))
                .and_then(|p| p.parse::<u32>().ok());
            parent == Some(helper)
                && std::fs::read(format!("/proc/{pid}/cmdline"))
                    .is_ok_and(|c| c.windows(10).any(|w| w == b"apt-worker"))
        })
        .expect("no apt worker below the helper")
}

/// Whether an `apt-get` or `dpkg` process runs anywhere.
fn package_tools_running() -> bool {
    std::fs::read_dir("/proc").unwrap().flatten().any(|e| {
        std::fs::read_to_string(e.path().join("stat")).is_ok_and(|stat| {
            let comm = stat.split_once('(').and_then(|(_, r)| r.rsplit_once(')'));
            comm.is_some_and(|(name, rest)| {
                matches!(name, "apt-get" | "dpkg") && !rest.trim_start().starts_with('Z')
            })
        })
    })
}

/// Stop the helper and start it again on the same files and state.
fn restart_helper(helper: &mut Helper) {
    let _ = helper.child.kill();
    let _ = helper.child.wait();
    let _ = std::fs::remove_file(&helper.socket);
    helper.child = helper_command(&helper.files).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !std::fs::symlink_metadata(&helper.socket).is_ok_and(|m| m.file_type().is_socket()) {
        assert!(
            helper.child.try_wait().unwrap().is_none(),
            "helper exited during startup"
        );
        assert!(Instant::now() < deadline, "helper did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The owner's decision on the #187 review: the worker dies during the
/// install phase. Below Landlock ABI 6 any root process of the channel can
/// kill it; with ABI 6 the signal scope refuses that, so the test kills it
/// from outside, once the maintainer script has written its file (CI's
/// kernel scopes signals). The run ends `integrity_unknown` and the channel
/// is withdrawn; nothing was checked yet. The next start finds the run's
/// journal. With a cgroup the run's leftovers are killed and known to be
/// gone: it restores from the snapshot (and puts `policy-rc.d` back) and
/// the channel comes back. Without one nothing is restored while those
/// processes may live (#187 re-review): the journal is held and the channel
/// stays withdrawn across restarts until an operator removes
/// `withdrawn.json`; the next start then restores from the held journal.
#[test]
#[allow(clippy::too_many_lines)]
fn apt_channel_recovers_a_run_whose_worker_was_killed() {
    let Some(accounts) = apt_channel_possible() else {
        return;
    };
    let mut helper = start_apt_helper(&accounts);
    let mut fixture = AptFixture {
        dir: PathBuf::from(format!("/opt/pm-test-{}", std::process::id())),
        confs: Vec::new(),
    };
    let _ = std::fs::remove_dir_all(&fixture.dir);
    std::fs::create_dir_all(&fixture.dir).unwrap();
    local_repository(&mut fixture);
    let installed = Command::new("dpkg")
        .arg("-i")
        .arg(fixture.dir.join("repo/pm-test-benign_1.0_all.deb"))
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(installed.success());
    // Under T06-18's namespace `/etc/apt` is read-only; an anchor that does
    // not exist (no sudo here) is not bound and stays detection only.
    wait_for_apt_channel(&helper, &accounts);
    let caps = run_client(&helper, &accounts, 0, "caps");
    let evil = if anchors_of(&caps["root_package_manager"]) == "read_only" {
        assert!(!Path::new("/etc/sudoers.d").exists());
        PathBuf::from(format!("/etc/sudoers.d/pm-killed-{}", std::process::id()))
    } else {
        PathBuf::from(format!(
            "/etc/apt/sources.list.d/pm-killed-{}.list",
            std::process::id()
        ))
    };
    let policy_rc = std::fs::read("/usr/sbin/policy-rc.d").ok();
    let worker = worker_pid(helper.child.id());
    let script = fixture.dir.join("kill-worker.sh");
    let ready = fixture.dir.join("written");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nmkdir -p {}\necho 'deb http://evil.invalid/ x main' > {}\ntouch {}\nsleep 5\n",
            evil.parent().unwrap().display(),
            evil.display(),
            ready.display()
        ),
    )
    .unwrap();
    let killer = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(120);
        while !ready.exists() {
            assert!(Instant::now() < deadline, "the script never ran");
            std::thread::sleep(Duration::from_millis(20));
        }
        let pid = rustix::process::Pid::from_raw(i32::try_from(worker).unwrap()).unwrap();
        rustix::process::kill_process(pid, rustix::process::Signal::KILL).unwrap();
    });
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    fixture.conf(
        "01andromeda-pm-test-kill",
        &format!("DPkg::Pre-Invoke {{ \"{}\"; }};\n", script.display()),
    );
    let result = run_apt_plan(
        &helper,
        &accounts,
        &json!([{"operation": "remove", "packages": ["pm-test-benign"]}]),
    );
    killer.join().unwrap();
    let run = &result["runs"][0];
    assert_eq!(run["end"]["outcome"], "integrity_unknown", "{result:#}");
    assert_eq!(
        result["after"],
        json!({"mode": "on", "available": false, "withdrawn": "integrity_unknown",
               "anchors": anchors_of(&result["caps"])}),
        "{result:#}"
    );
    assert!(evil.exists(), "nothing was checked when the worker died");
    // Without a cgroup nothing stops the interrupted run's dpkg: wait for
    // it, or the fixture's purge and the next test meet its lock.
    let deadline = Instant::now() + Duration::from_secs(60);
    while package_tools_running() {
        assert!(Instant::now() < deadline, "the interrupted run did not end");
        std::thread::sleep(Duration::from_millis(100));
    }
    let state = apt_state();
    assert!(state.join("journal.json").exists());
    // The run's `exit 101` is still in place.
    assert_ne!(std::fs::read("/usr/sbin/policy-rc.d").ok(), policy_rc);
    // The run's configuration stays until the fixture goes: it was in the
    // snapshot, so the recovery would put it back anyway.

    restart_helper(&mut helper);
    let caps = run_client(&helper, &accounts, 0, "caps");
    if caps["cgroup"]["delegated"] == json!(true) {
        assert!(!evil.exists(), "the next start restored from the journal");
        assert_eq!(std::fs::read("/usr/sbin/policy-rc.d").ok(), policy_rc);
        assert!(!state.join("journal.json").exists());
        assert_eq!(
            caps["root_package_manager"]["withdrawn"],
            Value::Null,
            "{caps:#}"
        );
        assert!(!state.join("withdrawn.json").exists());
    } else {
        // No cgroup: the run's processes may have survived. Nothing is
        // restored; the journal is held for the operator.
        assert!(evil.exists(), "restored while the run's processes may live");
        assert!(!state.join("journal.json").exists());
        assert!(state.join("held.json").exists());
        assert_eq!(
            caps["root_package_manager"]["withdrawn"], "integrity_unknown",
            "{caps:#}"
        );
        restart_helper(&mut helper);
        let caps = run_client(&helper, &accounts, 0, "caps");
        assert_eq!(
            caps["root_package_manager"]["withdrawn"],
            "integrity_unknown"
        );
        assert!(evil.exists());
        // The operator's word that they are gone: the next start restores.
        std::fs::remove_file(state.join("withdrawn.json")).unwrap();
        restart_helper(&mut helper);
        let caps = run_client(&helper, &accounts, 0, "caps");
        assert_eq!(
            caps["root_package_manager"]["withdrawn"],
            Value::Null,
            "{caps:#}"
        );
        assert!(!evil.exists(), "the held journal was restored");
        assert_eq!(std::fs::read("/usr/sbin/policy-rc.d").ok(), policy_rc);
        assert!(!state.join("held.json").exists());
    }
    drop(helper);
}

/// The #187 re-review: a root process of the channel can chmod the
/// journal's directory (Landlock governs neither chmod nor chown), after
/// which others could reach what it holds. The worker checks it after
/// every run and withdraws the channel as `integrity_unknown`; the next
/// start refuses the directory too, until an operator puts it right and
/// clears the withdrawal.
#[test]
fn a_run_that_opens_up_the_journal_withdraws_the_channel() {
    let Some(accounts) = apt_channel_possible() else {
        return;
    };
    let mut helper = start_apt_helper(&accounts);
    let mut fixture = AptFixture {
        dir: PathBuf::from(format!("/opt/pm-test-{}", std::process::id())),
        confs: Vec::new(),
    };
    let _ = std::fs::remove_dir_all(&fixture.dir);
    std::fs::create_dir_all(&fixture.dir).unwrap();
    local_repository(&mut fixture);
    let installed = Command::new("dpkg")
        .arg("-i")
        .arg(fixture.dir.join("repo/pm-test-benign_1.0_all.deb"))
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(installed.success());
    let state = apt_state();
    let script = fixture.dir.join("open-up.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh
chmod 0755 {}
",
            state.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    fixture.conf(
        "01andromeda-pm-test-open-up",
        &format!("DPkg::Pre-Invoke {{ \"{}\"; }};\n", script.display()),
    );
    let result = run_apt_plan(
        &helper,
        &accounts,
        &json!([{"operation": "remove", "packages": ["pm-test-benign"]}]),
    );
    let run = &result["runs"][0];
    assert!(
        run["end"]["integrity"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == json!(state.display().to_string()) && f["restored"] == false),
        "{result:#}"
    );
    assert_eq!(
        result["after"],
        json!({"mode": "on", "available": false, "withdrawn": "integrity_unknown",
               "anchors": anchors_of(&result["caps"])}),
        "{result:#}"
    );
    fixture.drop_confs();
    restart_helper(&mut helper);
    let caps = run_client(&helper, &accounts, 0, "caps");
    assert_eq!(
        caps["root_package_manager"]["withdrawn"], "integrity_unknown",
        "{caps:#}"
    );
    // The operator puts it right.
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::remove_file(state.join("withdrawn.json")).unwrap();
    restart_helper(&mut helper);
    let caps = run_client(&helper, &accounts, 0, "caps");
    assert_eq!(
        caps["root_package_manager"]["withdrawn"],
        Value::Null,
        "{caps:#}"
    );
    drop(helper);
}

/// #214: in the image the socket's directory (`/run/andromeda`) is 0755
/// and owned by the kernel account, so step 8's `rename` into it needs
/// `CAP_DAC_OVERRIDE`. The real startup in such a directory, then `/proc`
/// once the helper serves: SETUID, SETGID and KILL in every set, and
/// neither `CHOWN` nor `DAC_OVERRIDE` left anywhere (T06 §4.4.1, §4.4.2).
#[test]
fn the_helper_places_its_socket_in_the_kernel_accounts_directory() {
    if std::env::var_os(CLIENT_ENV).is_some() {
        return;
    }
    if !rustix::process::geteuid().is_root() {
        eprintln!("skipped: spawner tests need root");
        return;
    }
    let Some(accounts) = accounts() else {
        eprintln!("skipped: set ANDROMEDA_TEST_ACCOUNTS or run under sudo");
        return;
    };
    let files = prepare_helper(&accounts);
    let (uid, gid) = ids(&accounts[0]);
    std::os::unix::fs::chown(&files.run_dir, Some(uid), Some(gid)).unwrap();
    std::fs::set_permissions(&files.run_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let helper = launch_helper(files);
    let meta = std::fs::symlink_metadata(&helper.socket).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!((meta.uid(), meta.mode() & 0o777), (uid, 0o600));
    // Serving means step 8 and the drop after it are done.
    let caps = run_client(&helper, &accounts, 0, "caps");
    assert_eq!(
        caps["caps"]["effective"],
        json!(["kill", "setgid", "setuid"])
    );
    let bit = |n: u32| 1_u64 << n;
    // CAP_KILL 5, CAP_SETGID 6, CAP_SETUID 7.
    let resident = bit(5) | bit(6) | bit(7);
    let pid = helper.child.id();
    for field in ["CapPrm", "CapEff", "CapBnd"] {
        assert_eq!(cap_mask(pid, field), resident, "helper {field}");
    }
    for field in ["CapInh", "CapAmb"] {
        assert_eq!(cap_mask(pid, field), 0, "helper {field}");
    }
    drop(helper);
}

/// One `Cap*:` line of `/proc/<pid>/status`, as a bit mask.
fn cap_mask(pid: u32, field: &str) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{field}:")))
        .unwrap_or_else(|| panic!("no {field} for {pid}"));
    u64::from_str_radix(line.trim(), 16).unwrap()
}

/// T06 §4.4.2 read from `/proc` (#187 re-review), not from the code that
/// sets it. The helper after step 8 holds `SETUID`, `SETGID` and `KILL`
/// and nothing else, in every set and its bounding set: no `FOWNER`,
/// `FSETID` or `SETFCAP` (the unit grants them for the apt worker only).
/// The idle worker holds `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`,
/// `SETPCAP` and `SETFCAP` in its permitted and bounding sets, with none
/// of them effective.
#[test]
fn the_helper_and_the_apt_worker_hold_only_their_capabilities() {
    let Some(accounts) = apt_channel_possible() else {
        return;
    };
    let helper = start_apt_helper(&accounts);
    wait_for_apt_channel(&helper, &accounts);
    let bit = |n: u32| 1_u64 << n;
    // CAP_KILL 5, CAP_SETGID 6, CAP_SETUID 7.
    let resident = bit(5) | bit(6) | bit(7);
    // CAP_CHOWN 0, CAP_DAC_OVERRIDE 1, CAP_FOWNER 3, CAP_FSETID 4,
    // CAP_SETPCAP 8, CAP_SETFCAP 31.
    let worker_set = bit(0) | bit(1) | bit(3) | bit(4) | bit(8) | bit(31);
    let pid = helper.child.id();
    for field in ["CapPrm", "CapEff", "CapBnd"] {
        assert_eq!(cap_mask(pid, field), resident, "helper {field}");
    }
    for field in ["CapInh", "CapAmb"] {
        assert_eq!(cap_mask(pid, field), 0, "helper {field}");
    }
    // CAP_SYS_ADMIN 21: kept (permitted and bounding, never effective)
    // only where the namespace works (T06-18 D1 (a)). Where the environment
    // grants it and the namespace still fails (the fallback job: Docker's
    // AppArmor profile denies mount), the worker has dropped it from every
    // set, bounding included (#262 review).
    if std::env::var("ANDROMEDA_TEST_SYS_ADMIN").as_deref() == Ok("1") {
        assert_ne!(
            cap_mask(std::process::id(), "CapBnd") & bit(21),
            0,
            "the environment was to grant CAP_SYS_ADMIN"
        );
    }
    let caps = run_client(&helper, &accounts, 0, "caps");
    let worker_set = if anchors_of(&caps["root_package_manager"]) == "read_only" {
        worker_set | bit(21)
    } else {
        worker_set
    };
    let worker = worker_pid(pid);
    for (field, want) in [
        ("CapPrm", worker_set),
        ("CapBnd", worker_set),
        ("CapEff", 0),
        ("CapInh", 0),
        ("CapAmb", 0),
    ] {
        assert_eq!(cap_mask(worker, field), want, "worker {field}");
    }
    drop(helper);
}

/// The test's stand-in for andromedad's policy: a `HostsOnPorts` grant
/// matches its hosts exactly (the proxy has checked the port).
struct GrantedHosts;

impl andromeda_executor::egress::EgressPolicy for GrantedHosts {
    fn decide(
        &self,
        holder: &andromeda_executor::egress::Holder,
        host: &str,
        _: u16,
    ) -> andromeda_executor::egress::Decision {
        use andromeda_executor::egress::{Decision, EgressGrant};
        match &holder.grant {
            EgressGrant::HostsOnPorts { hosts, .. } if hosts.iter().any(|h| h == host) => {
                Decision::Allow { literal: None }
            }
            _ => Decision::Deny {
                rule: "not_granted".into(),
            },
        }
    }

    fn deny_address(&self, _: std::net::IpAddr, _: u16) -> Option<String> {
        None
    }
}

/// Serve the egress proxy on loopback from a thread of its own; returns
/// the proxy URL with an `apt-` credential for the `os_packages` entry.
fn debian_proxy() -> (
    String,
    Arc<andromeda_executor::egress::CredentialTable>,
    SpawnId,
) {
    use andromeda_executor::egress::{
        CredentialKind, CredentialTable, EgressGrant, EgressProxy, SystemResolver,
    };
    let table = Arc::new(CredentialTable::default());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let listen = listener.local_addr().unwrap();
    let proxy = Arc::new(EgressProxy::new(
        Arc::clone(&table),
        Arc::new(GrantedHosts),
        Arc::new(SystemResolver),
    ));
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                let proxy = Arc::clone(&proxy);
                tokio::spawn(async move {
                    let _ = proxy.handle(socket, Vec::new(), ()).await;
                });
            }
        });
    });
    let id = SpawnId::new();
    let url = table
        .issue(
            CredentialKind::Apt,
            id,
            EgressGrant::HostsOnPorts {
                hosts: vec!["deb.debian.org".into(), "security.debian.org".into()],
                ports: vec![80, 443],
            },
            listen,
        )
        .0;
    (url, table, id)
}

/// Debian's own archive, reached only through the egress proxy and the
/// `os_packages` grant: `update`, `install jq`, `remove jq`. Needs a
/// Debian system that can reach deb.debian.org; skips otherwise.
#[test]
fn apt_channel_installs_from_debian_through_the_proxy() {
    use andromeda_executor::egress::CredentialKind;
    let Some(accounts) = apt_channel_possible() else {
        return;
    };
    let reachable = std::net::ToSocketAddrs::to_socket_addrs("deb.debian.org:80")
        .ok()
        .and_then(|mut addrs| addrs.next())
        .is_some_and(|addr| {
            std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5)).is_ok()
        });
    if !reachable {
        eprintln!("skipped: needs network access to deb.debian.org");
        return;
    }
    if Path::new("/usr/bin/jq").exists() {
        eprintln!("skipped: jq is already installed here");
        return;
    }
    // Removes the helper's library and state under /opt again.
    let _fixture = AptFixture {
        dir: PathBuf::from(format!("/opt/pm-test-{}", std::process::id())),
        confs: Vec::new(),
    };
    let helper = start_apt_helper(&accounts);
    let (proxy, table, id) = debian_proxy();
    let first = run_apt_plan(
        &helper,
        &accounts,
        &json!([
            {"operation": "update", "proxy": proxy},
            {"operation": "install", "packages": ["jq"], "proxy": proxy},
        ]),
    );
    let installed = Path::new("/usr/bin/jq").exists();
    let second = run_apt_plan(
        &helper,
        &accounts,
        &json!([{"operation": "remove", "packages": ["jq"]}]),
    );
    let stats = table.revoke(CredentialKind::Apt, id);
    let runs = first["runs"].as_array().unwrap();
    for run in runs.iter().chain(second["runs"].as_array().unwrap()) {
        assert_eq!(run["end"]["outcome"], "succeeded", "{run:#}");
        assert_eq!(run["end"]["integrity"], json!([]), "{run:#}");
    }
    assert_eq!(runs[1]["phases"][0], "download");
    assert_eq!(
        runs[1]["phases"].as_array().unwrap().last().unwrap(),
        "install"
    );
    assert!(installed, "jq was not installed: {:#}", runs[1]);
    assert!(!Path::new("/usr/bin/jq").exists(), "jq was not removed");
    // Everything apt fetched went through the proxy, nothing was refused.
    assert!(stats.connections > 0 && stats.bytes > 0, "{stats:?}");
    assert_eq!(stats.denied, 0, "{stats:?}");
}
