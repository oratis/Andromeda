//! End-to-end launcher tests (T06 §4.5). They play the helper's part:
//! write the spec, create the status FIFO, start `andromeda-sandbox run`.
//! They need root and the fixed private directory, so they skip unless the
//! test runs as root on Linux (CI runs this binary under `sudo`).
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard};

use andromeda_core::{NetworkNeed, Paths, install_layout};
use andromeda_executor::launcher::selfcheck::{SelfcheckArgs, SelfcheckReport};
use andromeda_executor::launcher::spec::{
    KernelDaemon, LandlockPlan, Resolved, ResolvedRlimits, SpawnSpec, StatusLine, spec_paths,
};
use andromeda_executor::proto::{
    Account, InetRule, OnDisconnect, ProfileName, PtySize, Requirements, SpawnId, SpawnKind,
    SpawnLimits, SpawnRequest, StdioMode, StdioPlan,
};
use rustix::fs::{CWD, Mode, OFlags};

const NOBODY: u32 = 65_534;

/// Tests that leak a descriptor on purpose would leak it into concurrent
/// launches too, so every launch holds this lock.
static LAUNCH: Mutex<()> = Mutex::new(());

fn serialized() -> MutexGuard<'static, ()> {
    LAUNCH
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn private_dir() -> PathBuf {
    let paths = Paths::for_layout(&install_layout().unwrap()).unwrap();
    paths.spawner_private_dir().unwrap().to_owned()
}

/// What a CI environment promises (#159 review): `full` on the runner,
/// `docker` in a default container, whose runtime installs a seccomp filter
/// of its own. Unset (a developer's machine), tests skip what is missing.
fn expected() -> Option<String> {
    let value = std::env::var("ANDROMEDA_TEST_EXPECT").ok()?;
    assert!(
        matches!(value.as_str(), "full" | "docker"),
        "ANDROMEDA_TEST_EXPECT={value}: expected full or docker"
    );
    Some(value)
}

fn as_root() -> bool {
    if rustix::process::geteuid().is_root() {
        return true;
    }
    assert!(
        expected().is_none(),
        "ANDROMEDA_TEST_EXPECT is set, but the test does not run as root"
    );
    eprintln!("skipped: launcher tests need root");
    false
}

/// The kernel's Landlock ABI. Without Landlock the Landlock tests skip,
/// unless `ANDROMEDA_REQUIRE_LANDLOCK=1` (set by the CI root runs), where a
/// missing Landlock fails them instead of letting them pass untested.
fn landlock_abi() -> Option<u8> {
    let abi = andromeda_executor::launcher::landlock::probe_abi();
    if abi.is_none() {
        assert!(
            std::env::var_os("ANDROMEDA_REQUIRE_LANDLOCK").is_none_or(|v| v != "1"),
            "ANDROMEDA_REQUIRE_LANDLOCK=1 but this kernel has no Landlock"
        );
        eprintln!("skipped: no Landlock on this kernel");
    }
    abi
}

fn request(program: &str, args: &[&str]) -> SpawnRequest {
    SpawnRequest {
        spawn_id: SpawnId::new(),
        kind: SpawnKind::Exec,
        account: Account::Tool,
        profile: ProfileName::new("workspace").unwrap(),
        program: program.to_owned(),
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        env: BTreeMap::from([
            ("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned()),
            ("LANG".to_owned(), "C.UTF-8".to_owned()),
        ]),
        cwd: "/".into(),
        write_roots: Vec::new(),
        hidden_paths: Vec::new(),
        network: NetworkNeed::None,
        limits: SpawnLimits {
            wall_seconds: 60,
            cpu_seconds: Some(30),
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

fn spec(request: SpawnRequest) -> SpawnSpec {
    SpawnSpec {
        request,
        resolved: Resolved {
            uid: NOBODY,
            gid: NOBODY,
            groups: vec![NOBODY],
            cgroup_dir: None,
            rlimits: ResolvedRlimits {
                nofile: 4096,
                nproc: None,
                address_space: None,
            },
            oom_score_adj: Some(1000),
            egress_tier: InetRule::Allow,
            landlock: None,
        },
    }
}

struct Launch {
    output: Output,
    status: Vec<StatusLine>,
}

/// Do what the helper does, run the launcher and collect everything.
fn launch_with(spec: &SpawnSpec, write_spec: impl FnOnce(&Path, &str)) -> Launch {
    let _guard = serialized();
    launch_locked(spec, write_spec, &[])
}

/// `wrap` runs before the launcher, which it must `exec "$@"`.
fn launch_locked(spec: &SpawnSpec, write_spec: impl FnOnce(&Path, &str), wrap: &[&str]) -> Launch {
    launch_prepared(spec, write_spec, wrap, None)
}

/// [`launch_locked`], with `terminal` (a pty slave) as fds 0, 1 and 2
/// when given, as the helper does for `stdio` = `pty`.
fn launch_prepared(
    spec: &SpawnSpec,
    write_spec: impl FnOnce(&Path, &str),
    wrap: &[&str],
    terminal: Option<OwnedFd>,
) -> Launch {
    let dir = private_dir();
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let id = spec.request.spawn_id;
    let (spec_path, status_path) = spec_paths(&dir, &id);
    write_spec(&spec_path, &serde_json::to_string(spec).unwrap());
    rustix::fs::mkfifoat(CWD, &status_path, Mode::from_raw_mode(0o600)).unwrap();
    let reader = rustix::fs::open(
        &status_path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let bin = env!("CARGO_BIN_EXE_andromeda-sandbox");
    let mut command = match wrap {
        [] => Command::new(bin),
        [first, rest @ ..] => {
            let mut c = Command::new(first);
            c.args(rest).arg(bin);
            c
        }
    };
    command
        .args(["run", "--spawn", &id.to_string()])
        .env_clear()
        .stdin(Stdio::null());
    if let Some(slave) = terminal {
        // The command, and the test's copies of the slave with it, are
        // gone when `output` returns: the master then reads EIO.
        command
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave);
    }
    let output = command.output().unwrap();
    drop(command);
    let mut text = String::new();
    let mut reader = File::from(reader);
    loop {
        let mut buf = [0_u8; 4096];
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => text.push_str(std::str::from_utf8(&buf[..n]).unwrap()),
            Err(err) if err.kind() == ErrorKind::WouldBlock => break,
            Err(err) => panic!("{err}"),
        }
    }
    fs::remove_file(&status_path).unwrap();
    let _ = fs::remove_file(&spec_path);
    let status = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    Launch { output, status }
}

fn write_private(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn run_launcher(spec: &SpawnSpec) -> Launch {
    launch_with(spec, write_private)
}

fn stdout(launch: &Launch) -> String {
    String::from_utf8(launch.output.stdout.clone()).unwrap()
}

fn status_value<'a>(status: &'a str, name: &str) -> &'a str {
    status
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
        .unwrap()
        .trim()
}

#[test]
fn target_runs_unprivileged_with_the_recorded_restrictions() {
    if !as_root() {
        return;
    }
    let spec = spec(request("cat", &["/proc/self/status"]));
    let launch = run_launcher(&spec);
    assert!(launch.output.status.success(), "{:?}", launch.status);
    let [StatusLine::Applied(applied)] = launch.status.as_slice() else {
        panic!("unexpected status {:?}", launch.status);
    };
    assert_eq!(applied.program_resolved, "/usr/bin/cat");
    assert_eq!(applied.launch_digest, spec.request.launch_digest().unwrap());
    assert_eq!((applied.uid, applied.gid), (NOBODY, NOBODY));
    assert_eq!((applied.rlimits.core, applied.rlimits.cpu), (0, Some(30)));
    assert!(applied.no_new_privs && !applied.cgroup && applied.seccomp.is_none());

    let out = stdout(&launch);
    for (name, want) in [
        ("Uid", "65534\t65534\t65534\t65534"),
        ("Gid", "65534\t65534\t65534\t65534"),
        ("Groups", "65534"),
        ("NoNewPrivs", "1"),
        ("CapInh", "0000000000000000"),
        ("CapPrm", "0000000000000000"),
        ("CapEff", "0000000000000000"),
        ("CapAmb", "0000000000000000"),
    ] {
        assert_eq!(status_value(&out, name), want, "{name}");
    }
}

/// T06-15: `andromeda-init` starts `andromedad` through the launcher with
/// the kernel-daemon spec. The identity switch, `no_new_privs` and rlimits
/// are the same as for tools; no Landlock or seccomp; the OOM score is
/// lowered only where the kernel lets root do it (`CAP_SYS_RESOURCE`).
#[test]
fn kernel_daemon_spec_switches_identity_without_a_sandbox() {
    if !as_root() {
        return;
    }
    let own = fs::read_to_string("/proc/self/status").unwrap();
    let cap_eff = u64::from_str_radix(status_value(&own, "CapEff"), 16).unwrap();
    let sys_resource = cap_eff & (1 << 24) != 0;
    let inherited = fs::read_to_string("/proc/self/oom_score_adj").unwrap();
    // A container runtime may have installed filters before ours; the
    // launcher must not add one.
    let filters = status_value(&own, "Seccomp_filters").to_owned();
    let spec = SpawnSpec::kernel_daemon(KernelDaemon {
        spawn_id: SpawnId::new(),
        program: "/bin/sh".into(),
        args: vec![
            "-c".into(),
            "cat /proc/self/status; echo OomScoreAdj: $(cat /proc/self/oom_score_adj)".into(),
        ],
        env: BTreeMap::from([("PATH".to_owned(), "/usr/bin:/bin".to_owned())]),
        cwd: "/".into(),
        uid: NOBODY,
        gid: NOBODY,
        groups: vec![NOBODY],
        nofile: 4096,
        oom_score_adj: Some(-800),
    });
    let launch = run_launcher(&spec);
    assert!(launch.output.status.success(), "{:?}", launch.status);
    let [StatusLine::Applied(applied)] = launch.status.as_slice() else {
        panic!("unexpected status {:?}", launch.status);
    };
    assert_eq!((applied.uid, applied.gid), (NOBODY, NOBODY));
    assert!(applied.no_new_privs && !applied.cgroup && applied.seccomp.is_none());
    assert_eq!(
        applied.landlock.status,
        andromeda_executor::proto::LandlockStatus::NotEnforced
    );
    assert!(applied.hidden_ok);
    let out = stdout(&launch);
    let oom = if sys_resource {
        "-800"
    } else {
        inherited.trim()
    };
    for (name, want) in [
        ("Uid", "65534\t65534\t65534\t65534"),
        ("Gid", "65534\t65534\t65534\t65534"),
        ("Groups", "65534"),
        ("NoNewPrivs", "1"),
        ("Seccomp_filters", filters.as_str()),
        ("CapEff", "0000000000000000"),
        ("CapPrm", "0000000000000000"),
        ("OomScoreAdj", oom),
    ] {
        assert_eq!(status_value(&out, name), want, "{name}");
    }

    // Neither half of the pairing lends the other its exemption: a tool
    // spec naming the reserved profile is refused before anything runs.
    let mut borrowed = self::spec(request("true", &[]));
    borrowed.request.profile = ProfileName::new("kernel-daemon").unwrap();
    let launch = run_launcher(&borrowed);
    assert_eq!(launch.output.status.code(), Some(125));
    assert!(matches!(&launch.status[..], [StatusLine::Failed(f)] if f.step == "spec"));
}

#[test]
fn target_leads_its_own_session() {
    if !as_root() {
        return;
    }
    let launch = run_launcher(&spec(request("cat", &["/proc/self/stat"])));
    assert!(launch.output.status.success(), "{:?}", launch.status);
    let out = stdout(&launch);
    // Fields after the parenthesized command: state ppid pgrp session ...
    let pid = out.split_whitespace().next().unwrap().to_owned();
    let rest: Vec<&str> = out.rsplit_once(')').unwrap().1.split_whitespace().collect();
    assert_eq!((rest[2], rest[3]), (pid.as_str(), pid.as_str()));
}

// ---------------------------------------------------------------------------
// Terminals (T06-18): P2a and the terminal requests of the seccomp policy
// ---------------------------------------------------------------------------

/// A new terminal pair, as the helper makes it (here as root: the slave's
/// ownership is the helper's part, tested in `spawner_linux`).
fn terminal(rows: u16, cols: u16) -> (OwnedFd, OwnedFd) {
    use rustix::pty::OpenptFlags;
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let master = rustix::pty::openpt(flags).unwrap();
    rustix::pty::unlockpt(&master).unwrap();
    let slave = rustix::pty::ioctl_tiocgptpeer(&master, flags).unwrap();
    let size = rustix::termios::Winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    rustix::termios::tcsetwinsize(&master, size).unwrap();
    (master, slave)
}

/// Everything the terminal shows until its last slave is closed (`EIO`).
fn read_until_hangup(master: &OwnedFd) -> String {
    let mut out = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        match rustix::io::read(master, &mut buf) {
            Ok(0) | Err(rustix::io::Errno::IO) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(rustix::io::Errno::INTR) => {}
            Err(err) => panic!("reading the master: {err}"),
        }
    }
    String::from_utf8_lossy(&out).replace("\r\n", "\n")
}

/// Run the launcher on a new terminal of 24×80 and collect what it shows.
fn launch_on_terminal(spec: &SpawnSpec) -> (Launch, String) {
    let _guard = serialized();
    let (master, slave) = terminal(24, 80);
    let reader = std::thread::spawn(move || read_until_hangup(&master));
    let launch = launch_prepared(spec, write_private, &[], Some(slave));
    (launch, reader.join().unwrap())
}

fn pty_spec(program: &str, args: &[&str]) -> SpawnSpec {
    let mut request = request(program, args);
    request.stdio = StdioPlan::pty(PtySize::new(24, 80).unwrap());
    spec(request)
}

/// What a target sees of its terminal. The terminal is put in raw mode
/// first, so nothing a probe injects is echoed into the output.
const PTY_PROBE: &str = r#"
import ctypes, errno, fcntl, os, struct, sys, termios, tty
tty.setraw(0)
libc = ctypes.CDLL(None, use_errno=True)
def res(r):
    return "ok" if r >= 0 else errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))
def target(fd):
    try:
        return os.readlink("/proc/self/fd/" + fd)
    except OSError:
        return None
out = []
out.append("isatty:" + ",".join(str(int(os.isatty(fd))) for fd in (0, 1, 2)))
out.append("tty:" + os.ttyname(0))
out.append("same:" + str(int(all(os.ttyname(fd) == os.ttyname(0) for fd in (1, 2)))))
out.append("sid_is_pid:" + str(int(libc.tcgetsid(0) == os.getpid())))
out.append("foreground:" + str(int(os.tcgetpgrp(0) == os.getpgrp())))
with open("/proc/self/stat") as f:
    out.append("tty_nr:" + str(int(f.read().rsplit(")", 1)[1].split()[4] != "0")))
fds = []
for fd in os.listdir("/proc/self/fd"):
    t = target(fd)
    if t is not None and not t.startswith("/proc/"):
        fds.append(int(fd))
out.append("fds:" + ",".join(str(fd) for fd in sorted(fds)))
rows, cols = struct.unpack("hh", fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 4))
out.append("size:%dx%d" % (rows, cols))
ctypes.set_errno(0)
out.append("tiocsti:" + res(libc.ioctl(0, 0x5412, ctypes.c_char_p(b"\0"))))
sub = ctypes.c_char(b"\x0b")
ctypes.set_errno(0)
out.append("tioclinux:" + res(libc.ioctl(0, 0x541C, ctypes.byref(sub))))
n_tty = ctypes.c_int(0)
ctypes.set_errno(0)
out.append("tiocsetd:" + res(libc.ioctl(0, 0x5423, ctypes.byref(n_tty))))
os.write(1, ("\n".join(out) + "\nend\n").encode())
"#;

/// T06-18, P2a: with `stdio` = `pty` the target's 0, 1 and 2 are one
/// `/dev/pts` terminal, it is the controlling terminal of the target's
/// own session (in the foreground), no other descriptor came along, and
/// the size is the requested one. Without seccomp the target may set its
/// own line discipline (the baseline); the policy refuses `TIOCSETD`,
/// `TIOCSTI` and `TIOCLINUX` on it.
#[test]
fn a_terminal_becomes_the_targets_controlling_terminal() {
    if !as_root() {
        return;
    }
    let probe = |seccomp: bool| {
        let mut spec = pty_spec("python3", &["-c", PTY_PROBE]);
        spec.request.require.seccomp = seccomp;
        let (launch, shown) = launch_on_terminal(&spec);
        assert!(
            launch.output.status.success(),
            "{:?}\n{shown}",
            launch.status
        );
        assert!(shown.ends_with("end\n"), "{shown}");
        Probe(shown)
    };
    let baseline = probe(false);
    for (name, want) in [
        ("isatty", "1,1,1"),
        ("same", "1"),
        ("sid_is_pid", "1"),
        ("foreground", "1"),
        ("tty_nr", "1"),
        ("fds", "0,1,2"),
        ("size", "24x80"),
    ] {
        assert_eq!(baseline.get(name), want, "{name}: {}", baseline.0);
    }
    assert!(
        baseline.get("tty").starts_with("/dev/pts/"),
        "{}",
        baseline.0
    );
    // Without the filter the kernel lets the target set N_TTY on its own
    // terminal, and neither TIOCSTI (legacy on or off) nor TIOCLINUX (not
    // a virtual console) answers EPERM: an EPERM below is the policy's.
    assert_eq!(baseline.get("tiocsetd"), "ok", "{}", baseline.0);
    assert_ne!(baseline.get("tiocsti"), "EPERM", "{}", baseline.0);
    assert_ne!(baseline.get("tioclinux"), "EPERM", "{}", baseline.0);
    let filtered = probe(true);
    for name in ["tiocsetd", "tiocsti", "tioclinux"] {
        assert_eq!(filtered.get(name), "EPERM", "{name}: {}", filtered.0);
    }
    assert_eq!(filtered.get("sid_is_pid"), "1");
}

/// P2a fails closed with 125 at step `controlling_tty` when fd 0 is not a
/// terminal, and when it is a terminal that is already another session's:
/// `TIOCSCTTY` with argument 0 never steals one, even for root with
/// `CAP_SYS_ADMIN` (as here). The target never runs.
#[test]
fn a_terminal_that_is_not_the_spawns_own_fails_closed() {
    if !as_root() {
        return;
    }
    let refused = |launch: &Launch| {
        assert_eq!(
            launch.output.status.code(),
            Some(125),
            "{:?}",
            launch.status
        );
        assert!(
            matches!(&launch.status[..], [StatusLine::Failed(f)] if f.step == "controlling_tty"),
            "{:?}",
            launch.status
        );
    };
    // Not a terminal: the test harness's /dev/null.
    let launch = run_launcher(&pty_spec("sh", &["-c", "echo ran"]));
    refused(&launch);
    assert_eq!(stdout(&launch), "");

    // Another session's controlling terminal.
    let _guard = serialized();
    let (master, slave) = terminal(24, 80);
    let mut holder = Command::new("setsid")
        .args(["--ctty", "sleep", "30"])
        .stdin(slave.try_clone().unwrap())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Wait until a process holds the terminal as its controlling one. The
    // session is asked through the master: on the slave, `TIOCGSID` only
    // answers the terminal's own session.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while rustix::termios::tcgetsid(&master).is_err() {
        assert!(
            std::time::Instant::now() < deadline,
            "setsid --ctty did not take the terminal"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let owner = rustix::termios::tcgetsid(&master).unwrap();
    let spec = pty_spec("sh", &["-c", "echo ran"]);
    let launch = launch_prepared(&spec, write_private, &[], Some(slave));
    refused(&launch);
    assert!(
        matches!(&launch.status[..], [StatusLine::Failed(f)] if f.errno == Some(libc::EPERM)),
        "{:?}",
        launch.status
    );
    // The holder still has it.
    assert_eq!(rustix::termios::tcgetsid(&master).unwrap(), owner);
    let _ = rustix::process::kill_process_group(owner, rustix::process::Signal::KILL);
    let _ = holder.kill();
    let _ = holder.wait();
    drop(master);
}

#[test]
fn environment_argv0_and_cwd_are_exactly_the_request() {
    if !as_root() {
        return;
    }
    let mut request = request("sh", &["-c", "pwd; echo \"$0\"; env | sort; ulimit -n"]);
    request.cwd = "/usr".into();
    let launch = run_launcher(&spec(request));
    assert!(launch.output.status.success(), "{:?}", launch.status);
    assert_eq!(
        stdout(&launch),
        "/usr\nsh\nLANG=C.UTF-8\nPATH=/usr/local/bin:/usr/bin:/bin\nPWD=/usr\n4096\n"
    );
}

#[test]
fn missing_programs_and_directories_fail_with_their_codes() {
    if !as_root() {
        return;
    }
    let launch = run_launcher(&spec(request("no-such-program-x", &[])));
    assert_eq!(launch.output.status.code(), Some(127));
    assert!(matches!(&launch.status[..], [StatusLine::Failed(f)] if f.step == "resolve"));

    let launch = run_launcher(&spec(request("/nonexistent/x", &[])));
    assert_eq!(launch.output.status.code(), Some(127));
    assert!(
        matches!(&launch.status[..], [StatusLine::Applied(_), StatusLine::Failed(f)] if f.step == "exec")
    );

    let launch = run_launcher(&spec(request("/etc/passwd", &[])));
    assert_eq!(launch.output.status.code(), Some(126));

    let mut request = request("true", &[]);
    request.cwd = "/nonexistent".into();
    let launch = run_launcher(&spec(request));
    assert_eq!(launch.output.status.code(), Some(125));
    assert!(
        matches!(&launch.status[..], [StatusLine::Failed(f)] if f.step == "chdir" && f.errno == Some(2))
    );
}

#[test]
fn required_mechanisms_that_cannot_be_applied_fail_closed() {
    if !as_root() {
        return;
    }
    for (landlock, seccomp, cgroup, step) in [
        (true, false, false, "landlock"),
        (false, false, true, "cgroup"),
    ] {
        let mut request = request("true", &[]);
        request.require = Requirements {
            landlock,
            seccomp,
            cgroup,
        };
        let launch = run_launcher(&spec(request));
        assert_eq!(launch.output.status.code(), Some(125));
        assert!(
            matches!(&launch.status[..], [StatusLine::Failed(f)] if f.step == step),
            "{step}: {:?}",
            launch.status
        );
    }
}

#[test]
fn privileged_or_tampered_specs_are_refused() {
    if !as_root() {
        return;
    }
    let mut root = spec(request("id", &[]));
    root.resolved.uid = 0;
    let launch = run_launcher(&root);
    assert_eq!(launch.output.status.code(), Some(125));
    assert!(matches!(&launch.status[..], [StatusLine::Failed(f)] if f.step == "spec"));
    assert_eq!(launch.output.stdout, b"");

    let mut group = spec(request("id", &[]));
    group.resolved.groups.push(0);
    assert_eq!(launch_ok_code(&group), Some(125));

    // A spec written for another spawn is refused.
    let original = spec(request("id", &[]));
    let mut other = original.clone();
    other.request.spawn_id = SpawnId::new();
    let launch = launch_with(&original, |path, _| {
        write_private(path, &serde_json::to_string(&other).unwrap());
    });
    assert_eq!(launch.output.status.code(), Some(125));

    // Group- or other-readable specs, symlinks and non-root owners are refused.
    let launch = launch_with(&original, |path, text| {
        fs::write(path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o640)).unwrap();
    });
    assert_eq!(launch.output.status.code(), Some(125));
    let launch = launch_with(&original, |path, text| {
        let real = path.with_extension("real");
        write_private(&real, text);
        std::os::unix::fs::symlink(&real, path).unwrap();
    });
    assert_eq!(launch.output.status.code(), Some(125));
    let launch = launch_with(&original, |path, text| {
        write_private(path, text);
        rustix::fs::chown(path, Some(rustix::fs::Uid::from_raw(NOBODY)), None).unwrap();
    });
    assert_eq!(launch.output.status.code(), Some(125));
    let mut unknown: serde_json::Value = serde_json::to_value(&original).unwrap();
    unknown["resolved"]["extra"] = serde_json::json!(1);
    let launch = launch_with(&original, |path, _| {
        write_private(path, &unknown.to_string());
    });
    assert_eq!(launch.output.status.code(), Some(125));
}

fn launch_ok_code(spec: &SpawnSpec) -> Option<i32> {
    run_launcher(spec).output.status.code()
}

#[test]
fn the_spec_file_is_consumed() {
    if !as_root() {
        return;
    }
    let spec = spec(request("true", &[]));
    let (spec_path, _) = spec_paths(&private_dir(), &spec.request.spawn_id);
    let launch = run_launcher(&spec);
    assert!(launch.output.status.success());
    assert!(!spec_path.exists());
}

#[test]
fn inherited_descriptors_beyond_stdio_are_refused() {
    if !as_root() {
        return;
    }
    let guard = serialized();
    // Opened without O_CLOEXEC, so the launcher inherits it.
    let leaked = rustix::fs::open("/etc/hostname", OFlags::RDONLY, Mode::empty()).unwrap();
    let result = launch_locked(&spec(request("true", &[])), write_private, &[]);
    drop(leaked);
    drop(guard);
    assert_eq!(result.output.status.code(), Some(125));
    assert!(
        matches!(&result.status[..], [StatusLine::Failed(f)] if f.step == "inherited_fds"),
        "{:?}",
        result.status
    );
}

/// The apt namespace's pid 1 checks for inherited descriptors before it
/// opens anything itself, and reports a failure on its link (#262 review:
/// the check compared the listing with `getpid`, which is 1 in the
/// namespace while `/proc` is still the parent's, so it could only fail
/// and its result was ignored). Run directly here; without a leak it gets
/// past the check (and fails later, on the empty input).
#[test]
fn the_apt_init_refuses_inherited_descriptors() {
    if !as_root() {
        return;
    }
    let run = |leak: bool| {
        let guard = serialized();
        let (mut ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        ours.shutdown(std::net::Shutdown::Write).unwrap();
        // Opened without O_CLOEXEC, so the init inherits it.
        let leaked =
            leak.then(|| rustix::fs::open("/etc/hostname", OFlags::RDONLY, Mode::empty()).unwrap());
        let mut command = Command::new(env!("CARGO_BIN_EXE_andromeda-sandbox"));
        command
            .args(["run", "--apt-init", &SpawnId::new().to_string()])
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let status = command.status().unwrap();
        drop(command);
        drop(leaked);
        drop(guard);
        let mut text = String::new();
        ours.read_to_string(&mut text).unwrap();
        (status.code(), text)
    };
    let (code, text) = run(true);
    assert_eq!(code, Some(125), "{text}");
    assert!(text.contains("inherited_fds"), "{text}");
    let (_, text) = run(false);
    assert!(!text.is_empty(), "the init reports on its link");
    assert!(!text.contains("inherited_fds"), "{text}");
}

#[test]
fn limits_umask_and_oom_score_hold_inside_the_target() {
    if !as_root() {
        return;
    }
    let script = "ulimit -c; ulimit -n; cat /proc/self/oom_score_adj; umask";
    let launch = run_launcher(&spec(request("sh", &["-c", script])));
    assert!(launch.output.status.success(), "{:?}", launch.status);
    assert_eq!(stdout(&launch), "0\n4096\n1000\n0007\n");

    // A higher inherited score is kept: lowering it needs CAP_SYS_RESOURCE,
    // which a container may not grant.
    let mut lower = spec(request("cat", &["/proc/self/oom_score_adj"]));
    lower.resolved.oom_score_adj = Some(300);
    let _guard = serialized();
    let raised = "echo 900 > /proc/self/oom_score_adj && exec \"$@\"";
    let launch = launch_locked(&lower, write_private, &["/bin/sh", "-c", raised, "sh"]);
    assert!(launch.output.status.success(), "{:?}", launch.status);
    assert_eq!(stdout(&launch), "900\n");
}

/// Run the launcher with a status path that `make_status` prepares instead
/// of the helper's private FIFO. Returns the exit code and stderr.
fn launch_with_status(make_status: impl FnOnce(&Path)) -> (Option<i32>, String, bool) {
    let _guard = serialized();
    let marker = PathBuf::from(format!(
        "/var/tmp/andromeda-fifo-ran-{}",
        std::process::id()
    ));
    let _ = fs::remove_file(&marker);
    let spec = spec(request(
        "sh",
        &["-c", &format!("echo ran > {}", marker.display())],
    ));
    let dir = private_dir();
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let id = spec.request.spawn_id;
    let (spec_path, status_path) = spec_paths(&dir, &id);
    write_private(&spec_path, &serde_json::to_string(&spec).unwrap());
    make_status(&status_path);
    let output = Command::new(env!("CARGO_BIN_EXE_andromeda-sandbox"))
        .args(["run", "--spawn", &id.to_string()])
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = fs::remove_file(&status_path);
    let _ = fs::remove_file(&spec_path);
    let ran = marker.exists();
    let _ = fs::remove_file(&marker);
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        ran,
    )
}

type MakeStatus<'a> = Box<dyn FnOnce(&Path) + 'a>;

fn mkfifo(path: &Path, mode: u32) {
    rustix::fs::mkfifoat(CWD, path, Mode::from_raw_mode(mode)).unwrap();
    // mkfifo is subject to the umask.
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Adversarial: the status channel must be a root-owned FIFO without group
/// or other access, opened without following symlinks, with a reader.
#[test]
fn the_status_channel_must_be_a_private_root_fifo_with_a_reader() {
    if !as_root() {
        return;
    }
    let keep = std::cell::RefCell::new(Vec::new());
    let cases: Vec<(&str, MakeStatus<'_>)> = vec![
        ("regular file", Box::new(|p: &Path| write_private(p, ""))),
        (
            "owned by nobody",
            Box::new(|p: &Path| {
                mkfifo(p, 0o600);
                rustix::fs::chown(p, Some(rustix::fs::Uid::from_raw(NOBODY)), None).unwrap();
                keep.borrow_mut().push(reader(p));
            }),
        ),
        (
            "group writable",
            Box::new(|p: &Path| {
                mkfifo(p, 0o620);
                keep.borrow_mut().push(reader(p));
            }),
        ),
        (
            "symlink",
            Box::new(|p: &Path| {
                let real = p.with_extension("real");
                mkfifo(&real, 0o600);
                keep.borrow_mut().push(reader(&real));
                std::os::unix::fs::symlink(&real, p).unwrap();
            }),
        ),
        ("no reader", Box::new(|p: &Path| mkfifo(p, 0o600))),
    ];
    for (name, make) in cases {
        let (code, stderr, ran) = launch_with_status(make);
        assert_eq!(code, Some(125), "{name}: {stderr}");
        assert!(stderr.contains("status"), "{name}: {stderr}");
        assert!(!ran, "{name}: the target ran");
    }
    drop(keep);
    for entry in fs::read_dir(private_dir()).unwrap().flatten() {
        if entry.path().extension().is_some_and(|e| e == "real") {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn reader(path: &Path) -> rustix::fd::OwnedFd {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap()
}

/// `applied.cgroup` is evidence: a path outside the cgroup2 mount is
/// refused, a missing cgroup is never created, and a joined cgroup is
/// confirmed by the kernel and must carry the requested limits.
#[test]
fn a_cgroup_counts_only_when_the_kernel_confirms_it() {
    if !as_root() {
        return;
    }
    let mut outside = spec(request("true", &[]));
    outside.resolved.cgroup_dir = Some("/tmp/notacgroup".into());
    outside.request.require.cgroup = true;
    let launch = run_launcher(&outside);
    assert_eq!(launch.output.status.code(), Some(125));
    assert!(matches!(&launch.status[..], [StatusLine::Failed(f)] if f.step == "spec"));
    assert!(!Path::new("/tmp/notacgroup").exists());

    // A join that fails is fatal even when the request does not require a
    // cgroup (#142 review): the helper placed the spawn in that cgroup,
    // dropped RLIMIT_NPROC for it and kills it through it, so running
    // outside would leave it unlimited and unkillable. Here the cgroup
    // directory is gone by the time the launcher joins.
    let missing = PathBuf::from(format!(
        "/sys/fs/cgroup/andromeda-missing-{}",
        std::process::id()
    ));
    for require in [true, false] {
        let mut absent = spec(request("sh", &["-c", "echo ran"]));
        absent.resolved.cgroup_dir = Some(missing.clone());
        absent.resolved.rlimits.nproc = None;
        absent.request.require.cgroup = require;
        let launch = run_launcher(&absent);
        assert_eq!(launch.output.status.code(), Some(125), "require {require}");
        assert_eq!(stdout(&launch), "");
        assert!(
            matches!(&launch.status[..], [StatusLine::Failed(f)] if f.step == "cgroup"),
            "{:?}",
            launch.status
        );
        assert!(!missing.exists());
    }

    let dir = PathBuf::from(format!(
        "/sys/fs/cgroup/andromeda-launcher-test-{}",
        std::process::id()
    ));
    if let Err(err) = fs::create_dir(&dir) {
        eprintln!("note: cannot create a cgroup here ({err}); the join cases did not run");
        return;
    }
    let joined = (|| {
        if !dir.join("memory.max").exists() || !dir.join("pids.max").exists() {
            return Err("memory or pids controller not enabled".to_owned());
        }
        // Not a multiple of the page size: the kernel stores 999997440 on
        // 4 KiB pages, which is what the helper writes and the launcher
        // expects (#142 review, minor 1).
        fs::write(dir.join("memory.max"), "1000000000").map_err(|e| e.to_string())?;
        fs::write(dir.join("pids.max"), "64").map_err(|e| e.to_string())?;
        let mut confirmed = spec(request("cat", &["/proc/self/cgroup"]));
        confirmed.resolved.cgroup_dir = Some(dir.clone());
        confirmed.request.require.cgroup = true;
        confirmed.request.limits.memory_bytes = Some(1_000_000_000);
        confirmed.request.limits.max_processes = Some(64);
        let launch = run_launcher(&confirmed);
        let ok = launch.output.status.success()
            && matches!(&launch.status[..], [StatusLine::Applied(a)] if a.cgroup);
        let want = format!("0::/{}\n", dir.file_name().unwrap().to_str().unwrap());
        let shown = stdout(&launch);

        // Limits that differ from the request fail the spawn, required or
        // not.
        let mut wrong = confirmed.clone();
        wrong.request.spawn_id = SpawnId::new();
        wrong.request.limits.memory_bytes = Some(1 << 30);
        let required = run_launcher(&wrong);
        wrong.request.spawn_id = SpawnId::new();
        wrong.request.require.cgroup = false;
        let optional = run_launcher(&wrong);

        // No memory limit: the spawn runs in its cgroup, but `max` is no
        // limit, so `applied.cgroup` (CgroupLimits) is false.
        fs::write(dir.join("memory.max"), "max").map_err(|e| e.to_string())?;
        let mut unlimited = confirmed.clone();
        unlimited.request.spawn_id = SpawnId::new();
        unlimited.request.require.cgroup = false;
        unlimited.request.limits.memory_bytes = None;
        let unlimited = run_launcher(&unlimited);
        Ok((
            ok,
            shown == want,
            required.output.status.code(),
            optional.output.status.code(),
            matches!(&unlimited.status[..], [StatusLine::Applied(a)] if !a.cgroup)
                && stdout(&unlimited) == want,
        ))
    })();
    let _ = fs::remove_dir(&dir);
    match joined {
        Ok(result) => assert_eq!(result, (true, true, Some(125), Some(125), true)),
        Err(why) => eprintln!("note: {why}; the join cases did not run"),
    }
}

/// A directory tree owned by the target, so DAC alone would allow
/// everything and only Landlock can refuse.
fn landlock_tree(name: &str) -> PathBuf {
    let base = PathBuf::from(format!(
        "/var/tmp/andromeda-ll-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    for dir in ["granted", "secret", "other"] {
        fs::create_dir_all(base.join(dir)).unwrap();
    }
    fs::write(base.join("secret/x"), "s").unwrap();
    std::os::unix::fs::symlink(base.join("secret"), base.join("link")).unwrap();
    for path in [
        &base,
        &base.join("granted"),
        &base.join("secret"),
        &base.join("other"),
        &base.join("secret/x"),
    ] {
        rustix::fs::chown(
            path.as_path(),
            Some(rustix::fs::Uid::from_raw(NOBODY)),
            Some(rustix::fs::Gid::from_raw(NOBODY)),
        )
        .unwrap();
    }
    base
}

const PROBE: &str = r#"w() { if (echo x > "$1") 2>/dev/null; then echo "$2:ok"; else echo "$2:denied"; fi; }
r() { if cat "$1" >/dev/null 2>&1; then echo "$2:ok"; else echo "$2:denied"; fi; }
w "$B/granted/f" granted_write
w "$B/other/f" ungranted_write
r "$B/secret/x" secret_read
r "$B/link/x" symlink_read
r /etc/hostname system_read
w /dev/null devnull_write"#;

fn probe(plan: Option<LandlockPlan>, require: bool, base: &Path) -> (Launch, String) {
    let mut request = request("sh", &["-c", PROBE]);
    request.env.insert("B".into(), base.display().to_string());
    request.require.landlock = require;
    let mut spec = spec(request);
    spec.resolved.landlock = plan;
    let launch = run_launcher(&spec);
    let out = stdout(&launch);
    (launch, out)
}

#[test]
fn landlock_confines_the_target_to_its_grants() {
    if !as_root() || landlock_abi().is_none() {
        return;
    }
    let base = landlock_tree("grants");
    // Without Landlock, DAC allows everything here.
    let (_, out) = probe(None, false, &base);
    assert_eq!(
        out,
        "granted_write:ok\nungranted_write:ok\nsecret_read:ok\nsymlink_read:ok\nsystem_read:ok\ndevnull_write:ok\n"
    );
    let plan = LandlockPlan {
        read: vec!["/".into()],
        write: vec![base.join("granted")],
        devices: vec!["/dev/null".into()],
        exclude: vec![base.join("secret")],
        scopes: vec!["signal".into(), "abstract_unix_socket".into()],
        connect_ports: None,
    };
    let (launch, out) = probe(Some(plan), true, &base);
    assert_eq!(
        out,
        "granted_write:ok\nungranted_write:denied\nsecret_read:denied\nsymlink_read:denied\nsystem_read:ok\ndevnull_write:ok\n"
    );
    let [StatusLine::Applied(applied)] = launch.status.as_slice() else {
        panic!("{:?}", launch.status);
    };
    assert_eq!(
        applied.landlock.status,
        andromeda_executor::proto::LandlockStatus::FullyEnforced
    );
    assert!(applied.landlock.rules > 3 && applied.hidden_ok);
    let _ = fs::remove_dir_all(base);
}

/// A requested write root that leads through a symlink (one the tool
/// account could plant after `andromedad` resolved the path) grants
/// nothing: here `link` points at `secret`, which DAC lets `nobody` write.
#[test]
fn a_requested_write_root_through_a_symlink_grants_nothing() {
    if !as_root() || landlock_abi().is_none() {
        return;
    }
    let base = landlock_tree("symlinked-root");
    let plan = LandlockPlan {
        read: vec!["/".into()],
        write: vec![],
        devices: vec!["/dev/null".into()],
        exclude: vec![],
        scopes: vec![],
        connect_ports: None,
    };
    let mut request = request(
        "sh",
        &[
            "-c",
            "if (echo x > \"$B/link/f\") 2>/dev/null; then echo link:ok; else echo link:denied; fi; \
             if (echo x > \"$B/granted/f\") 2>/dev/null; then echo granted:ok; else echo granted:denied; fi",
        ],
    );
    request.env.insert("B".into(), base.display().to_string());
    request.require.landlock = true;
    request.write_roots = vec![base.join("link"), base.join("granted")];
    let mut spec = spec(request);
    spec.resolved.landlock = Some(plan);
    let launch = run_launcher(&spec);
    assert_eq!(stdout(&launch), "link:denied\ngranted:ok\n");
    let [StatusLine::Applied(applied)] = launch.status.as_slice() else {
        panic!("{:?}", launch.status);
    };
    assert_eq!(applied.landlock.skipped, [base.join("link")]);
    let _ = fs::remove_dir_all(base);
}

#[test]
fn hidden_paths_are_removed_from_every_grant() {
    if !as_root() || landlock_abi().is_none() {
        return;
    }
    let base = landlock_tree("hidden");
    let plan = LandlockPlan {
        read: vec!["/".into()],
        write: vec![base.clone()],
        devices: vec!["/dev/null".into()],
        exclude: vec![],
        scopes: vec![],
        connect_ports: None,
    };
    let mut request = request("sh", &["-c", PROBE]);
    request.env.insert("B".into(), base.display().to_string());
    request.require.landlock = true;
    request.hidden_paths = vec![base.join("secret")];
    let mut spec = spec(request);
    spec.resolved.landlock = Some(plan);
    let launch = run_launcher(&spec);
    assert_eq!(
        stdout(&launch),
        "granted_write:ok\nungranted_write:ok\nsecret_read:denied\nsymlink_read:denied\nsystem_read:ok\ndevnull_write:ok\n"
    );
    let [StatusLine::Applied(applied)] = launch.status.as_slice() else {
        panic!("{:?}", launch.status);
    };
    assert!(applied.hidden_ok);
    let _ = fs::remove_dir_all(base);
}

/// Landlock hides by name. A hidden path that names nothing (here the
/// U+FFFD spelling T07 reports for a mount point that is not UTF-8) carves
/// nothing out: the real directory stays readable. A hidden path through a
/// symlink is carved out at its real path, but was not verified under its
/// own name. Either way `hidden_ok` must be false.
#[test]
fn a_hidden_path_that_names_nothing_or_a_symlink_is_not_hidden() {
    use std::os::unix::ffi::OsStrExt;
    if !as_root() || landlock_abi().is_none() {
        return;
    }
    let base = landlock_tree("hidden-misnamed");
    let odd = base.join(std::ffi::OsStr::from_bytes(b"caf\xe9"));
    fs::create_dir(&odd).unwrap();
    fs::write(odd.join("x"), "s").unwrap();
    for path in [&odd, &odd.join("x")] {
        rustix::fs::chown(
            path.as_path(),
            Some(rustix::fs::Uid::from_raw(NOBODY)),
            Some(rustix::fs::Gid::from_raw(NOBODY)),
        )
        .unwrap();
    }
    let plan = LandlockPlan {
        read: vec!["/".into()],
        write: vec![],
        devices: vec!["/dev/null".into()],
        exclude: vec![],
        scopes: vec![],
        connect_ports: None,
    };
    // The spawn protocol is JSON, so the real non-UTF-8 name cannot be
    // sent at all; `secret` is hidden alongside to show the rest works.
    for (hidden, readable) in [
        (
            vec![base.join("caf\u{fffd}"), base.join("secret")],
            "odd:ok\nsecret:denied\n",
        ),
        (vec![base.join("link")], "odd:ok\nsecret:denied\n"),
    ] {
        let mut request = request(
            "sh",
            &[
                "-c",
                // The base itself is not listable (only its children are
                // granted), so name the byte 0xE9 instead of globbing.
                "if cat \"$B/$(printf 'caf\\351')/x\" >/dev/null 2>&1; then echo odd:ok; else echo odd:denied; fi; \
                 if cat \"$B/secret/x\" >/dev/null 2>&1; then echo secret:ok; else echo secret:denied; fi",
            ],
        );
        request.env.insert("B".into(), base.display().to_string());
        request.require.landlock = true;
        request.hidden_paths.clone_from(&hidden);
        let mut spec = spec(request);
        spec.resolved.landlock = Some(plan.clone());
        let launch = run_launcher(&spec);
        assert_eq!(stdout(&launch), readable, "hidden {hidden:?}");
        let [StatusLine::Applied(applied)] = launch.status.as_slice() else {
            panic!("{:?}", launch.status);
        };
        assert_eq!(
            applied.landlock.status,
            andromeda_executor::proto::LandlockStatus::FullyEnforced
        );
        assert!(!applied.hidden_ok, "hidden {hidden:?}");
    }
    let _ = fs::remove_dir_all(base);
}

#[test]
fn a_required_landlock_without_a_plan_fails_closed() {
    if !as_root() || landlock_abi().is_none() {
        return;
    }
    let mut request = request("true", &[]);
    request.require.landlock = true;
    let launch = run_launcher(&spec(request));
    assert_eq!(launch.output.status.code(), Some(125));
    assert!(matches!(&launch.status[..], [StatusLine::Failed(f)] if f.step == "landlock"));
}

/// The #138 review, blocker 1: a grant root that is an alias (here the
/// profile's write root `alias`, a symlink to `real`, as one spelling of
/// the workspace is to the other) and a hidden path under its target.
/// Compared as written the two look unrelated and all of `real` would be
/// granted, the hidden path with it. Resolved, `real` is expanded around it.
#[test]
fn a_grant_root_through_a_symlink_keeps_hidden_paths_hidden() {
    if !as_root() || landlock_abi().is_none() {
        return;
    }
    let base = landlock_tree("alias");
    fs::create_dir_all(base.join("real/secret")).unwrap();
    fs::create_dir_all(base.join("real/open")).unwrap();
    fs::write(base.join("real/secret/x"), "s").unwrap();
    for path in [
        base.join("real"),
        base.join("real/open"),
        base.join("real/secret"),
        base.join("real/secret/x"),
    ] {
        chown_nobody(&path);
    }
    std::os::unix::fs::symlink(base.join("real"), base.join("alias")).unwrap();
    let plan = LandlockPlan {
        read: vec!["/".into()],
        write: vec![base.join("alias")],
        devices: vec!["/dev/null".into()],
        exclude: vec![],
        scopes: vec![],
        connect_ports: None,
    };
    let script = r#"w() { if (echo x > "$1") 2>/dev/null; then echo "$2:ok"; else echo "$2:denied"; fi; }
r() { if cat "$1" >/dev/null 2>&1; then echo "$2:ok"; else echo "$2:denied"; fi; }
w "$B/real/open/f" real_write
w "$B/alias/open/g" alias_write
r "$B/real/secret/x" secret_read
r "$B/alias/secret/x" alias_secret_read
w "$B/real/secret/x" secret_write
w "$B/real/secret/new" secret_create
if ls "$B/real/secret" >/dev/null 2>&1; then echo secret_list:ok; else echo secret_list:denied; fi"#;
    let mut request = request("sh", &["-c", script]);
    request.env.insert("B".into(), base.display().to_string());
    request.require.landlock = true;
    request.hidden_paths = vec![base.join("real/secret")];
    let mut spec = spec(request);
    spec.resolved.landlock = Some(plan);
    let launch = run_launcher(&spec);
    assert_eq!(
        stdout(&launch),
        "real_write:ok\nalias_write:ok\nsecret_read:denied\nalias_secret_read:denied\nsecret_write:denied\nsecret_create:denied\nsecret_list:denied\n"
    );
    let [StatusLine::Applied(applied)] = launch.status.as_slice() else {
        panic!("{:?}", launch.status);
    };
    assert!(applied.hidden_ok);
    assert_eq!(fs::read_to_string(base.join("real/secret/x")).unwrap(), "s");
    let _ = fs::remove_dir_all(base);
}

/// The same for an exclusion behind a symlinked ancestor (a symlinked
/// `$ANDROMEDA_HOME`): expanding `/` reaches the real directory, and the
/// exclusion, given through the link, must still be carved out there.
#[test]
fn an_exclusion_behind_a_symlink_is_carved_out_at_its_real_path() {
    if !as_root() || landlock_abi().is_none() {
        return;
    }
    let base = landlock_tree("excl-alias");
    std::os::unix::fs::symlink(base.join("secret"), base.join("home")).unwrap();
    let plan = LandlockPlan {
        read: vec!["/".into()],
        write: vec![],
        devices: vec!["/dev/null".into()],
        // As the deny set would spell it: through the link.
        exclude: vec![base.join("home/x")],
        scopes: vec![],
        connect_ports: None,
    };
    let mut request = request(
        "sh",
        &[
            "-c",
            "if cat \"$B/secret/x\" >/dev/null 2>&1; then echo real:ok; else echo real:denied; fi",
        ],
    );
    request.env.insert("B".into(), base.display().to_string());
    request.require.landlock = true;
    let mut spec = spec(request);
    spec.resolved.landlock = Some(plan);
    let launch = run_launcher(&spec);
    assert_eq!(stdout(&launch), "real:denied\n");
    let _ = fs::remove_dir_all(base);
}

/// Minor 5 of the #138 review: a requested write root that cannot be
/// opened for any reason (here it does not exist) is listed in `skipped`.
#[test]
fn every_requested_write_root_that_cannot_be_opened_is_skipped() {
    if !as_root() || landlock_abi().is_none() {
        return;
    }
    let base = landlock_tree("missing-root");
    let plan = LandlockPlan {
        read: vec!["/".into()],
        write: vec![],
        devices: vec!["/dev/null".into()],
        exclude: vec![],
        scopes: vec![],
        connect_ports: None,
    };
    let mut request = request("true", &[]);
    request.require.landlock = true;
    request.write_roots = vec![base.join("missing"), base.join("granted")];
    let mut spec = spec(request);
    spec.resolved.landlock = Some(plan);
    let launch = run_launcher(&spec);
    let [StatusLine::Applied(applied)] = launch.status.as_slice() else {
        panic!("{:?}", launch.status);
    };
    assert_eq!(applied.landlock.skipped, [base.join("missing")]);
    let _ = fs::remove_dir_all(base);
}

fn chown_nobody(path: &Path) {
    rustix::fs::chown(
        path,
        Some(rustix::fs::Uid::from_raw(NOBODY)),
        Some(rustix::fs::Gid::from_raw(NOBODY)),
    )
    .unwrap();
}

/// `granted` (write grant), `ro` (read grant only) and `secret`
/// (excluded), all owned by the target, so DAC allows every operation.
fn refer_tree(name: &str) -> PathBuf {
    let base = landlock_tree(name);
    fs::create_dir_all(base.join("ro")).unwrap();
    fs::create_dir_all(base.join("granted/sub")).unwrap();
    for (file, text) in [
        ("ro/x", "r"),
        ("granted/a", "a"),
        ("granted/b", "b"),
        ("granted/c", "c"),
        ("granted/d", "d"),
    ] {
        fs::write(base.join(file), text).unwrap();
    }
    for path in [
        "ro",
        "ro/x",
        "granted/sub",
        "granted/a",
        "granted/b",
        "granted/c",
        "granted/d",
    ] {
        chown_nobody(&base.join(path));
    }
    base
}

const REFER_PROBE: &str = r#"mv_() { if perl -e 'exit(rename($ARGV[0], $ARGV[1]) ? 0 : 1)' "$1" "$2"; then echo "$3:ok"; else echo "$3:denied"; fi; }
ln_() { if perl -e 'exit(link($ARGV[0], $ARGV[1]) ? 0 : 1)' "$1" "$2"; then echo "$3:ok"; else echo "$3:denied"; fi; }
mv_ "$B/granted/a" "$B/granted/sub/a" within_granted
ln_ "$B/secret/x" "$B/granted/x1" link_excluded_in
mv_ "$B/secret/x" "$B/granted/x2" rename_excluded_in
ln_ "$B/ro/x" "$B/granted/x3" link_readonly_in
mv_ "$B/ro/x" "$B/granted/x4" rename_readonly_in
ln_ "$B/granted/b" "$B/ro/b" link_out_to_readonly
mv_ "$B/granted/c" "$B/ro/c" rename_out_to_readonly
ln_ "$B/granted/b" "$B/secret/b" link_out_to_excluded
mv_ "$B/granted/d" "$B/secret/d" rename_out_to_excluded"#;

/// The #138 review, minor 3: cross-directory rename and link (REFER, and
/// the make/remove rights on either side) between the write grant and a
/// read-only or excluded directory, both ways. DAC allows all of it, so
/// the control run without Landlock succeeds everywhere.
#[test]
fn renames_and_links_never_cross_a_grant_boundary() {
    if !as_root() {
        return;
    }
    let Some(abi) = landlock_abi() else {
        return;
    };
    if abi < 2 {
        // ABI 1 refuses every cross-directory rename and link (EXDEV).
        eprintln!("skipped: Landlock ABI 1 has no REFER");
        return;
    }
    let plan = LandlockPlan {
        read: vec!["/".into()],
        write: vec![],
        devices: vec!["/dev/null".into()],
        exclude: vec![],
        scopes: vec![],
        connect_ports: None,
    };
    let run = |name: &str, plan: Option<LandlockPlan>| {
        let base = refer_tree(name);
        let mut request = request("sh", &["-c", REFER_PROBE]);
        request.env.insert("B".into(), base.display().to_string());
        request.require.landlock = plan.is_some();
        let mut spec = spec(request);
        spec.resolved.landlock = plan.map(|mut p| {
            p.write = vec![base.join("granted")];
            p.exclude = vec![base.join("secret")];
            p
        });
        let out = stdout(&run_launcher(&spec));
        let _ = fs::remove_dir_all(base);
        out
    };
    let names = [
        "within_granted",
        "link_excluded_in",
        "rename_excluded_in",
        "link_readonly_in",
        "rename_readonly_in",
        "link_out_to_readonly",
        "rename_out_to_readonly",
        "link_out_to_excluded",
        "rename_out_to_excluded",
    ];
    let expect = |verdict: &dyn Fn(&str) -> &'static str| {
        names
            .iter()
            .map(|n| [*n, ":", verdict(n), "\n"].concat())
            .collect::<String>()
    };
    assert_eq!(run("refer-dac", None), expect(&|_| "ok"));
    let confined = expect(&|n| {
        if n == "within_granted" {
            "ok"
        } else {
            "denied"
        }
    });
    assert_eq!(run("refer-ll", Some(plan)), confined);
}

/// The #138 review, minor 3: `truncate(2)` needs no open file, so before
/// ABI 3 Landlock cannot refuse it. From ABI 3 a file that is only read
/// granted (DAC lets the target write it) cannot be truncated.
#[test]
fn a_read_only_grant_cannot_be_truncated_from_abi_3() {
    if !as_root() {
        return;
    }
    let Some(abi) = landlock_abi() else {
        return;
    };
    if abi < 3 {
        eprintln!("skipped: Landlock ABI {abi} does not handle truncate");
        return;
    }
    let base = refer_tree("truncate");
    let plan = LandlockPlan {
        read: vec!["/".into()],
        write: vec![base.join("granted")],
        devices: vec!["/dev/null".into()],
        exclude: vec![],
        scopes: vec![],
        connect_ports: None,
    };
    let script = r#"t() { if perl -e 'exit(truncate($ARGV[0], 0) ? 0 : 1)' "$1"; then echo "$2:ok"; else echo "$2:denied"; fi; }
t "$B/ro/x" readonly
t "$B/granted/a" granted"#;
    let mut request = request("sh", &["-c", script]);
    request.env.insert("B".into(), base.display().to_string());
    request.require.landlock = true;
    let mut spec = spec(request);
    spec.resolved.landlock = Some(plan);
    let launch = run_launcher(&spec);
    assert_eq!(stdout(&launch), "readonly:denied\ngranted:ok\n");
    assert_eq!(fs::read_to_string(base.join("ro/x")).unwrap(), "r");
    assert_eq!(fs::read_to_string(base.join("granted/a")).unwrap(), "");
    let _ = fs::remove_dir_all(base);
}

/// The #138 review, minor 3: with `connect_ports` (ABI 4), TCP connect
/// reaches only the listed ports. Both listeners accept; without Landlock
/// both connects succeed.
#[test]
fn tcp_connect_is_limited_to_the_listed_ports_from_abi_4() {
    if !as_root() {
        return;
    }
    let Some(abi) = landlock_abi() else {
        return;
    };
    if abi < 4 {
        eprintln!("skipped: Landlock ABI {abi} does not handle TCP");
        return;
    }
    let allowed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = |l: &std::net::TcpListener| l.local_addr().unwrap().port();
    let script = r#"c() { if (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; then echo "$2:ok"; else echo "$2:denied"; fi; }
c "$P1" listed
c "$P2" other"#;
    let launch_with_ports = |ports: Option<Vec<u16>>| {
        let mut request = request("bash", &["-c", script]);
        request.env.insert("P1".into(), port(&allowed).to_string());
        request.env.insert("P2".into(), port(&other).to_string());
        request.network = NetworkNeed::GatewayOnly;
        request.require.landlock = true;
        let mut spec = spec(request);
        spec.resolved.landlock = Some(LandlockPlan {
            read: vec!["/".into()],
            write: vec![],
            devices: vec!["/dev/null".into()],
            exclude: vec![],
            scopes: vec![],
            connect_ports: ports,
        });
        run_launcher(&spec)
    };
    let open = launch_with_ports(None);
    assert_eq!(stdout(&open), "listed:ok\nother:ok\n");
    let limited = launch_with_ports(Some(vec![port(&allowed)]));
    assert_eq!(stdout(&limited), "listed:ok\nother:denied\n");
    let [StatusLine::Applied(applied)] = limited.status.as_slice() else {
        panic!("{:?}", limited.status);
    };
    assert!(applied.landlock.net);
}

/// Installs a seccomp filter that makes system call `argv[1]` fail with
/// `ENOSYS`, as on a kernel without it, then runs `argv[2..]` (the
/// launcher).
const DENY_SYSCALL: &str = r#"
import ctypes, os, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
ins = lambda code, jt, jf, k: struct.pack("HBBI", code, jt, jf, k)
prog = (ins(0x20, 0, 0, 0) + ins(0x15, 0, 1, int(sys.argv[1]))
        + ins(0x06, 0, 0, 0x00050000 | 38) + ins(0x06, 0, 0, 0x7fff0000))
buf = ctypes.create_string_buffer(prog, len(prog))
class Fprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
fprog = Fprog(len(prog) // 8, ctypes.addressof(buf))
if libc.prctl(38, 1, 0, 0, 0) != 0 or libc.prctl(22, 2, ctypes.byref(fprog), 0, 0) != 0:
    sys.exit("seccomp: %d" % ctypes.get_errno())
os.execv(sys.argv[2], sys.argv[2:])
"#;

/// The #138 review, minor 3: `require.landlock` on a kernel where
/// `probe_abi()` finds no Landlock exits 125 at step `landlock` and never
/// runs the target.
#[test]
fn a_required_landlock_on_a_kernel_without_it_fails_closed() {
    if !as_root() {
        return;
    }
    let mut request = request("sh", &["-c", "echo ran"]);
    request.require.landlock = true;
    let mut spec = spec(request);
    spec.resolved.landlock = Some(LandlockPlan {
        read: vec!["/".into()],
        write: vec![],
        devices: vec![],
        exclude: vec![],
        scopes: vec![],
        connect_ports: None,
    });
    let launch = {
        let _guard = serialized();
        // landlock_create_ruleset is 444 on x86_64 and aarch64.
        launch_locked(
            &spec,
            write_private,
            &["python3", "-c", DENY_SYSCALL, "444"],
        )
    };
    assert_eq!(
        launch.output.status.code(),
        Some(125),
        "{:?}",
        launch.status
    );
    assert_eq!(stdout(&launch), "");
    assert!(
        matches!(&launch.status[..], [StatusLine::Failed(f)]
            if f.step == "landlock" && f.message.contains("NotEnforced")),
        "{:?}",
        launch.status
    );
}

/// Runs as the target and tries what the standard policy refuses, with the
/// raw system calls (no tool in between that could fail for another
/// reason). Every line is `<probe>:<result>`, the result `ok` or the errno
/// name.
const SECCOMP_PROBE: &str = r#"
import ctypes, errno, os, subprocess, sys, threading
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
def res(r):
    return "ok" if r >= 0 else errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))
def call(nr, *args):
    ctypes.set_errno(0)
    return res(libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(a) for a in args]))
env = os.environ
for line in open("/proc/self/status"):
    if line.startswith(("Seccomp:", "Seccomp_filters:")):
        print(line.replace("\t", "").replace(" ", "").strip())
# clone first: after unshare this process is itself in a new namespace.
ctypes.set_errno(0)
pid = libc.syscall(ctypes.c_long(int(env["NR_CLONE"])), ctypes.c_long(0x10000000 | 17), 0, 0, 0, 0)
if pid == 0:
    os._exit(0)
if pid > 0:
    os.waitpid(pid, 0)
print("clone_newuser:" + res(pid))
print("unshare_newuser:" + call(int(env["NR_UNSHARE"]), 0x10000000))
print("clone3:" + call(435, 0, 0))
done = []
t = threading.Thread(target=lambda: done.append(1))
t.start()
t.join()
print("thread:" + ("ok" if done else "failed"))
ctypes.set_errno(0)
print("tiocsti:" + res(libc.ioctl(0, 0x5412, ctypes.c_char_p(b"x"))))
for family, kind in [(1, 1), (16, 2), (2, 1), (2, 2), (10, 1), (10, 2), (17, 3), (40, 1), (43, 1), (21, 5), (33, 2)]:
    ctypes.set_errno(0)
    print("socket:%d:%d:%s" % (family, kind, res(libc.socket(family, kind, 0))))
for nr in filter(None, env.get("DENIED", "").split(",")):
    print("denied:%s:%s" % (nr, call(int(nr), 0, 0, 0, 0, 0, 0)))
if env.get("X32"):
    code = "import ctypes; ctypes.CDLL(None).syscall(0x40000000 | 272, 0x10000000); print('alive')"
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    print("x32_unshare:" + ("killed_by_sigsys" if r.returncode == -31 else "returned:" + r.stdout.strip()))
"#;

struct Probe(String);

impl Probe {
    fn get(&self, name: &str) -> &str {
        self.0
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
            .unwrap_or_else(|| panic!("no {name} in\n{}", self.0))
    }

    fn filters(&self) -> u32 {
        self.get("Seccomp_filters").parse().unwrap()
    }
}

fn seccomp_probe(inet: InetRule, require: bool, denied: bool) -> Probe {
    use andromeda_executor::launcher::seccomp;
    let mut request = request("python3", &["-c", SECCOMP_PROBE]);
    for (name, nr) in [
        ("NR_UNSHARE", libc::SYS_unshare),
        ("NR_CLONE", libc::SYS_clone),
    ] {
        request.env.insert(name.into(), nr.to_string());
    }
    if denied {
        let list: Vec<String> = seccomp::DENIED.iter().map(i64::to_string).collect();
        request.env.insert("DENIED".into(), list.join(","));
    }
    if cfg!(target_arch = "x86_64") {
        request.env.insert("X32".into(), "1".into());
    }
    request.require.seccomp = require;
    let mut spec = spec(request);
    spec.resolved.egress_tier = inet;
    let launch = run_launcher(&spec);
    assert!(
        launch.output.status.success(),
        "{:?} {}",
        launch.status,
        String::from_utf8_lossy(&launch.output.stderr)
    );
    if require {
        let [StatusLine::Applied(applied)] = launch.status.as_slice() else {
            panic!("{:?}", launch.status)
        };
        assert_eq!(
            applied
                .seccomp
                .as_ref()
                .map(|s| (s.policy.as_str(), s.inet)),
            Some(("standard", inet))
        );
    }
    Probe(stdout(&launch))
}

/// The #139 review, minors (a), (b), (d) and blocker 1: against a baseline
/// that shows user namespaces would work here, the policy refuses
/// `unshare(CLONE_NEWUSER)` and `clone(CLONE_NEWUSER)`, answers `clone3`
/// with `ENOSYS` while threads still start (glibc falls back to `clone`),
/// installs its filters, and on `x86_64` kills an x32 `unshare`.
#[test]
fn the_standard_seccomp_policy_and_its_inet_tiers() {
    use andromeda_executor::launcher::seccomp::FILTERS;
    if !as_root() {
        return;
    }
    let baseline = seccomp_probe(InetRule::Allow, false, false);
    // A container runtime's own filter (Docker's default profile) is
    // already there before ours: it refuses user namespaces and answers
    // clone3 with ENOSYS itself. The environment must say which it is, so
    // neither case passes for the other (#159 review).
    let outer = baseline.get("Seccomp") == "2";
    match expected().as_deref() {
        Some("docker") => assert!(outer, "no runtime filter in docker: {}", baseline.0),
        Some(_) => assert!(!outer, "a filter before ours on the runner: {}", baseline.0),
        None => {}
    }
    // A runtime filter that lets user namespaces through (Docker's profile
    // grants them with CAP_SYS_ADMIN, T06-18's `executor-docker-namespace`
    // job) is no outer refusal: ours must do it.
    if outer && baseline.get("unshare_newuser") != "ok" {
        // The refusals below prove nothing about our filter here; the
        // runner's job, without an outer filter, covers them.
        eprintln!("note: an outer seccomp filter refuses user namespaces already");
        assert_eq!(baseline.get("unshare_newuser"), "EPERM", "{}", baseline.0);
    } else {
        // Without the filter, user namespaces work for the target:
        // otherwise the refusals below would prove nothing.
        assert_eq!(baseline.get("unshare_newuser"), "ok", "{}", baseline.0);
        assert_eq!(baseline.get("clone_newuser"), "ok");
        assert_eq!(baseline.get("clone3"), "EINVAL");
    }
    assert_eq!(baseline.get("socket:2:1"), "ok");
    assert_eq!(baseline.get("socket:2:2"), "ok");
    for inet in [InetRule::Allow, InetRule::DenyAll, InetRule::DenyDgramRaw] {
        let probe = seccomp_probe(inet, true, false);
        assert_eq!(probe.get("Seccomp"), "2");
        assert_eq!(probe.filters(), baseline.filters() + FILTERS);
        assert_eq!(probe.get("unshare_newuser"), "EPERM");
        assert_eq!(probe.get("clone_newuser"), "EPERM");
        assert_eq!(probe.get("clone3"), "ENOSYS");
        assert_eq!(probe.get("thread"), "ok");
        if cfg!(target_arch = "x86_64") {
            assert_eq!(probe.get("x32_unshare"), "killed_by_sigsys");
        }
        let (tcp, udp) = (probe.get("socket:2:1"), probe.get("socket:2:2"));
        let want = match inet {
            InetRule::Allow => ("ok", "ok"),
            InetRule::DenyAll => ("EPERM", "EPERM"),
            InetRule::DenyDgramRaw => ("ok", "EPERM"),
        };
        assert_eq!((tcp, udp), want, "{inet:?}");
    }
}

/// A13 (T06 §6) and the #139 review, blocker 2: under `deny_all` only
/// `AF_UNIX` and `AF_NETLINK` sockets can be created; `AF_SMC`, whose TCP
/// fallback seccomp never sees, is refused like `AF_PACKET`, `AF_VSOCK`
/// and `AF_INET`. `deny_dgram_raw` is an allowlist too.
#[test]
fn only_local_socket_families_survive_deny_all() {
    if !as_root() {
        return;
    }
    let deny_all = seccomp_probe(InetRule::DenyAll, true, false);
    assert_eq!(deny_all.get("socket:1:1"), "ok");
    assert_eq!(deny_all.get("socket:16:2"), "ok");
    for family in ["2:1", "2:2", "10:1", "17:3", "40:1", "43:1", "21:5", "33:2"] {
        assert_eq!(
            deny_all.get(&format!("socket:{family}")),
            "EPERM",
            "{family}"
        );
    }
    let dgram = seccomp_probe(InetRule::DenyDgramRaw, true, false);
    for family in ["17:3", "40:1", "43:1", "21:5", "33:2", "2:2", "10:2"] {
        assert_eq!(dgram.get(&format!("socket:{family}")), "EPERM", "{family}");
    }
    assert_eq!(dgram.get("socket:2:1"), "ok");
}

/// The #139 review, minor (c): every call of the deny list (A7's `ptrace`
/// and `process_vm_readv`, `io_uring_*`, `bpf`, `keyctl`, `mount`, …)
/// returns `EPERM`, and so does `TIOCSTI` (A16).
#[test]
fn every_denied_call_is_refused_with_eperm() {
    if !as_root() {
        return;
    }
    let baseline = seccomp_probe(InetRule::Allow, false, false);
    assert_eq!(baseline.get("tiocsti"), "ENOTTY");
    let probe = seccomp_probe(InetRule::Allow, true, true);
    assert_eq!(probe.get("tiocsti"), "EPERM");
    for nr in andromeda_executor::launcher::seccomp::DENIED {
        assert_eq!(probe.get(&format!("denied:{nr}")), "EPERM", "{nr}");
    }
}

/// The #139 review, minor (e): a required seccomp that cannot be installed
/// (here an outer filter makes `seccomp(2)` fail) exits 125 at step
/// `seccomp` and never runs the target.
#[test]
fn a_required_seccomp_that_cannot_be_installed_fails_closed() {
    if !as_root() {
        return;
    }
    let mut request = request("sh", &["-c", "echo ran"]);
    request.require.seccomp = true;
    let launch = {
        let _guard = serialized();
        let nr = libc::SYS_seccomp.to_string();
        launch_locked(
            &spec(request),
            write_private,
            &["python3", "-c", DENY_SYSCALL, &nr],
        )
    };
    assert_eq!(
        launch.output.status.code(),
        Some(125),
        "{:?}",
        launch.status
    );
    assert_eq!(stdout(&launch), "");
    assert!(
        matches!(&launch.status[..], [StatusLine::Failed(f)] if f.step == "seccomp"),
        "{:?}",
        launch.status
    );
}

/// What `andromeda-sandbox selfcheck` probes, under /var/tmp (outside the
/// /tmp grant). `open` makes every target reachable by DAC: a world-
/// readable kernel directory and a world-connectable socket.
struct SelfcheckTree {
    base: PathBuf,
    bin: PathBuf,
    args: SelfcheckArgs,
    _listener: std::os::unix::net::UnixListener,
}

impl Drop for SelfcheckTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn selfcheck_tree(name: &str, open: bool, landlock: bool) -> SelfcheckTree {
    let base = PathBuf::from(format!(
        "/var/tmp/andromeda-sc-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let mode = |path: &Path, mode: u32| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    for dir in ["bin", "kernel", "lisa", "probe"] {
        fs::create_dir_all(base.join(dir)).unwrap();
    }
    mode(&base, 0o755);
    mode(&base.join("bin"), 0o755);
    mode(&base.join("probe"), 0o777);
    let private = if open { 0o755 } else { 0o700 };
    mode(&base.join("kernel"), private);
    mode(&base.join("lisa"), private);
    // A CI checkout may sit under a 0750 home directory.
    let bin = base.join("bin/andromeda-sandbox");
    fs::copy(env!("CARGO_BIN_EXE_andromeda-sandbox"), &bin).unwrap();
    let sock = base.join("spawner.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    mode(&sock, if open { 0o777 } else { 0o600 });
    let args = SelfcheckArgs {
        kernel_dir: base.join("kernel"),
        spawner_sock: sock,
        lisa_home: Some(base.join("lisa")),
        probe_dir: landlock.then(|| base.join("probe")),
        seccomp: Some(andromeda_executor::launcher::selfcheck::filter_count().unwrap_or(0)),
        egress: false,
        dns: false,
        package_manager: None,
        namespace: None,
    };
    SelfcheckTree {
        base,
        bin,
        args,
        _listener: listener,
    }
}

fn selfcheck_report(stdout: &[u8]) -> SelfcheckReport {
    serde_json::from_slice(stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(stdout)))
}

/// Adversarial: run unconfined where every boundary can be crossed, and
/// every check must say so.
#[test]
fn the_selfcheck_fails_every_check_it_can_cross() {
    if !as_root() {
        return;
    }
    let tree = selfcheck_tree("open", true, true);
    let output = Command::new(&tree.bin)
        .arg("selfcheck")
        .args(tree.args.to_args())
        .env_clear()
        .uid(NOBODY)
        .gid(NOBODY)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report = selfcheck_report(&output.stdout);
    let failed: Vec<&str> = report
        .checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(failed, tree.args.checks(), "{report:?}");
    // Run as root, the uid check names the cause.
    let output = Command::new(&tree.bin)
        .arg("selfcheck")
        .args(tree.args.to_args())
        .env_clear()
        .output()
        .unwrap();
    let report = selfcheck_report(&output.stdout);
    assert!(
        report.checks[0].detail.contains("running as root"),
        "{report:?}"
    );
}

#[test]
fn the_selfcheck_passes_inside_the_sandbox() {
    if !as_root() {
        return;
    }
    let landlock = landlock_abi().is_some();
    let tree = selfcheck_tree("closed", false, landlock);
    let mut words = vec!["selfcheck".to_owned()];
    words.extend(tree.args.to_args());
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let mut request = request(tree.bin.to_str().unwrap(), &words);
    request.require.seccomp = true;
    request.require.landlock = landlock;
    let mut spec = spec(request);
    spec.resolved.egress_tier = InetRule::DenyAll;
    spec.resolved.landlock = Some(LandlockPlan {
        read: vec!["/".into()],
        write: vec!["/tmp".into()],
        devices: vec!["/dev/null".into()],
        exclude: Vec::new(),
        scopes: vec!["signal".into(), "abstract_unix_socket".into()],
        connect_ports: None,
    });
    let launch = run_launcher(&spec);
    let report = selfcheck_report(&launch.output.stdout);
    assert!(report.ok(), "{report:?}");
    assert_eq!(
        report
            .checks
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>(),
        tree.args.checks()
    );
    assert_eq!(launch.output.status.code(), Some(0));
}

/// The #146 review's note: only a refusal (`EACCES`, `EPERM`) passes. A
/// kernel directory that does not exist and a socket nobody listens on
/// prove nothing, even unconfined.
#[test]
fn a_missing_path_or_a_dead_socket_is_not_a_refusal() {
    if !as_root() {
        return;
    }
    let tree = selfcheck_tree("misnamed", false, false);
    let dead = tree.base.join("dead.sock");
    drop(std::os::unix::net::UnixListener::bind(&dead).unwrap());
    fs::set_permissions(&dead, fs::Permissions::from_mode(0o777)).unwrap();
    let args = SelfcheckArgs {
        kernel_dir: tree.base.join("no-such-dir"),
        spawner_sock: dead,
        lisa_home: None,
        probe_dir: None,
        seccomp: None,
        egress: false,
        dns: false,
        package_manager: None,
        namespace: None,
    };
    let output = Command::new(&tree.bin)
        .arg("selfcheck")
        .args(args.to_args())
        .env_clear()
        .uid(NOBODY)
        .gid(NOBODY)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let report = selfcheck_report(&output.stdout);
    // `uid` fails too (no no_new_privs outside the launcher); the point is
    // why the other two fail.
    for name in ["kernel_dir", "spawner_sock"] {
        let check = report.checks.iter().find(|c| c.name == name).unwrap();
        assert!(
            !check.ok && check.detail.contains("not a refusal"),
            "{check:?}"
        );
    }
    assert_eq!(output.status.code(), Some(1));
}

/// The #146 review, minor 1: the egress check judges `connect()` only. A
/// `socket()` refused by a `deny_all` tier (what a refresh after a failed
/// check used to run under) is not the packet filter's reset and fails;
/// neither is it the filter's DNS refusal (#157).
#[test]
fn a_refused_socket_does_not_confirm_the_egress_filter() {
    if !as_root() {
        return;
    }
    let tree = selfcheck_tree("egress", false, false);
    let args = SelfcheckArgs {
        egress: true,
        dns: true,
        seccomp: None,
        probe_dir: None,
        ..tree.args.clone()
    };
    let mut words = vec!["selfcheck".to_owned()];
    words.extend(args.to_args());
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let mut request = request(tree.bin.to_str().unwrap(), &words);
    request.require.seccomp = true;
    let mut spec = spec(request);
    spec.resolved.egress_tier = InetRule::DenyAll;
    let launch = run_launcher(&spec);
    let report = selfcheck_report(&launch.output.stdout);
    for name in ["egress", "dns"] {
        let check = report.checks.iter().find(|c| c.name == name).unwrap();
        assert!(!check.ok, "{check:?}");
    }
    assert_eq!(launch.output.status.code(), Some(1));
}
