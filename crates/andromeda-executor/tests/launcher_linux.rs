//! End-to-end launcher tests (T06 §4.5). They play the helper's part:
//! write the spec, create the status FIFO, start `andromeda-sandbox run`.
//! They need root and the fixed private directory, so they skip unless the
//! test runs as root on Linux (CI runs this binary under `sudo`).
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard};

use andromeda_core::{NetworkNeed, Paths, install_layout};
use andromeda_executor::launcher::selfcheck::{SelfcheckArgs, SelfcheckReport};
use andromeda_executor::launcher::spec::{
    LandlockPlan, Resolved, ResolvedRlimits, SpawnSpec, StatusLine, spec_paths,
};
use andromeda_executor::proto::{
    Account, InetRule, OnDisconnect, ProfileName, Requirements, SpawnId, SpawnKind, SpawnLimits,
    SpawnRequest, StdioMode, StdioPlan,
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

fn as_root() -> bool {
    if rustix::process::geteuid().is_root() {
        return true;
    }
    eprintln!("skipped: launcher tests need root");
    false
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
            oom_score_adj: 1000,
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
    let output = command
        .args(["run", "--spawn", &id.to_string()])
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .unwrap();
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
    lower.resolved.oom_score_adj = 300;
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

    let missing = PathBuf::from(format!(
        "/sys/fs/cgroup/andromeda-missing-{}",
        std::process::id()
    ));
    let mut absent = spec(request("true", &[]));
    absent.resolved.cgroup_dir = Some(missing.clone());
    absent.request.require.cgroup = true;
    let launch = run_launcher(&absent);
    assert_eq!(launch.output.status.code(), Some(125));
    assert!(matches!(&launch.status[..], [StatusLine::Failed(f)] if f.step == "cgroup"));
    assert!(!missing.exists());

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
        fs::write(dir.join("memory.max"), "268435456").map_err(|e| e.to_string())?;
        fs::write(dir.join("pids.max"), "64").map_err(|e| e.to_string())?;
        let mut confirmed = spec(request("cat", &["/proc/self/cgroup"]));
        confirmed.resolved.cgroup_dir = Some(dir.clone());
        confirmed.request.require.cgroup = true;
        confirmed.request.limits.memory_bytes = Some(268_435_456);
        confirmed.request.limits.max_processes = Some(64);
        let launch = run_launcher(&confirmed);
        let ok = launch.output.status.success()
            && matches!(&launch.status[..], [StatusLine::Applied(a)] if a.cgroup);
        let want = format!("0::/{}\n", dir.file_name().unwrap().to_str().unwrap());
        let shown = stdout(&launch);

        // Limits that differ from the request do not count.
        let mut wrong = confirmed.clone();
        wrong.request.spawn_id = SpawnId::new();
        wrong.request.limits.memory_bytes = Some(1 << 30);
        let required = run_launcher(&wrong);
        wrong.request.spawn_id = SpawnId::new();
        wrong.request.require.cgroup = false;
        let optional = run_launcher(&wrong);
        Ok((
            ok,
            shown == want,
            required.output.status.code(),
            matches!(&optional.status[..], [StatusLine::Applied(a)] if !a.cgroup),
        ))
    })();
    let _ = fs::remove_dir(&dir);
    match joined {
        Ok(result) => assert_eq!(result, (true, true, Some(125), true)),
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
    if !as_root() {
        return;
    }
    if andromeda_executor::launcher::landlock::probe_abi().is_none() {
        eprintln!("skipped: no Landlock on this kernel");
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
    if !as_root() || andromeda_executor::launcher::landlock::probe_abi().is_none() {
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
    if !as_root() || andromeda_executor::launcher::landlock::probe_abi().is_none() {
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
/// U+FFFD spelling T07 reports for a mount point that is not UTF-8) or
/// that leads through a symlink carves nothing out: the real directory
/// stays readable, so `hidden_ok` must be false.
#[test]
fn a_hidden_path_that_names_nothing_or_a_symlink_is_not_hidden() {
    use std::os::unix::ffi::OsStrExt;
    if !as_root() || andromeda_executor::launcher::landlock::probe_abi().is_none() {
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
        (vec![base.join("link")], "odd:ok\nsecret:ok\n"),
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
    if !as_root() || andromeda_executor::launcher::landlock::probe_abi().is_none() {
        return;
    }
    let mut request = request("true", &[]);
    request.require.landlock = true;
    let launch = run_launcher(&spec(request));
    assert_eq!(launch.output.status.code(), Some(125));
    assert!(matches!(&launch.status[..], [StatusLine::Failed(f)] if f.step == "landlock"));
}

fn seccomp_probe(inet: InetRule, require: bool) -> String {
    let script = r"grep -E '^Seccomp(_filters)?:' /proc/self/status | tr -d '\t '
if (exec 3<>/dev/tcp/127.0.0.1/1) 2>&1 | grep -q 'not permitted'; then echo tcp:denied; else echo tcp:allowed; fi
if (exec 3<>/dev/udp/127.0.0.1/1) 2>&1 | grep -q 'not permitted'; then echo udp:denied; else echo udp:allowed; fi
if unshare -U true 2>&1 | grep -q 'not permitted'; then echo userns:denied; else echo userns:other; fi";
    let mut request = request("bash", &["-c", script]);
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
    stdout(&launch)
}

fn filter_count(out: &str) -> u32 {
    out.lines()
        .find_map(|l| l.strip_prefix("Seccomp_filters:"))
        .unwrap()
        .parse()
        .unwrap()
}

#[test]
fn the_standard_seccomp_policy_and_its_inet_tiers() {
    if !as_root() {
        return;
    }
    let baseline = seccomp_probe(InetRule::Allow, false);
    assert!(
        baseline.contains("tcp:allowed") && baseline.contains("udp:allowed"),
        "{baseline}"
    );
    let allow = seccomp_probe(InetRule::Allow, true);
    assert!(allow.contains("Seccomp:2"), "{allow}");
    assert_eq!(filter_count(&allow), filter_count(&baseline) + 2);
    assert!(
        allow.contains("tcp:allowed\nudp:allowed\nuserns:denied"),
        "{allow}"
    );
    let deny_all = seccomp_probe(InetRule::DenyAll, true);
    assert!(deny_all.contains("tcp:denied\nudp:denied"), "{deny_all}");
    let dgram = seccomp_probe(InetRule::DenyDgramRaw, true);
    assert!(dgram.contains("tcp:allowed\nudp:denied"), "{dgram}");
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
    let landlock = andromeda_executor::launcher::landlock::probe_abi().is_some();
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
