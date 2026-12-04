//! End-to-end tests of the privileged helper (T06 §4.3, §4.4). The test
//! process runs as root and starts `andromeda-sandbox spawner`; the client
//! side runs in a re-executed copy of this test binary under the kernel
//! account, because the helper only talks to that UID.
//!
//! Accounts come from `ANDROMEDA_TEST_ACCOUNTS=kernel,harness,tool`, or
//! default to `$SUDO_USER,daemon,nobody`. Without either, or without root,
//! the tests skip.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use andromeda_core::NetworkNeed;
use andromeda_executor::profile::builtin::FACTORY;
use andromeda_executor::proto::{
    Account, ErrorCode, OnDisconnect, ProfileName, Requirements, Signal, SignalTarget, SpawnId,
    SpawnKind, SpawnLimits, SpawnRequest, StdioMode, StdioPlan,
};
use andromeda_executor::spawner::{ProcessConnection, ProcessControl, ProcessEvent, SpawnerClient};
use serde_json::{Value, json};

const CLIENT_ENV: &str = "ANDROMEDA_SPAWNER_TEST_SOCKET";

fn accounts() -> Option<[String; 3]> {
    let spec = std::env::var("ANDROMEDA_TEST_ACCOUNTS").ok().or_else(|| {
        std::env::var("SUDO_USER")
            .ok()
            .map(|u| format!("{u},daemon,nobody"))
    })?;
    let parts: Vec<String> = spec.split(',').map(str::to_owned).collect();
    parts.try_into().ok()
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

struct Helper {
    child: Child,
    dir: PathBuf,
    socket: PathBuf,
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start_helper(accounts: &[String; 3]) -> Helper {
    // Not under /tmp: the factory profiles grant /tmp, which may not contain
    // the (Ring 0) library directory.
    let dir = PathBuf::from(format!("/var/tmp/andromeda-spawner-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let profiles = dir.join("lib/sandbox/profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    for (name, text) in FACTORY {
        std::fs::write(profiles.join(format!("{name}.toml")), text).unwrap();
    }
    let socket = dir.join("spawner.sock");
    let config = dir.join("andromedad.toml");
    std::fs::write(
        &config,
        format!(
            "schema = 1\n[accounts]\nkernel = \"{}\"\nharness = \"{}\"\ntool = \"{}\"\n[spawner]\nsocket = \"{}\"\n[paths]\nlib_dir = \"{}\"\n",
            accounts[0],
            accounts[1],
            accounts[2],
            socket.display(),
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
    let child = Command::new(&sandbox)
        .args(["spawner", "--config"])
        .arg(&config)
        .env_clear()
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let mut helper = Helper { child, dir, socket };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !helper.socket.exists() {
        assert!(
            helper.child.try_wait().unwrap().is_none(),
            "helper exited during startup"
        );
        assert!(Instant::now() < deadline, "helper did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    helper
}

/// Root is not the kernel account: the helper closes without a byte.
fn assert_root_is_refused(socket: &Path) {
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
    assert_eq!(buf, b"");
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
    let helper = start_helper(&accounts);

    // The socket is 0600 and owned by the kernel account.
    let meta = std::fs::metadata(&helper.socket).unwrap();
    assert_eq!(
        (meta.uid(), meta.mode() & 0o777),
        (ids(&accounts[0]).0, 0o600)
    );

    assert_root_is_refused(&helper.socket);

    // Everything else runs as the kernel account.
    let (uid, gid) = ids(&accounts[0]);
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "client_scenarios",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_clear()
        .env(CLIENT_ENV, &helper.socket)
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
    let result: Value = serde_json::from_str(line).unwrap();
    let tool_uid = ids(&accounts[2]).0;

    assert_eq!(result["hello"]["accounts"]["tool"]["uid"], tool_uid);
    assert_eq!(
        result["hello"]["caps"]["effective"],
        json!(["kill", "setgid", "setuid"])
    );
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
            ["spawn_id_in_use", "H2"]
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
    assert_eq!(result["after"], json!([]));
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

fn exit_of(c: &Collected) -> &andromeda_executor::proto::Exit {
    match &c.terminal {
        Some(ProcessEvent::Exit(exit)) => exit,
        other => panic!("expected exit, got {other:?}"),
    }
}

#[test]
fn client_scenarios() {
    let Some(socket) = std::env::var_os(CLIENT_ENV) else {
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let result = runtime.block_on(scenarios(Path::new(&socket)));
    println!("RESULT {result}");
}

#[allow(clippy::too_many_lines)]
async fn scenarios(socket: &Path) -> Value {
    let client = SpawnerClient::connect(socket, "test/1").await.unwrap();
    client.ping().await.unwrap();
    let caps = client.hello().capabilities.clone().unwrap();
    assert_eq!(client.capabilities(false).await.unwrap(), *caps);
    let hello = json!({"accounts": caps.accounts, "caps": caps.caps});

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

    let after: Vec<SpawnId> = client
        .list()
        .await
        .unwrap()
        .iter()
        .map(|s| s.spawn_id)
        .collect();
    json!({"hello": hello, "echo": echo, "rejected": rejected, "signal": signal,
           "leftovers": leftovers, "stdin": stdin, "disconnect": disconnect,
           "detach": detach, "missing": missing, "after": after})
}
