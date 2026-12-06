//! `andromeda lisa-shim` (T11 §4.8.1) against a scripted daemon on a real
//! UNIX socket. The claim: every command that reaches the shim runs as
//! `agent` through the executor after a kernel decision, or does not run.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

const SESSION: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";
const CALL: &str = "c41d0e77-5b1a-4a8e-9f63-2b7f1d0a9e45";
const EXEC: &str = "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10";
const TOKEN: &str = "agw_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// How the scripted daemon answers.
#[derive(Clone)]
struct Daemon {
    /// `None` → 404 for the claim.
    claim: Option<Value>,
    decision: Value,
    /// NDJSON lines of the exec response; `"HANG"` keeps the stream open.
    exec: Vec<String>,
    seen: Arc<Mutex<Vec<(String, Value)>>>,
    /// Status of a claim that is found (`claim` is `Some`).
    claim_status: u16,
    /// A non-200 status refuses `/v2/exec` with this status.
    exec_status: u16,
    /// How many `/taint` requests fail (503) before they succeed.
    taint_failures: Arc<Mutex<u32>>,
    /// How many `/authorize` requests answer `envelope_expired` first.
    expire: Arc<Mutex<u32>>,
    /// Session ids for successive `POST /v2/sessions`; once empty, SESSION.
    sessions: Arc<Mutex<Vec<&'static str>>>,
}

struct Server {
    path: PathBuf,
    seen: Arc<Mutex<Vec<(String, Value)>>>,
    _dir: tempfile::TempDir,
}

fn respond(stream: &mut UnixStream, status: u16, body: &Value) {
    let text = body.to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{text}",
        text.len()
    );
}

#[allow(clippy::too_many_lines)] // One arm per endpoint the shim calls.
fn handle(mut stream: UnixStream, daemon: &Daemon) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let mut parts = line.split_whitespace();
    let request = format!(
        "{} {}",
        parts.next().unwrap_or(""),
        parts.next().unwrap_or("")
    );
    let mut headers = HashMap::new();
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).unwrap();
        if header == "\r\n" || header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    daemon
        .seen
        .lock()
        .unwrap()
        .push((request.clone(), body.clone()));
    match request.as_str() {
        "POST /v2/sessions/claim" => match &daemon.claim {
            Some(claim) => respond(&mut stream, daemon.claim_status, claim),
            None => respond(
                &mut stream,
                404,
                &json!({"error": "not_found", "message": "no call"}),
            ),
        },
        "POST /v2/sessions" => {
            let id = {
                let mut sessions = daemon.sessions.lock().unwrap();
                if sessions.is_empty() {
                    SESSION
                } else {
                    sessions.remove(0)
                }
            };
            respond(&mut stream, 201, &json!({"session": {"id": id}}));
        }
        "POST /v2/exec" if daemon.exec_status != 200 => respond(
            &mut stream,
            daemon.exec_status,
            &json!({"error": "action_mismatch", "message": "the action differs from the authorized one"}),
        ),
        "POST /v2/exec" => {
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n"
            );
            for line in &daemon.exec {
                if line == "HANG" {
                    std::thread::sleep(Duration::from_secs(30));
                    return;
                }
                if line == "CUT" {
                    return;
                }
                let data = format!("{line}\n");
                let _ = write!(stream, "{:x}\r\n{data}\r\n", data.len());
                let _ = stream.flush();
                std::thread::sleep(Duration::from_millis(5));
            }
            let _ = write!(stream, "0\r\n\r\n");
        }
        path if path.ends_with("/authorize") => {
            let expired = {
                let mut left = daemon.expire.lock().unwrap();
                let expired = *left > 0;
                *left = left.saturating_sub(1);
                expired
            };
            let decision = if expired {
                json!({"effect": "deny", "risk": null, "reasons": [{"code": "envelope_expired", "message": "expired"}], "approval": null, "constraints": null, "audit_seq": 5})
            } else {
                daemon.decision.clone()
            };
            respond(&mut stream, 200, &complete(decision, &body));
        }
        path if path.ends_with("/taint") => {
            let mut failures = daemon.taint_failures.lock().unwrap();
            if *failures > 0 {
                *failures -= 1;
                respond(
                    &mut stream,
                    503,
                    &json!({"error": "storage_unavailable", "message": "try again"}),
                );
            } else {
                respond(&mut stream, 200, &json!({"tainted": true}));
            }
        }
        path if path.ends_with("/signal") => respond(&mut stream, 200, &json!({"delivered": true})),
        _ => respond(
            &mut stream,
            404,
            &json!({"error": "not_found", "message": "route"}),
        ),
    }
}

/// Completes a scripted decision for the request it answers, the way the
/// kernel would: this call, the request's highest action risk, and the
/// executor's constraints on an allowed execution.
fn complete(mut decision: Value, request: &Value) -> Value {
    decision["call"] = request["call"].clone();
    if decision.get("risk") == Some(&json!("auto")) {
        let parsed: andromeda_core::CallRequest = serde_json::from_value(request.clone()).unwrap();
        decision["risk"] = serde_json::to_value(parsed.minimum_risk()).unwrap();
    }
    if decision["effect"] == "allow"
        && let Some(execute) = request["actions"]
            .as_array()
            .and_then(|actions| actions.iter().find(|action| action["kind"] == "execute"))
    {
        decision["constraints"] = json!({
            "profile": "workspace",
            "limits": execute["limits"],
            "network": execute["network"],
            "write_roots": execute["write_roots"],
        });
    }
    decision
}

fn serve(daemon: Daemon) -> Server {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("andromedad.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let seen = Arc::clone(&daemon.seen);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let daemon = daemon.clone();
            std::thread::spawn(move || handle(stream, &daemon));
        }
    });
    Server {
        path,
        seen,
        _dir: dir,
    }
}

fn lines(events: &[Value]) -> Vec<String> {
    events.iter().map(Value::to_string).collect()
}

fn finished(code: i64) -> Vec<String> {
    lines(&[
        json!({"event": "accepted", "exec": EXEC}),
        json!({"event": "started", "exec": EXEC, "pid": 42}),
        json!({"event": "stdout", "exec": EXEC, "seq": 1, "data": "hello\n"}),
        json!({"event": "stderr", "exec": EXEC, "seq": 2, "data_b64": "G1szMm0="}),
        json!({"event": "exit", "exec": EXEC, "reason": "exited", "exit_code": code, "signal": null}),
    ])
}

fn daemon(claim: Option<Value>, exec: Vec<String>) -> Daemon {
    Daemon {
        claim,
        decision: json!({"effect": "allow", "risk": "auto", "reasons": [], "approval": null, "constraints": null, "audit_seq": 1}),
        exec,
        seen: Arc::default(),
        claim_status: 200,
        exec_status: 200,
        taint_failures: Arc::default(),
        expire: Arc::default(),
        sessions: Arc::default(),
    }
}

fn shim(socket: &Path, name: &str, args: &[&str], env: &[(&str, &str)], cwd: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_andromeda"));
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .current_dir(cwd)
        .arg("--socket")
        .arg(socket)
        .args(["lisa-shim", name, "--"])
        .args(args)
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn workdir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::TempDir::new().unwrap();
    let real = std::fs::canonicalize(dir.path()).unwrap();
    (dir, real)
}

fn bash(socket: &Path, cwd: &Path, command: &str, env: &[(&str, &str)]) -> Output {
    let cwd_text = cwd.to_str().unwrap();
    let args = [
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--die-with-parent",
        "--bind",
        cwd_text,
        cwd_text,
        "--chdir",
        cwd_text,
        "/bin/bash",
        "-lc",
        command,
    ];
    shim(socket, "bwrap", &args, env, cwd).output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn bwrap_reports_itself_available() {
    let (_dir, cwd) = workdir();
    let output = shim(
        Path::new("/nonexistent.sock"),
        "bwrap",
        &["--version"],
        &[],
        &cwd,
    )
    .output()
    .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "bubblewrap 0.11.0 (andromeda-lisa-shim)\n"
    );
}

#[test]
fn a_claimed_call_runs_through_the_executor() {
    let claim = json!({"session": SESSION, "call": CALL, "client_ref": "lisa:s1"});
    let server = serve(daemon(Some(claim), finished(3)));
    let (_dir, cwd) = workdir();
    let output = bash(
        &server.path,
        &cwd,
        "cargo test",
        &[("LISA_SESSION_ID", "s1")],
    );
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "hello\n");
    assert_eq!(output.stderr, b"\x1b[32m");
    let seen = server.seen.lock().unwrap();
    assert_eq!(seen[0].0, "POST /v2/sessions/claim");
    assert_eq!(seen[0].1["match"]["exec"]["argv"], json!(["cargo", "test"]));
    assert_eq!(seen[0].1["match"]["exec"]["cwd"], json!(cwd));
    assert_eq!(seen[0].1["lisa_session_hint"], "s1");
    assert_eq!(seen[1].0, "POST /v2/exec");
    assert_eq!(seen[1].1["call"], CALL);
    assert_eq!(seen[1].1["stdin"], "none");
    assert_eq!(seen[1].1["action"]["program"], "cargo");
    assert!(
        !seen.iter().any(|(line, _)| line.ends_with("/authorize")),
        "a claimed call is not re-authorized"
    );
}

#[test]
fn an_unhooked_command_is_authorized_by_the_shim_first() {
    let server = serve(daemon(None, finished(0)));
    let (_dir, cwd) = workdir();
    let output = bash(
        &server.path,
        &cwd,
        "make && make test",
        &[("ANDROMEDA_SESSION", SESSION)],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let seen = server.seen.lock().unwrap();
    let authorize = seen
        .iter()
        .find(|(line, _)| line.ends_with("/authorize"))
        .unwrap();
    assert!(
        authorize.1["summary"]
            .as_str()
            .unwrap()
            .starts_with("[unhooked] bash: make && make test")
    );
    assert_eq!(authorize.1["actions"][0]["program"], "/bin/bash");
    let exec = seen
        .iter()
        .find(|(line, _)| line == "POST /v2/exec")
        .unwrap();
    assert_eq!(exec.1["call"], authorize.1["call"]);
}

/// A sub-agent's command (no hook ran) lands in a tainted fallback session.
#[test]
fn a_subagent_command_gets_a_tainted_fallback_session() {
    let server = serve(daemon(None, finished(0)));
    let (_dir, cwd) = workdir();
    let output = bash(&server.path, &cwd, "ls", &[("LISA_SESSION_ID", "s1")]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let seen = server.seen.lock().unwrap();
    let sessions: Vec<_> = seen
        .iter()
        .filter(|(line, _)| line == "POST /v2/sessions")
        .collect();
    assert_eq!(sessions[0].1["client_ref"], "lisa:s1");
    assert_eq!(sessions[1].1["client_ref"], "lisa:s1:subagent");
    assert_eq!(sessions[1].1["origin"]["origin"], "subagent");
    let taints: Vec<&Value> = seen
        .iter()
        .filter(|(line, _)| line.ends_with("/taint"))
        .map(|(_, body)| &body["sources"][0]["reference"])
        .collect();
    // The conversation's own session is opened as the gate opens it (no
    // surface known: tainted), then the sub-agent session.
    assert_eq!(
        taints,
        [
            &json!("taint-untracked:unknown"),
            &json!("taint-untracked:subagent")
        ]
    );
}

/// T03-8: an unhooked command's fallback session that expired is opened
/// again (conversation, then sub-agent); the command is authorized and run
/// in the successor, as a new call.
#[test]
fn an_expired_fallback_session_is_renewed_once() {
    const CONVERSATION: &str = "1f1f1f1f-2222-4333-8444-555555555555";
    const SUCCESSOR: &str = "5be1c0de-0000-4000-8000-000000000001";
    let renewing = daemon(None, finished(0));
    *renewing.expire.lock().unwrap() = 1;
    *renewing.sessions.lock().unwrap() = vec![CONVERSATION, SESSION, CONVERSATION, SUCCESSOR];
    let server = serve(renewing);
    let (_dir, cwd) = workdir();
    let output = bash(&server.path, &cwd, "ls", &[("LISA_SESSION_ID", "s1")]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let seen = server.seen.lock().unwrap();
    let authorized: Vec<&(String, Value)> = seen
        .iter()
        .filter(|(line, _)| line.ends_with("/authorize"))
        .collect();
    assert_eq!(authorized.len(), 2);
    assert_eq!(
        authorized[0].0,
        format!("POST /v2/sessions/{SESSION}/authorize")
    );
    assert_eq!(
        authorized[1].0,
        format!("POST /v2/sessions/{SUCCESSOR}/authorize")
    );
    assert_ne!(authorized[0].1["call"], authorized[1].1["call"]);
    let exec = seen
        .iter()
        .find(|(line, _)| line == "POST /v2/exec")
        .unwrap();
    assert_eq!(exec.1["session"], SUCCESSOR);
    assert_eq!(exec.1["call"], authorized[1].1["call"]);
}

/// Adversarial (T03-8): with `ANDROMEDA_SESSION` the session is never
/// swapped; an expired one refuses the command.
#[test]
fn a_named_fallback_session_is_never_renewed() {
    let expiring = daemon(None, finished(0));
    *expiring.expire.lock().unwrap() = 1;
    let server = serve(expiring);
    let (_dir, cwd) = workdir();
    let output = bash(&server.path, &cwd, "ls", &[("ANDROMEDA_SESSION", SESSION)]);
    assert_eq!(output.status.code(), Some(126), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("envelope_expired"),
        "{}",
        stderr(&output)
    );
    let seen = server.seen.lock().unwrap();
    assert!(!seen.iter().any(|(line, _)| line == "POST /v2/sessions"));
    assert!(!seen.iter().any(|(line, _)| line == "POST /v2/exec"));
}

#[test]
fn a_denied_command_does_not_run() {
    let mut denied = daemon(None, finished(0));
    denied.decision = json!({"effect": "deny", "risk": "auto", "reasons": [{"code": "deny_rule", "message": "no"}], "approval": null, "constraints": null, "audit_seq": 2});
    let server = serve(denied);
    let (_dir, cwd) = workdir();
    let output = bash(
        &server.path,
        &cwd,
        "rm -rf /workspace",
        &[("ANDROMEDA_SESSION", SESSION)],
    );
    assert_eq!(output.status.code(), Some(126));
    assert!(stderr(&output).contains("DENIED (deny_rule)"));
    assert!(
        !server
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|(line, _)| line == "POST /v2/exec")
    );
}

#[test]
fn every_failure_refuses_instead_of_running() {
    let (_dir, cwd) = workdir();
    let dead = PathBuf::from("/nonexistent/andromedad.sock");
    assert_eq!(
        bash(&dead, &cwd, "ls", &[("ANDROMEDA_SESSION", SESSION)])
            .status
            .code(),
        Some(126)
    );

    let server = serve(daemon(None, finished(0)));
    for args in [
        &["--unshare-net", "/bin/bash", "-lc", "ls"][..],
        &["--chdir", "/tmp", "/usr/bin/python3", "-c", "1"],
        &["--chdir", "/tmp", "/bin/sh", "-c", "ls"],
        &["--chdir"],
        &["/bin/bash", "-lc", "ls"],
    ] {
        let output = shim(
            &server.path,
            "bwrap",
            args,
            &[("ANDROMEDA_SESSION", SESSION)],
            &cwd,
        )
        .output()
        .unwrap();
        assert_eq!(
            output.status.code(),
            Some(126),
            "{args:?}: {}",
            stderr(&output)
        );
    }
    assert!(
        !server
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|(line, _)| line == "POST /v2/exec")
    );
}

/// T11 F18: the task engine runs commands inside `LISA_HOME`, which `agent`
/// cannot read; the shim refuses rather than running them as `lisa`.
#[test]
fn commands_inside_lisa_home_are_refused() {
    let server = serve(daemon(None, finished(0)));
    let (_dir, home) = workdir();
    let tasks = home.join("task-workspaces/1");
    std::fs::create_dir_all(&tasks).unwrap();
    let output = bash(
        &server.path,
        &tasks,
        "ls",
        &[
            ("ANDROMEDA_SESSION", SESSION),
            ("ANDROMEDA_TEST_LISA_HOME", home.to_str().unwrap()),
        ],
    );
    assert_eq!(output.status.code(), Some(126));
    assert!(stderr(&output).contains("LISA_HOME"));
}

#[test]
fn a_stream_without_an_exit_event_is_an_unknown_outcome() {
    let mut events = finished(0);
    events.truncate(3);
    events.push("CUT".into());
    let server = serve(daemon(
        Some(json!({"session": SESSION, "call": CALL})),
        events,
    ));
    let (_dir, cwd) = workdir();
    let output = bash(&server.path, &cwd, "ls", &[("ANDROMEDA_SESSION", SESSION)]);
    assert_eq!(output.status.code(), Some(125), "{}", stderr(&output));
}

#[test]
fn signals_are_forwarded_to_the_running_command() {
    for (signal, code) in [("TERM", 143), ("INT", 130), ("HUP", 129)] {
        let mut events = finished(0);
        events.truncate(2);
        events.push("HANG".into());
        let server = serve(daemon(
            Some(json!({"session": SESSION, "call": CALL})),
            events,
        ));
        let (_dir, cwd) = workdir();
        let cwd_text = cwd.to_str().unwrap();
        let child = shim(
            &server.path,
            "bwrap",
            &["--chdir", cwd_text, "/bin/bash", "-lc", "sleep 100"],
            &[("ANDROMEDA_SESSION", SESSION)],
            &cwd,
        )
        .spawn()
        .unwrap();
        // Wait until the stream is open: the exec ID is known by then.
        let started = std::time::Instant::now();
        while !server
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|(line, _)| line == "POST /v2/exec")
        {
            assert!(started.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(200));
        Command::new("kill")
            .args([&format!("-{signal}"), &child.id().to_string()])
            .status()
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(code), "SIG{signal}");
        let seen = server.seen.lock().unwrap();
        let forwarded = seen
            .iter()
            .find(|(line, _)| line.ends_with("/signal"))
            .expect("signal forwarded");
        assert_eq!(forwarded.0, format!("POST /v2/exec/{EXEC}/signal"));
        assert_eq!(forwarded.1["signal"], signal);
    }
}

/// Writes a fake program that prints its environment.
fn fake(dir: &Path, name: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join(name);
    std::fs::write(
        &path,
        "#!/bin/sh\necho ARGS:\"$*\"\necho CWD:\"$(pwd -P)\"\nenv\n",
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// T11 §4.8.4: pass-throughs never carry model credentials.
#[test]
#[allow(clippy::too_many_lines)] // Every pass-through shares one PATH and fake programs.
fn passthroughs_run_the_real_program_without_credentials() {
    let (_bin_dir, bin) = workdir();
    fake(&bin, "grep");
    fake(&bin, "git");
    fake(&bin, "yarn");
    // The shim scripts come first on PATH, as in the image: the real
    // program is the first one that is not a shim script.
    let (_shim_dir, shims) = workdir();
    let installed = Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .args(["lisa-shim", "--install"])
        .arg(&shims)
        .status()
        .unwrap();
    assert!(installed.success());
    let path = format!("{}:{}:/usr/bin:/bin", shims.display(), bin.display());
    let (_dir, cwd) = workdir();
    let env = [
        ("PATH", path.as_str()),
        ("LISA_API_KEY", TOKEN),
        ("ANTHROPIC_API_KEY", TOKEN),
        ("OPENAI_BASE_URL", "http://127.0.0.1:7780/openai"),
        ("LISA_WEB_TOKEN", "0123456789abcdef0123456789abcdef"),
        ("HTTPS_PROXY", "http://proxy"),
        ("HOME", "/home/lisa"),
    ];
    let socket = PathBuf::from("/nonexistent.sock");
    let (_grep_dir, grep_dir) = workdir();
    let grep_dir_text = grep_dir.to_str().unwrap().to_owned();
    let output = shim(
        &socket,
        "bwrap",
        &[
            "--chdir",
            &grep_dir_text,
            "grep",
            "-RnE",
            "--exclude-dir=node_modules",
            "--exclude-dir=.git",
            "-e",
            "fn",
            ".",
        ],
        &env,
        &cwd,
    )
    .output()
    .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.starts_with("ARGS:-RnE --exclude-dir=node_modules --exclude-dir=.git -e fn ."),
        "{text}"
    );
    assert!(
        text.contains(&format!("CWD:{grep_dir_text}\n")),
        "grep runs where bwrap would have: {text}"
    );
    for leaked in [TOKEN, "LISA_WEB_TOKEN", "OPENAI_BASE_URL", "HTTPS_PROXY"] {
        assert!(!text.contains(leaked), "{leaked} leaked: {text}");
    }
    assert!(text.contains("HOME=/home/lisa"));

    // git inside LISA's own repositories passes through scrubbed.
    let lisa_home = cwd.to_str().unwrap();
    let mut env_home = env.to_vec();
    env_home.push(("ANDROMEDA_TEST_LISA_HOME", lisa_home));
    for repository in ["soul", "kb/notes"] {
        let dir = cwd.join(repository);
        std::fs::create_dir_all(&dir).unwrap();
        let output = shim(&socket, "git", &["commit", "-m", "soul"], &env_home, &dir)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.starts_with("ARGS:commit -m soul"));
        assert!(!text.contains(TOKEN));
    }

    // Adversarial (#134 review): anywhere else in LISA_HOME, and any other
    // program even in soul/, is refused: the task engine could otherwise
    // plant a package.json or a .git/config and run it unchecked.
    let tasks = cwd.join("task-workspaces/1");
    std::fs::create_dir_all(&tasks).unwrap();
    for (program, dir) in [
        ("git", tasks.as_path()),
        ("git", cwd.as_path()),
        ("npm", cwd.join("soul").as_path()),
        ("yarn", tasks.as_path()),
    ] {
        let output = shim(&socket, program, &["install"], &env_home, dir)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(126),
            "{program} in {}",
            dir.display()
        );
        assert!(
            stderr(&output).contains("inside LISA_HOME"),
            "{}",
            stderr(&output)
        );
    }

    // git's version probe runs in `/`, even when LISA asks from inside
    // LISA_HOME (#134 re-review: the probe is checked first).
    let output = shim(&socket, "git", &["--version"], &env_home, &cwd)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.starts_with("ARGS:--version\nCWD:/\n"), "{text}");
    // yarn reads user configuration even for --version: not passed through
    // (here the daemon is absent, so the shim refuses).
    let (_elsewhere_dir, elsewhere) = workdir();
    let output = shim(&socket, "yarn", &["--version"], &env, &elsewhere)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(126), "{}", stderr(&output));
}

/// Outside `LISA_HOME` a program shim goes through the kernel and executor.
#[test]
fn program_shims_elsewhere_go_through_the_executor() {
    let server = serve(daemon(None, finished(0)));
    let (_dir, cwd) = workdir();
    let output = shim(
        &server.path,
        "git",
        &["clone", "https://example.com/x"],
        &[("ANDROMEDA_SESSION", SESSION)],
        &cwd,
    )
    .output()
    .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let seen = server.seen.lock().unwrap();
    let authorize = seen
        .iter()
        .find(|(line, _)| line.ends_with("/authorize"))
        .unwrap();
    assert_eq!(authorize.1["actions"][0]["program"], "git");
    assert_eq!(
        authorize.1["actions"][0]["args"],
        json!(["clone", "https://example.com/x"])
    );
    assert_eq!(authorize.1["actions"][0]["cwd"], json!(cwd));
    // The real program and the quoted argv, not `bash: <joined argv>`.
    assert_eq!(authorize.1["tool"], "git");
    assert_eq!(
        authorize.1["summary"],
        "[unhooked] git: git clone https://example.com/x"
    );
    assert!(
        !seen.iter().any(|(line, _)| line.ends_with("/claim")),
        "a program shim never claims"
    );
}

/// Adversarial (#134 review): even when the daemon offers a claim, a
/// program shim (an unhooked surface) does not take it.
#[test]
fn program_shims_never_take_a_claim() {
    let claim = json!({"session": SESSION, "call": CALL, "client_ref": "lisa:s1"});
    let server = serve(daemon(Some(claim), finished(0)));
    let (_dir, cwd) = workdir();
    let output = shim(
        &server.path,
        "npm",
        &["install", "left pad"],
        &[("LISA_SESSION_ID", "s1"), ("ANDROMEDA_SESSION", SESSION)],
        &cwd,
    )
    .output()
    .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let seen = server.seen.lock().unwrap();
    assert!(!seen.iter().any(|(line, _)| line.ends_with("/claim")));
    let authorize = seen
        .iter()
        .find(|(line, _)| line.ends_with("/authorize"))
        .unwrap();
    assert_eq!(
        authorize.1["summary"],
        "[unhooked] npm: npm install 'left pad'"
    );
}

/// Adversarial (#134 review): a claim answer that belongs to another
/// session or conversation is treated as no claim. Its call is not run,
/// and the command is authorized in this conversation's own session.
#[test]
fn a_claim_from_another_session_is_not_taken() {
    const OTHER: &str = "1f1f1f1f-2222-4333-8444-555555555555";
    for (claim, env) in [
        (
            json!({"session": OTHER, "call": CALL, "client_ref": "lisa:web-1"}),
            vec![("ANDROMEDA_SESSION", SESSION)],
        ),
        (
            json!({"session": OTHER, "call": CALL, "client_ref": "lisa:web-1"}),
            vec![("LISA_SESSION_ID", "s1")],
        ),
        (
            json!({"session": OTHER, "call": CALL, "client_ref": "lisa:web-1"}),
            vec![],
        ),
    ] {
        let server = serve(daemon(Some(claim.clone()), finished(0)));
        let (_dir, cwd) = workdir();
        let output = bash(&server.path, &cwd, "ls", &env);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{env:?}: {}",
            stderr(&output)
        );
        let seen = server.seen.lock().unwrap();
        let exec = seen
            .iter()
            .find(|(line, _)| line == "POST /v2/exec")
            .unwrap();
        assert_ne!(exec.1["call"], CALL, "{env:?}: another session's call ran");
        assert_ne!(exec.1["session"], OTHER, "{env:?}");
        let authorize = seen
            .iter()
            .find(|(line, _)| line.ends_with("/authorize"))
            .unwrap();
        assert!(
            authorize.1["summary"]
                .as_str()
                .unwrap()
                .starts_with("[unhooked] "),
            "{env:?}"
        );
        if env.iter().any(|(key, _)| *key == "ANDROMEDA_SESSION") {
            assert_eq!(
                seen[0].1["session"], SESSION,
                "the claim is scoped to the session"
            );
        }
    }
}

/// The gate authorized the same argv in another directory: in a
/// single-session process (`ANDROMEDA_SESSION`), the claim names that session
/// and no call, so the shim authorizes in it.
#[test]
fn an_unclaimed_cwd_is_authorized_in_the_claims_session() {
    let claim = json!({"session": SESSION, "call": null, "client_ref": "lisa:s1"});
    let server = serve(daemon(Some(claim), finished(0)));
    let (_dir, cwd) = workdir();
    let output = bash(
        &server.path,
        &cwd,
        "make test",
        &[("ANDROMEDA_SESSION", SESSION)],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let seen = server.seen.lock().unwrap();
    let authorize = seen
        .iter()
        .find(|(line, _)| line.ends_with("/authorize"))
        .unwrap();
    assert_eq!(
        authorize.0,
        format!("POST /v2/sessions/{SESSION}/authorize")
    );
    assert!(
        authorize.1["summary"]
            .as_str()
            .unwrap()
            .starts_with("[unclaimed cwd] bash: make test")
    );
    assert!(!seen.iter().any(|(line, _)| line == "POST /v2/sessions"));
}

/// Adversarial (#134 review): a fallback session whose taint did not go
/// through is tainted on the next run, which gets a 200 for the session.
#[test]
fn a_failed_fallback_taint_is_written_on_the_next_run() {
    let flaky = daemon(None, finished(0));
    *flaky.taint_failures.lock().unwrap() = 1;
    let server = serve(flaky);
    let (_dir, cwd) = workdir();
    let first = bash(&server.path, &cwd, "ls", &[]);
    assert_eq!(first.status.code(), Some(126), "{}", stderr(&first));
    assert!(
        !server
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|(line, _)| line == "POST /v2/exec")
    );
    let second = bash(&server.path, &cwd, "ls", &[]);
    assert_eq!(second.status.code(), Some(0), "{}", stderr(&second));
    let taints = server
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(line, body)| {
            line.ends_with("/taint")
                && body["sources"][0]["reference"] == "taint-untracked:unattributed"
        })
        .count();
    assert_eq!(
        taints, 2,
        "written again, not only when the session was created"
    );
}

#[test]
fn daemon_refusals_never_run_the_command() {
    let mut mismatch = daemon(None, finished(0));
    mismatch.exec_status = 422;
    let server = serve(mismatch);
    let (_dir, cwd) = workdir();
    let output = bash(&server.path, &cwd, "ls", &[("ANDROMEDA_SESSION", SESSION)]);
    assert_eq!(output.status.code(), Some(126), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("action_mismatch"),
        "{}",
        stderr(&output)
    );

    let mut broken = daemon(
        Some(json!({"error": "internal_error", "message": "boom"})),
        finished(0),
    );
    broken.claim_status = 500;
    let server = serve(broken);
    let output = bash(&server.path, &cwd, "ls", &[("ANDROMEDA_SESSION", SESSION)]);
    assert_eq!(output.status.code(), Some(126), "{}", stderr(&output));
    assert!(
        !server
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|(line, _)| line == "POST /v2/exec")
    );
}

/// #134 review: a launch failure says why; truncation is reported.
#[test]
fn spawn_failures_and_truncation_are_reported() {
    let failed = lines(&[
        json!({"event": "accepted", "exec": EXEC}),
        json!({"event": "exit", "exec": EXEC, "reason": "spawn_failed", "exit_code": 127, "signal": null,
               "error": {"code": "program_not_found", "step": "exec", "message": "no such program: cargoo"}}),
    ]);
    let server = serve(daemon(None, failed));
    let (_dir, cwd) = workdir();
    let output = bash(
        &server.path,
        &cwd,
        "cargoo test",
        &[("ANDROMEDA_SESSION", SESSION)],
    );
    assert_eq!(output.status.code(), Some(127));
    assert!(
        stderr(&output)
            .contains("could not be started (program_not_found at exec): no such program: cargoo"),
        "{}",
        stderr(&output)
    );

    let truncated = lines(&[
        json!({"event": "accepted", "exec": EXEC}),
        json!({"event": "stdout", "exec": EXEC, "seq": 1, "data": "x"}),
        json!({"event": "truncated", "exec": EXEC, "streamed_bytes": 1_048_576}),
        json!({"event": "exit", "exec": EXEC, "reason": "exited", "exit_code": 0, "signal": null, "truncated": true}),
    ]);
    let server = serve(daemon(None, truncated));
    let output = bash(&server.path, &cwd, "ls", &[("ANDROMEDA_SESSION", SESSION)]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        stderr(&output).matches("output truncated").count(),
        1,
        "{}",
        stderr(&output)
    );
}

/// Adversarial (#134 re-review): a sub-agent shares the Web session's
/// `LISA_SESSION_ID`. An answer naming that session without a call is not
/// borrowed: the command is authorized in the sub-agent's own tainted
/// session.
#[test]
fn a_subagent_does_not_borrow_the_web_session() {
    let claim = json!({"session": SESSION, "call": null, "client_ref": "lisa:web-1"});
    let server = serve(daemon(Some(claim), finished(0)));
    let (_dir, cwd) = workdir();
    let output = bash(
        &server.path,
        &cwd,
        "npm install",
        &[("LISA_SESSION_ID", "web-1")],
    );
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let seen = server.seen.lock().unwrap();
    let authorize = seen
        .iter()
        .find(|(line, _)| line.ends_with("/authorize"))
        .unwrap();
    assert!(
        authorize.1["summary"]
            .as_str()
            .unwrap()
            .starts_with("[unhooked] "),
        "{authorize:?}"
    );
    let subagent = seen.iter().find(|(line, body)| {
        line == "POST /v2/sessions" && body["client_ref"] == "lisa:web-1:subagent"
    });
    assert!(subagent.is_some(), "the sub-agent's own session: {seen:?}");
}

/// #134 re-review: with neither `ANDROMEDA_SESSION` nor `LISA_SESSION_ID` the
/// shim cannot check a claim answer, so it does not ask (asking would
/// consume another session's call).
#[test]
fn an_unverifiable_claim_is_not_requested() {
    let claim = json!({"session": SESSION, "call": CALL, "client_ref": "lisa:web-1"});
    let server = serve(daemon(Some(claim), finished(0)));
    let (_dir, cwd) = workdir();
    let output = bash(&server.path, &cwd, "ls", &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(
        !server
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|(line, _)| line.ends_with("/claim"))
    );
}
