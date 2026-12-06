//! `andromeda exec` (T10 §4.6.7) against a scripted daemon on a real UNIX
//! socket: the request an operator sends, output and exit codes passed
//! through, signals forwarded, and every way the CLI itself can fail.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const EXEC: &str = "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10";

/// How the scripted daemon answers `/v2/exec`.
#[derive(Clone)]
struct Daemon {
    /// A non-200 status refuses with `error`.
    status: u16,
    error: Value,
    /// NDJSON lines. `SLOW_HEAD` (first) holds the response head for 30 s;
    /// `HANG` holds the stream open for 30 s; `CUT` closes it without the
    /// final chunk; `UNTIL_KILL` waits for a forwarded KILL.
    lines: Vec<String>,
    seen: Arc<Mutex<Vec<(String, Value)>>>,
    /// How `/signal` answers: 200 (delivered), another status refuses,
    /// 0 holds the answer for 30 s.
    signal_status: u16,
}

struct Server {
    path: PathBuf,
    seen: Arc<Mutex<Vec<(String, Value)>>>,
    _dir: tempfile::TempDir,
}

impl Server {
    fn seen(&self) -> Vec<(String, Value)> {
        self.seen.lock().unwrap().clone()
    }

    fn signals(&self) -> Vec<(String, Value)> {
        self.seen()
            .into_iter()
            .filter(|(line, _)| line.ends_with("/signal"))
            .collect()
    }
}

fn respond(stream: &mut UnixStream, status: u16, body: &Value) {
    let text = body.to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{text}",
        text.len()
    );
}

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
        "POST /v2/exec" if daemon.status != 200 => {
            respond(&mut stream, daemon.status, &daemon.error);
        }
        "POST /v2/exec" => {
            if daemon.lines.first().is_some_and(|line| line == "SLOW_HEAD") {
                std::thread::sleep(Duration::from_secs(30));
                return;
            }
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n"
            );
            for line in &daemon.lines {
                match line.as_str() {
                    "HANG" => {
                        std::thread::sleep(Duration::from_secs(30));
                        return;
                    }
                    "CUT" => return,
                    "PAUSE" => std::thread::sleep(Duration::from_millis(500)),
                    "UNTIL_KILL" => {
                        let started = Instant::now();
                        while !daemon.seen.lock().unwrap().iter().any(|(line, body)| {
                            line.ends_with("/signal") && body["signal"] == "KILL"
                        }) {
                            if started.elapsed() > Duration::from_secs(30) {
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                    _ => {
                        let data = format!("{line}\n");
                        if write!(stream, "{:x}\r\n{data}\r\n", data.len()).is_err() {
                            return;
                        }
                        let _ = stream.flush();
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            }
            let _ = write!(stream, "0\r\n\r\n");
        }
        path if path.ends_with("/signal") && daemon.signal_status == 0 => {
            std::thread::sleep(Duration::from_secs(30));
        }
        path if path.ends_with("/signal") && daemon.signal_status != 200 => respond(
            &mut stream,
            daemon.signal_status,
            &json!({"error": "not_found", "message": "no such execution"}),
        ),
        path if path.ends_with("/signal") => respond(
            &mut stream,
            200,
            &json!({"exec": EXEC, "delivered": true, "state": "running"}),
        ),
        _ => respond(
            &mut stream,
            404,
            &json!({"error": "not_found", "message": "route"}),
        ),
    }
}

fn serve(lines: &[Value]) -> Server {
    serve_daemon(Daemon {
        status: 200,
        error: Value::Null,
        lines: lines.iter().map(Value::to_string).collect(),
        seen: Arc::default(),
        signal_status: 200,
    })
}

fn serve_daemon(daemon: Daemon) -> Server {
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

/// A script with control words (`HANG`, `CUT`, …) between events.
fn script(events: &[Value], then: &[&str]) -> Daemon {
    let mut lines: Vec<String> = events.iter().map(Value::to_string).collect();
    lines.extend(then.iter().map(|word| (*word).to_owned()));
    Daemon {
        status: 200,
        error: Value::Null,
        lines,
        seen: Arc::default(),
        signal_status: 200,
    }
}

fn accepted() -> Vec<Value> {
    vec![
        json!({"event": "accepted", "exec": EXEC, "profile": "workspace", "account": "tool", "network": "none"}),
        json!({"event": "started", "exec": EXEC, "pid": 42, "program": "/usr/bin/cargo"}),
    ]
}

fn exited(code: i64) -> Value {
    json!({"event": "exit", "exec": EXEC, "reason": "exited", "exit_code": code, "signal": null, "truncated": false, "spill_dropped_bytes": 0})
}

fn command(socket: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_andromeda"));
    command
        .arg("--socket")
        .arg(socket)
        .args(args)
        .env_remove("ANDROMEDA_SOCKET")
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .stdin(Stdio::null());
    command
}

fn andromeda(socket: &Path, args: &[&str]) -> Output {
    command(socket, args).output().unwrap()
}

fn spawn(socket: &Path, args: &[&str]) -> Child {
    command(socket, args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(10), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Sends `signal` to the CLI.
fn kill(child: &Child, signal: &str) {
    Command::new("kill")
        .args([&format!("-{signal}"), &child.id().to_string()])
        .status()
        .unwrap();
}

fn wait_with_timeout(child: Child) -> Output {
    let id = child.id();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(child.wait_with_output().unwrap());
    });
    receiver
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_else(|_| panic!("andromeda exec (pid {id}) did not end"))
}

#[test]
fn output_and_exit_code_pass_through() {
    let mut events = accepted();
    events.extend([
        json!({"event": "stdout", "exec": EXEC, "seq": 1, "data": "hello\n"}),
        json!({"event": "stderr", "exec": EXEC, "seq": 2, "data_b64": "G1szMm0="}),
        json!({"event": "keepalive", "exec": EXEC, "elapsed_ms": 15000}),
        json!({"event": "stdout", "exec": EXEC, "seq": 3, "data_b64": "/v8K"}),
        exited(3),
    ]);
    let server = serve(&events);
    let output = andromeda(
        &server.path,
        &["exec", "--cwd", "/work", "--", "cargo", "test", "--all"],
    );
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
    // Bytes, not text: the command's output is passed on unaltered.
    assert_eq!(output.stdout, b"hello\n\xfe\xff\n");
    assert_eq!(output.stderr, b"\x1b[32m");
    let seen = server.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "POST /v2/exec");
    // The whole body: an operator's request has no session or call, never
    // forwards stdin, never asks for a terminal, and leaves the profile to
    // the policy unless asked.
    assert_eq!(
        seen[0].1,
        json!({
            "action": {
                "kind": "execute",
                "program": "cargo",
                "args": ["test", "--all"],
                "cwd": "/work",
                "env": {"mode": "minimal"},
                "network": "none",
                "write_roots": [],
                "limits": {
                    "wall_seconds": u32::MAX,
                    "cpu_seconds": null,
                    "memory_bytes": null,
                    "max_processes": null,
                    "output_bytes": u64::MAX,
                },
            },
            "stdin": "none",
            "tty": false,
        })
    );
}

#[test]
fn options_shape_the_request() {
    let mut events = accepted();
    events.push(exited(0));
    let server = serve(&events);
    let dir = tempfile::TempDir::new().unwrap();
    let here = std::fs::canonicalize(dir.path()).unwrap();
    let output = command(
        &server.path,
        &[
            "exec",
            "--cwd",
            "sub",
            "--env",
            "A=1",
            "--env",
            "B=x=y",
            "--env",
            "A=2",
            "--network",
            "gateway_only",
            "--timeout",
            "30",
            "--profile",
            "build",
            "--",
            "./run.sh",
            "--flag",
        ],
    )
    .current_dir(&here)
    .output()
    .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let body = &server.seen()[0].1;
    let cwd = here.join("sub");
    assert_eq!(body["action"]["cwd"], json!(cwd));
    assert_eq!(body["action"]["program"], json!(cwd.join("./run.sh")));
    assert_eq!(body["action"]["args"], json!(["--flag"]));
    assert_eq!(
        body["action"]["env"],
        json!({"mode": "explicit", "vars": {"A": "2", "B": "x=y"}})
    );
    assert_eq!(body["action"]["network"], "gateway_only");
    assert_eq!(body["action"]["limits"]["wall_seconds"], 30);
    assert_eq!(body["profile"], "build");
    assert!(body.get("session").is_none() && body.get("call").is_none());
}

#[test]
fn json_mode_passes_the_events_on_byte_for_byte() {
    let lines = [
        r#"{"event":"accepted","exec":"3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10","zeta":1,"alpha":2}"#,
        r#"{"exec":"3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10","event":"stdout","seq":1,"data":"x\u0007"}"#,
        r#"{"event":"exit",  "exec":"3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10","reason":"timeout","exit_code":null,"signal":"TERM"}"#,
    ];
    let server = serve_daemon(Daemon {
        status: 200,
        error: Value::Null,
        lines: lines.iter().map(|line| (*line).to_owned()).collect(),
        seen: Arc::default(),
        signal_status: 200,
    });
    let output = andromeda(&server.path, &["--json", "exec", "--", "true"]);
    assert_eq!(output.status.code(), Some(143), "{}", stderr(&output));
    assert_eq!(
        String::from_utf8(output.stdout.clone()).unwrap(),
        format!("{}\n", lines.join("\n"))
    );
    // The events say it all: no human text on stderr.
    assert_eq!(stderr(&output), "");
}

#[test]
fn signals_are_forwarded_then_kill_follows() {
    for first in ["INT", "TERM", "HUP"] {
        let server = serve_daemon(script(&accepted(), &["UNTIL_KILL"]));
        let child = spawn(&server.path, &["exec", "--", "sleep", "100"]);
        wait_for("the exec request", || {
            server
                .seen()
                .iter()
                .any(|(line, _)| line == "POST /v2/exec")
        });
        std::thread::sleep(Duration::from_millis(300));
        kill(&child, first);
        wait_for("the first signal", || server.signals().len() == 1);
        kill(&child, "INT");
        wait_for("KILL", || server.signals().len() == 2);
        let output = wait_with_timeout(child);
        // The script ends without an exit event once KILL arrives.
        assert_eq!(output.status.code(), Some(125), "{}", stderr(&output));
        let signals = server.signals();
        assert_eq!(signals[0].0, format!("POST /v2/exec/{EXEC}/signal"));
        assert_eq!(signals[0].1, json!({"signal": first, "target": "group"}));
        assert_eq!(signals[1].1, json!({"signal": "KILL", "target": "group"}));
        let text = stderr(&output);
        assert!(text.contains(&format!("sent SIG{first}")), "{text}");
        assert!(text.contains("sent SIGKILL"), "{text}");
    }
}

#[test]
fn a_killed_command_exits_137_and_says_why() {
    let mut events = accepted();
    events.push(json!({"event": "exit", "exec": EXEC, "reason": "killed", "exit_code": null, "signal": "KILL"}));
    let mut daemon = script(&events[..2], &["UNTIL_KILL"]);
    daemon.lines.push(events[2].to_string());
    let server = serve_daemon(daemon);
    let child = spawn(&server.path, &["exec", "--", "sleep", "100"]);
    wait_for("the exec request", || !server.seen().is_empty());
    std::thread::sleep(Duration::from_millis(300));
    kill(&child, "INT");
    wait_for("INT", || server.signals().len() == 1);
    kill(&child, "INT");
    let output = wait_with_timeout(child);
    assert_eq!(output.status.code(), Some(137), "{}", stderr(&output));
    assert!(stderr(&output).contains("killed on request (SIGKILL)"));
}

#[test]
fn a_third_signal_disconnects() {
    let server = serve_daemon(script(&accepted(), &["HANG"]));
    let child = spawn(&server.path, &["exec", "--", "sleep", "100"]);
    wait_for("the exec request", || !server.seen().is_empty());
    std::thread::sleep(Duration::from_millis(300));
    kill(&child, "INT");
    wait_for("INT", || server.signals().len() == 1);
    kill(&child, "INT");
    wait_for("KILL", || server.signals().len() == 2);
    kill(&child, "INT");
    let output = wait_with_timeout(child);
    assert_eq!(output.status.code(), Some(130), "{}", stderr(&output));
    assert_eq!(server.signals().len(), 2);
}

#[test]
fn before_acceptance_a_signal_disconnects_at_once() {
    let server = serve_daemon(script(&[], &["SLOW_HEAD"]));
    let child = spawn(&server.path, &["exec", "--", "sleep", "100"]);
    wait_for("the exec request", || !server.seen().is_empty());
    kill(&child, "INT");
    let output = wait_with_timeout(child);
    assert_eq!(output.status.code(), Some(130), "{}", stderr(&output));
    assert_eq!(server.signals(), Vec::new());
}

/// Adversarial: an exec ID that is not one (`..`, slashes) is never put
/// in a request path, so the daemon's answer cannot aim a signal (or any
/// request) somewhere else.
#[test]
fn a_hostile_exec_id_is_never_sent_back() {
    for id in ["../../v2/stop-all", "..", "a/b", "x%2Fy"] {
        let events = [
            json!({"event": "accepted", "exec": id}),
            json!({"event": "started", "exec": id, "pid": 1}),
        ];
        let server = serve_daemon(script(&events, &["HANG"]));
        let child = spawn(&server.path, &["exec", "--", "sleep", "100"]);
        wait_for("the exec request", || !server.seen().is_empty());
        std::thread::sleep(Duration::from_millis(300));
        kill(&child, "INT");
        let output = wait_with_timeout(child);
        assert_eq!(output.status.code(), Some(130), "{id}: {}", stderr(&output));
        let seen = server.seen();
        assert_eq!(seen.len(), 1, "{id}: {seen:?}");
    }
}

#[test]
fn refusals_exit_126_and_say_the_command_did_not_run() {
    for (status, code) in [
        (503, "sandbox_unavailable"),
        (404, "not_found"),
        (403, "forbidden"),
        (429, "budget_exhausted"),
        (400, "bad_request"),
    ] {
        let daemon = Daemon {
            status,
            error: json!({"error": code, "message": "refused here"}),
            lines: Vec::new(),
            seen: Arc::default(),
            signal_status: 200,
        };
        let server = serve_daemon(daemon);
        let output = andromeda(&server.path, &["exec", "--", "true"]);
        assert_eq!(
            output.status.code(),
            Some(126),
            "{code}: {}",
            stderr(&output)
        );
        assert_eq!(output.stdout, b"");
        assert!(
            stderr(&output).contains("The command did not run."),
            "{}",
            stderr(&output)
        );
        let output = andromeda(&server.path, &["--json", "exec", "--", "true"]);
        assert_eq!(output.status.code(), Some(126));
        assert_eq!(output.stdout, b"");
        let text = stderr(&output);
        let last: Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        assert_eq!(last["error"], code);
        assert_eq!(last["exit_code"], 126);
    }
}

#[test]
fn an_unreachable_daemon_exits_125() {
    let dir = tempfile::TempDir::new().unwrap();
    let output = andromeda(&dir.path().join("missing.sock"), &["exec", "--", "true"]);
    assert_eq!(output.status.code(), Some(125), "{}", stderr(&output));
    assert!(stderr(&output).contains("The command did not run."));
}

#[test]
fn a_broken_stream_is_an_unknown_outcome() {
    let mut events = accepted();
    events.push(json!({"event": "stdout", "exec": EXEC, "seq": 1, "data": "partial\n"}));
    for (then, says) in [
        (vec!["CUT"], "broke off"),
        (vec![], "without an exit event"),
        (vec!["not json"], "broke off"),
    ] {
        let server = serve_daemon(script(&events, &then));
        let output = andromeda(&server.path, &["exec", "--", "true"]);
        assert_eq!(
            output.status.code(),
            Some(125),
            "{then:?}: {}",
            stderr(&output)
        );
        // What arrived was passed on before the failure.
        assert_eq!(output.stdout, b"partial\n");
        let text = stderr(&output);
        assert!(text.contains(says), "{text}");
        assert!(text.contains("outcome is unknown"), "{text}");
        assert!(text.contains(EXEC), "the exec ID for the audit log: {text}");
    }
}

#[test]
fn a_command_that_did_not_start_passes_its_code_and_is_explained() {
    let mut events = accepted();
    events.truncate(1);
    events.push(json!({
        "event": "exit", "exec": EXEC, "reason": "spawn_failed", "exit_code": 127, "signal": null,
        "error": {"code": "not_found", "step": "path", "message": "no \u{1b}[2J carg\nFAKE LINE"},
    }));
    let server = serve(&events);
    let output = andromeda(&server.path, &["-q", "exec", "--", "carg"]);
    assert_eq!(output.status.code(), Some(127), "{}", stderr(&output));
    let text = stderr(&output);
    assert!(
        text.contains("could not be started (not_found at path)"),
        "{text}"
    );
    // Daemon text is escaped: no raw escape sequence, no forged line.
    assert!(!text.contains('\u{1b}') && text.contains("\\x1b"), "{text}");
    assert_eq!(text.lines().count(), 1, "{text}");
}

#[test]
fn abnormal_ends_are_explained_even_when_quiet() {
    for (reason, signal, code, says) in [
        ("timeout", "TERM", 143, "time limit"),
        ("oom", "KILL", 137, "out of memory"),
        ("stopped", "TERM", 143, "emergency stop"),
        ("signaled", "SIGSEGV", 139, "killed by a signal (SIGSEGV)"),
    ] {
        let mut events = accepted();
        events.push(json!({"event": "exit", "exec": EXEC, "reason": reason, "exit_code": null, "signal": signal}));
        let server = serve(&events);
        let output = andromeda(&server.path, &["-q", "exec", "--", "true"]);
        assert_eq!(output.status.code(), Some(code), "{reason}");
        assert!(stderr(&output).contains(says), "{}", stderr(&output));
    }
    let mut events = accepted();
    events.push(json!({"event": "exit", "exec": EXEC, "reason": "helper_lost", "exit_code": null, "signal": null}));
    let server = serve(&events);
    let output = andromeda(&server.path, &["exec", "--", "true"]);
    assert_eq!(output.status.code(), Some(125));
    assert!(stderr(&output).contains("outcome is unknown"));
}

#[test]
fn truncation_is_reported_unless_quiet() {
    let mut events = accepted();
    events.extend([
        json!({"event": "stdout", "exec": EXEC, "seq": 1, "data": "kept\n"}),
        json!({"event": "truncated", "exec": EXEC, "streamed_bytes": 5,
               "spill": {"stdout": "/var/lib/andromeda/cache/exec/x/stdout", "stderr": "/var/lib/andromeda/cache/exec/x/stderr"}}),
        json!({"event": "exit", "exec": EXEC, "reason": "exited", "exit_code": 0, "signal": null, "truncated": true, "spill_dropped_bytes": 10}),
    ]);
    let server = serve(&events);
    let output = andromeda(&server.path, &["exec", "--", "true"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"kept\n");
    let text = stderr(&output);
    assert!(
        text.contains("truncated after 5 bytes")
            && text.contains("/var/lib/andromeda/cache/exec/x/stdout")
            && text.contains("10 bytes of output past"),
        "{text}"
    );
    let output = andromeda(&server.path, &["-q", "exec", "--", "true"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stderr(&output), "");
}

#[test]
fn a_closed_stdout_ends_like_sigpipe() {
    let mut events = accepted();
    for seq in 0..50 {
        events
            .push(json!({"event": "stdout", "exec": EXEC, "seq": seq, "data": "y\n".repeat(4096)}));
    }
    let server = serve_daemon(script(&events, &["HANG"]));
    let mut child = spawn(&server.path, &["exec", "--", "yes"]);
    drop(child.stdout.take());
    let output = wait_with_timeout(child);
    assert_eq!(output.status.code(), Some(141), "{}", stderr(&output));
}

#[test]
fn usage_errors_send_nothing() {
    let server = serve(&[]);
    for args in [
        &["exec", "true"][..],
        &["exec", "--env", "NOEQUALS", "--", "true"],
        &["exec", "--env", "=1", "--", "true"],
        &["exec", "--network", "bogus", "--", "true"],
        &["exec", "--timeout", "0", "--", "true"],
        &["exec", "--env", "LD_PRELOAD=/tmp/x.so", "--", "true"],
        &["exec", "--env", "ANDROMEDA_SOCKET=/tmp/s", "--", "true"],
        &["exec", "--", ""],
        &["exec", "--cwd", "/", "--", "/../x"],
        &["exec", "--"],
    ] {
        let output = andromeda(&server.path, args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
        assert_eq!(output.stdout, b"");
    }
    assert_eq!(server.seen(), Vec::new());
}

/// #257 review: a forward the daemon refuses is said, and the command
/// still ends with the next signals.
#[test]
fn a_refused_forward_is_reported() {
    let mut daemon = script(&accepted(), &["HANG"]);
    daemon.signal_status = 404;
    let server = serve_daemon(daemon);
    let child = spawn(&server.path, &["exec", "--", "sleep", "100"]);
    wait_for("the exec request", || !server.seen().is_empty());
    std::thread::sleep(Duration::from_millis(300));
    kill(&child, "INT");
    wait_for("INT", || server.signals().len() == 1);
    kill(&child, "INT");
    wait_for("KILL", || server.signals().len() == 2);
    kill(&child, "INT");
    let output = wait_with_timeout(child);
    assert_eq!(output.status.code(), Some(130));
    let text = stderr(&output);
    assert!(
        text.contains("could not send SIGINT to the command:"),
        "{text}"
    );
    assert!(
        text.contains("could not send SIGKILL to the command:"),
        "{text}"
    );
}

/// #257 review: the third signal ends the CLI at once, even while the
/// daemon holds the forwards (counting does not wait for sending).
#[test]
fn the_third_signal_does_not_wait_for_a_hanging_forward() {
    let mut daemon = script(&accepted(), &["HANG"]);
    daemon.signal_status = 0;
    let server = serve_daemon(daemon);
    let child = spawn(&server.path, &["exec", "--", "sleep", "100"]);
    wait_for("the exec request", || !server.seen().is_empty());
    std::thread::sleep(Duration::from_millis(300));
    let started = Instant::now();
    for _ in 0..3 {
        kill(&child, "INT");
        std::thread::sleep(Duration::from_millis(100));
    }
    let output = wait_with_timeout(child);
    assert_eq!(output.status.code(), Some(130), "{}", stderr(&output));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

/// #257 review: with stderr closed (`2>&1 | head -1`), the notes cannot
/// take the signal handling down; Ctrl-C still forwards and disconnects.
#[test]
fn a_closed_stderr_does_not_stop_the_signals() {
    let server = serve_daemon(script(&accepted(), &["HANG"]));
    let mut child = spawn(&server.path, &["exec", "--", "sleep", "100"]);
    drop(child.stderr.take());
    wait_for("the exec request", || !server.seen().is_empty());
    std::thread::sleep(Duration::from_millis(300));
    kill(&child, "INT");
    wait_for("INT", || server.signals().len() == 1);
    kill(&child, "INT");
    wait_for("KILL", || server.signals().len() == 2);
    kill(&child, "INT");
    let output = wait_with_timeout(child);
    assert_eq!(output.status.code(), Some(130));
}

/// #257 review: `--env NAME` takes the value from the CLI's environment,
/// so it is not in the process list; an unset name is a usage error.
#[test]
fn env_by_name_comes_from_the_environment() {
    let server = serve(&[accepted()[0].clone(), accepted()[1].clone(), exited(0)]);
    let output = command(
        &server.path,
        &["exec", "--env", "DEPLOY_TOKEN", "--", "true"],
    )
    .env("DEPLOY_TOKEN", "s3cr3t-value")
    .output()
    .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let (_, body) = server
        .seen()
        .into_iter()
        .find(|(line, _)| line == "POST /v2/exec")
        .unwrap();
    assert_eq!(
        body["action"]["env"],
        json!({"mode": "explicit", "vars": {"DEPLOY_TOKEN": "s3cr3t-value"}})
    );
    let unset = command(
        &server.path,
        &["exec", "--env", "NOT_SET_ANYWHERE", "--", "true"],
    )
    .env_remove("NOT_SET_ANYWHERE")
    .output()
    .unwrap();
    assert_eq!(unset.status.code(), Some(2));
    assert!(
        stderr(&unset).contains("NOT_SET_ANYWHERE is not set"),
        "{}",
        stderr(&unset)
    );
}

/// #257 review: output that cannot be decoded is a protocol error (125),
/// never silently left out.
#[test]
fn undecodable_output_is_a_protocol_error() {
    let mut events = accepted();
    events.push(json!({"event": "stdout", "exec": EXEC, "seq": 1, "data_b64": "!!not base64!!"}));
    events.push(exited(0));
    let server = serve(&events);
    let output = andromeda(&server.path, &["exec", "--", "cat", "f"]);
    assert_eq!(output.status.code(), Some(125));
    assert!(
        stderr(&output).contains("could not be decoded"),
        "{}",
        stderr(&output)
    );
}

/// #257 review: on a terminal, input the CLI never read (a terminal's
/// answer to a query in the command's output) is discarded as it exits,
/// instead of reaching the operator's shell as keystrokes.
#[test]
fn unread_terminal_input_is_discarded_at_exit() {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name.to_str().unwrap())
        .unwrap();
    let mut master = std::fs::File::from(master);
    let mut events = accepted();
    let exit = exited(0);
    events.truncate(2);
    let mut daemon = script(&events, &["PAUSE", "PAUSE"]);
    daemon.lines.push(exit.to_string());
    let server = serve_daemon(daemon);
    let child = command(&server.path, &["exec", "--", "cat", "/etc/motd"])
        .stdin(slave.try_clone().unwrap())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for("the exec request", || !server.seen().is_empty());
    // What a terminal answers to DECRQSS, as if typed.
    master.write_all(b"\x1bP1$r0m\x1b\\rm -rf ~\n").unwrap();
    let output = wait_with_timeout(child);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(
        rustix::io::ioctl_fionread(&slave).unwrap(),
        0,
        "the queued input is gone"
    );
}
