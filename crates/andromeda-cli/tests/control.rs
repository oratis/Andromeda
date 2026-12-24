//! `andromeda services`, `stop` and `resume` (T10 §4.6.6) against a
//! scripted daemon on a real UNIX socket, with a pseudo-terminal where a
//! confirmation code is asked for.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// Answers by `METHOD path`, as (status, body).
type Answers = HashMap<String, Vec<(u16, String)>>;
/// Requests as `METHOD path`, with their bodies.
type Seen = Vec<(String, Option<Value>)>;

/// Answers by `METHOD path`: each request takes the next answer of its
/// list, the last one repeating. Every request is logged with its body.
#[derive(Clone, Default)]
struct Daemon {
    answers: Arc<Mutex<Answers>>,
    seen: Arc<Mutex<Seen>>,
}

impl Daemon {
    fn answer(self, request: &str, status: u16, body: &Value) -> Self {
        self.answers
            .lock()
            .unwrap()
            .entry(request.to_owned())
            .or_default()
            .push((status, body.to_string()));
        self
    }

    fn requests(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|(line, _)| line.clone())
            .collect()
    }

    fn bodies(&self, request: &str) -> Vec<Option<Value>> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(line, _)| line == request)
            .map(|(_, body)| body.clone())
            .collect()
    }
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
    let mut length = 0;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).unwrap();
        if header == "\r\n" || header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0_u8; length];
    reader.read_exact(&mut body).unwrap();
    let body = (!body.is_empty()).then(|| serde_json::from_slice(&body).unwrap());
    daemon.seen.lock().unwrap().push((request.clone(), body));
    let (status, text) = {
        let mut answers = daemon.answers.lock().unwrap();
        match answers.get_mut(&request) {
            Some(list) if list.len() > 1 => list.remove(0),
            Some(list) => list[0].clone(),
            None => (
                404,
                json!({"error": "not_found", "message": "no such route"}).to_string(),
            ),
        }
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{text}",
        text.len()
    );
}

struct Server {
    path: PathBuf,
    daemon: Daemon,
    _dir: tempfile::TempDir,
}

fn serve(daemon: Daemon) -> Server {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("andromedad.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let served = daemon.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let daemon = served.clone();
            std::thread::spawn(move || handle(stream, &daemon));
        }
    });
    Server {
        path,
        daemon,
        _dir: dir,
    }
}

fn andromeda(socket: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .arg("--socket")
        .arg(socket)
        .args(args)
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// F06 §3.3's example, and a second service whose daemon text tries to
/// move the cursor.
fn services() -> Value {
    json!({
        "sampled_at": "2026-12-03T15:21:44Z", "cpu_interval_ms": 9980,
        "services": [
            {"name": "lisa", "account": "harness", "source": "builtin", "critical": true, "state": "ready",
             "pid": 412, "uptime_seconds": 7978, "restarts_in_window": 0, "window_seconds": 300,
             "memory_bytes": 222_298_112_u64, "memory_source": "cgroup"},
            {"name": "evil\u{1b}[2J", "account": "agent", "source": "generation", "critical": false,
             "state": "backoff", "pid": null, "uptime_seconds": null, "restarts_in_window": 3,
             "memory_bytes": null},
        ],
        "components": [
            {"name": "gateway", "state": "ready"},
            {"name": "spawner", "state": "ready"},
            {"name": "scheduler", "state": "ready"},
        ],
    })
}

#[test]
fn services_list_is_a_table_of_sanitized_cells() {
    let server = serve(Daemon::default().answer("GET /v2/services", 200, &services()));
    let output = andromeda(&server.path, &["services", "list"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 4, "{stdout}");
    assert!(
        lines[0].starts_with("NAME") && lines[0].ends_with("MEMORY"),
        "{stdout}"
    );
    for cell in ["lisa", "harness", "ready", "412", "2h12m", "0", "212 MiB"] {
        assert!(
            lines[1].split_whitespace().any(|word| word == cell) || lines[1].contains(cell),
            "{cell}: {stdout}"
        );
    }
    assert!(
        lines[2].contains("evil\\x1b[2J") && lines[2].contains("backoff"),
        "{stdout}"
    );
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    assert_eq!(
        lines[3],
        "2 supervised processes. Internal components: gateway ready · spawner ready · scheduler ready"
    );
    // --json: the body as the daemon sent it.
    let output = andromeda(&server.path, &["--json", "services", "list"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(&output.stdout), format!("{}\n", services()));
}

#[test]
fn a_restart_names_its_service_in_one_path_segment() {
    let server = serve(Daemon::default().answer(
        "POST /v2/services/lisa/restart",
        200,
        &json!({"service": "lisa", "state": "starting"}),
    ));
    let output = andromeda(&server.path, &["services", "restart", "lisa"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), "restarting lisa (starting)\n");
    // Adversarial: a name cannot reach another endpoint.
    let output = andromeda(&server.path, &["services", "restart", "../../stop-all"]);
    assert_eq!(output.status.code(), Some(7), "not found");
    assert_eq!(
        server.daemon.requests(),
        [
            "POST /v2/services/lisa/restart",
            "POST /v2/services/..%2F..%2Fstop-all/restart"
        ]
    );
}

fn stopped_answer() -> Value {
    json!({"stopped": true, "since": "2026-12-03T15:04:05Z", "by": "operator"})
}

/// T10 §4.6.6: `stop` never asks. Run on a terminal with nothing typed,
/// it still ends at once.
#[test]
fn stop_takes_effect_without_asking() {
    let server = serve(Daemon::default().answer("POST /v2/stop-all", 200, &stopped_answer()));
    let Pty { slave, .. } = pty();
    let output = Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .arg("--socket")
        .arg(&server.path)
        .args(["stop", "--reason", "suspicious egress"])
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .stdin(slave)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "Emergency stop is on (since 2026-12-03 15:04 UTC, by operator). Processes running as \
         agent were ended, lisa and the services were stopped, and the model gateway refuses \
         every request.\n"
    );
    assert!(text(&output.stderr).contains("`andromeda resume`"));
    assert_eq!(
        server.daemon.bodies("POST /v2/stop-all"),
        [Some(json!({"reason": "suspicious egress"}))]
    );
    let output = andromeda(&server.path, &["-q", "stop"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(&output.stderr), "");
    assert_eq!(server.daemon.bodies("POST /v2/stop-all")[1], None);
    let output = andromeda(&server.path, &["--json", "stop"]);
    assert_eq!(text(&output.stdout), format!("{}\n", stopped_answer()));
}

/// The stop matters more than its reason: a daemon that refuses the body
/// still gets the stop.
#[test]
fn a_refused_reason_does_not_hold_up_the_stop() {
    let server = serve(
        Daemon::default()
            .answer(
                "POST /v2/stop-all",
                400,
                &json!({"error": "bad_request", "message": "unknown field reason"}),
            )
            .answer("POST /v2/stop-all", 200, &stopped_answer()),
    );
    let output = andromeda(&server.path, &["stop", "--reason", "x"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        server.daemon.bodies("POST /v2/stop-all"),
        [Some(json!({"reason": "x"})), None]
    );
    assert!(
        text(&output.stderr).contains("did not take the reason; the stop went through"),
        "{}",
        text(&output.stderr)
    );
    // Another refusal is reported as it is.
    let server = serve(Daemon::default().answer(
        "POST /v2/stop-all",
        403,
        &json!({"error": "forbidden", "message": "operators only"}),
    ));
    let output = andromeda(&server.path, &["stop", "--reason", "x"]);
    assert_eq!(output.status.code(), Some(4));
    assert_eq!(server.daemon.requests().len(), 1 + 1, "the 403 and whoami");
}

fn health(active: bool) -> Value {
    json!({"status": "ok", "version": "0.2.0", "stopped": {"active": active, "since": null, "by": null}})
}

fn resumable() -> Daemon {
    Daemon::default()
        .answer("GET /v2/health", 200, &health(true))
        .answer(
            "POST /v2/resume",
            200,
            &json!({"stopped": false, "since": null, "by": null}),
        )
}

struct Pty {
    master: std::fs::File,
    slave: std::fs::File,
}

fn pty() -> Pty {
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
    Pty {
        master: std::fs::File::from(master),
        slave,
    }
}

/// `andromeda` on a fresh pseudo-terminal (stdin and stderr), with
/// `ahead` already typed before it starts.
struct Typing {
    child: std::process::Child,
    master: std::fs::File,
    seen: std::sync::mpsc::Receiver<Vec<u8>>,
    text: Vec<u8>,
}

impl Typing {
    fn start(socket: &Path, args: &[&str], ahead: &str) -> Self {
        let Pty { mut master, slave } = pty();
        master.write_all(ahead.as_bytes()).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_andromeda"))
            .arg("--socket")
            .arg(socket)
            .args(args)
            .env_remove("LC_ALL")
            .env_remove("LC_MESSAGES")
            .env_remove("LANG")
            .stdin(slave.try_clone().unwrap())
            .stderr(slave)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut reader = master.try_clone().unwrap();
        let (sender, seen) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut chunk = [0_u8; 1024];
            while let Ok(read) = reader.read(&mut chunk) {
                if read == 0 || sender.send(chunk[..read].to_vec()).is_err() {
                    return;
                }
            }
        });
        Self {
            child,
            master,
            seen,
            text: Vec::new(),
        }
    }

    fn wait_for(&mut self, needle: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let shown = String::from_utf8_lossy(&self.text).into_owned();
            if let Some(at) = shown.find(needle) {
                return shown[at..].to_owned();
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let chunk = self
                .seen
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no {needle:?} in {shown:?}"));
            self.text.extend(chunk);
        }
    }

    /// The code the prompt shows.
    fn code(&mut self) -> String {
        self.wait_for("or press Enter to cancel: ");
        let shown = String::from_utf8_lossy(&self.text).into_owned();
        let start = shown.rfind("Type ").unwrap() + "Type ".len();
        shown[start..start + 4].to_owned()
    }

    fn type_line(&mut self, line: &str) {
        self.master
            .write_all(format!("{line}\n").as_bytes())
            .unwrap();
    }
}

/// F07 §3.9, T10 §4.6.6: `resume` asks for a fresh code; typed (in any
/// case), the stop is lifted.
#[test]
fn resume_asks_for_the_code_shown() {
    let server = serve(resumable());
    let mut typing = Typing::start(&server.path, &["resume"], "");
    let code = typing.code();
    assert!(
        code.bytes()
            .all(|byte| b"ACDEFGHJKMNPQRTUVWXY234679".contains(&byte)),
        "{code}"
    );
    typing.type_line(&code.to_ascii_lowercase());
    let output = typing.child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        text(&output.stdout),
        "Emergency stop lifted: lisa and the services start again.\n"
    );
    assert_eq!(
        server.daemon.requests(),
        ["GET /v2/health", "POST /v2/resume"]
    );
}

/// T10 §4.10: a wrong code cancels, without a retry.
#[test]
fn a_wrong_code_cancels() {
    for answer in ["0000", ""] {
        let server = serve(resumable());
        let mut typing = Typing::start(&server.path, &["resume"], "");
        typing.code();
        typing.type_line(answer);
        typing.wait_for("Not resumed; the emergency stop stays on.");
        assert_eq!(typing.child.wait().unwrap().code(), Some(1), "{answer:?}");
        assert_eq!(server.daemon.requests(), ["GET /v2/health"]);
    }
}

/// Adversarial (F04 §6.2.1, §6.2.3): lines typed before the prompt, or
/// bytes a terminal answered with, are discarded: they never count as the
/// answer, right or wrong.
#[test]
fn input_typed_ahead_is_discarded() {
    let server = serve(resumable());
    let mut typing = Typing::start(&server.path, &["resume"], "0000\nyes\n\n");
    let code = typing.code();
    typing.type_line(&code);
    let output = typing.child.wait_with_output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&typing.text)
    );
    assert_eq!(
        server.daemon.requests(),
        ["GET /v2/health", "POST /v2/resume"]
    );
}

#[test]
fn without_a_terminal_resume_needs_yes() {
    let server = serve(resumable());
    let output = andromeda(&server.path, &["resume"]);
    assert_eq!(output.status.code(), Some(6));
    assert!(text(&output.stderr).contains("`andromeda resume --yes`"));
    assert_eq!(server.daemon.requests(), ["GET /v2/health"]);
    let output = andromeda(&server.path, &["--yes", "resume"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let output = andromeda(&server.path, &["--json", "--yes", "resume"]);
    assert_eq!(
        text(&output.stdout),
        format!("{}\n", json!({"stopped": false, "since": null, "by": null}))
    );
}

#[test]
fn nothing_stopped_is_nothing_to_confirm() {
    let running = json!({"stopped": false, "since": null, "by": null});
    let server = serve(
        Daemon::default()
            .answer("GET /v2/health", 200, &health(false))
            .answer("POST /v2/resume", 200, &running),
    );
    let output = andromeda(&server.path, &["resume"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "Andromeda is not in emergency stop; no resume is left unfinished.\n"
    );
    let output = andromeda(&server.path, &["--json", "resume"]);
    let answer: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(answer, running);
    let asked = ["GET /v2/health", "POST /v2/resume"];
    assert_eq!(server.daemon.requests(), [asked, asked].concat());
    // Unconfirmed, so it must not lift a stop that came meanwhile.
    let unfinished_only = Some(json!({"unfinished_only": true}));
    assert_eq!(
        server.daemon.bodies("POST /v2/resume"),
        [unfinished_only.clone(), unfinished_only]
    );
}

/// T04 §4.9: a resume that did not finish is asked again though nothing is
/// stopped, and says when it still did not; a stop that came between the
/// two requests stays, and is said.
#[test]
fn an_unfinished_resume_is_retried_without_a_stop() {
    let unfinished = json!({"error": "sandbox_unavailable",
        "message": "resumed, but no privileged helper is connected: agents stay blocked",
        "details": {"stopped": false, "since": null, "by": null}});
    for (status, answer, exit, says) in [
        (503, &unfinished, 1, "agents stay blocked"),
        (200, &stopped_answer(), 9, "Still in emergency stop"),
    ] {
        let server = serve(
            Daemon::default()
                .answer("GET /v2/health", 200, &health(false))
                .answer("POST /v2/resume", status, answer),
        );
        let output = andromeda(&server.path, &["resume"]);
        let stderr = text(&output.stderr);
        assert_eq!(output.status.code(), Some(exit), "{stderr}");
        assert!(stderr.contains(says), "{stderr}");
    }
}

/// T04 §4.9: a reason is at most 256 characters. A longer one is left out
/// and said so; it never holds up the stop. 256 (multi-byte) characters
/// are sent as given.
#[test]
fn a_reason_longer_than_256_characters_is_left_out() {
    let server = serve(Daemon::default().answer("POST /v2/stop-all", 200, &stopped_answer()));
    let long = "x".repeat(257);
    let output = andromeda(&server.path, &["stop", "--reason", &long]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("longer than 256 characters"));
    let fits = "é".repeat(256);
    let output = andromeda(&server.path, &["stop", "--reason", &fits]);
    assert_eq!(output.status.code(), Some(0));
    assert!(!text(&output.stderr).contains("not recorded"));
    assert_eq!(
        server.daemon.bodies("POST /v2/stop-all"),
        [None, Some(json!({"reason": fits}))]
    );
}

/// #249's 503 for a stop: `details.stopped` says whether it took effect,
/// whatever the code; failures are named, the exit is not 0, and `--json`
/// puts the error body on stdout (#259 review).
#[test]
fn a_stop_that_partly_failed_says_whether_it_is_on() {
    let partial = json!({"error": "sandbox_unavailable", "message": "the stop is on, but not every step finished",
        "details": {"stopped": true, "since": "2026-12-03T15:04:05Z", "by": "operator",
                    "failures": {"kill_agents": "2 processes did not end"}}});
    let server = serve(Daemon::default().answer("POST /v2/stop-all", 503, &partial));
    let output = andromeda(&server.path, &["stop"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("The emergency stop is in effect (since 2026-12-03 15:04 UTC, by operator), but not every step finished: kill_agents: 2 processes did not end"),
        "{stderr}"
    );
    let output = andromeda(&server.path, &["--json", "stop"]);
    assert_eq!(output.status.code(), Some(1));
    let stdout = text(&output.stdout);
    let printed: Value = serde_json::Deserializer::from_str(&stdout)
        .into_iter::<Value>()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(printed["details"]["stopped"], true);
    assert_eq!(
        printed["details"]["failures"]["kill_agents"],
        "2 processes did not end"
    );

    let not_on = json!({"error": "storage_unavailable", "message": "the stop could not be recorded",
        "details": {"stopped": false, "since": null, "by": null}});
    let server = serve(Daemon::default().answer("POST /v2/stop-all", 503, &not_on));
    let output = andromeda(&server.path, &["stop"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr)
            .contains("The emergency stop is NOT in effect: the stop could not be recorded"),
        "{}",
        text(&output.stderr)
    );
}

/// #259 review: a 200 is read too: a stop the daemon says is not on fails.
#[test]
fn a_stop_answered_as_not_on_fails() {
    let server = serve(Daemon::default().answer(
        "POST /v2/stop-all",
        200,
        &json!({"stopped": false, "since": null, "by": null}),
    ));
    let output = andromeda(&server.path, &["stop"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("NOT in effect"),
        "{}",
        text(&output.stderr)
    );
    assert!(!text(&output.stdout).contains("Emergency stop is on"));
}

/// #249's answers to a resume: not resumed (still stopped, exit 9),
/// resumed but unfinished (exit 1), and a 200 that is still stopped
/// (exit 9) (#259 review).
#[test]
fn a_resume_says_whether_the_stop_is_lifted() {
    let still = json!({"error": "storage_unavailable", "message": "the state volume cannot be written",
        "details": {"stopped": true, "since": "2026-12-03T15:04:05Z", "by": "operator"}});
    let server = serve(
        Daemon::default()
            .answer("GET /v2/health", 200, &health(true))
            .answer("POST /v2/resume", 503, &still),
    );
    let output = andromeda(&server.path, &["--yes", "resume"]);
    assert_eq!(output.status.code(), Some(9));
    assert!(
        text(&output.stderr).contains("Still in emergency stop (since 2026-12-03 15:04 UTC, by operator): the state volume cannot be written."),
        "{}",
        text(&output.stderr)
    );

    let unfinished = json!({"error": "sandbox_unavailable", "message": "the lisa service did not start within 30 s",
        "details": {"stopped": false, "since": null, "by": null}});
    let server = serve(
        Daemon::default()
            .answer("GET /v2/health", 200, &health(true))
            .answer("POST /v2/resume", 503, &unfinished),
    );
    let output = andromeda(&server.path, &["--yes", "resume"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("The emergency stop is lifted, but not every step finished: the lisa service did not start within 30 s."),
        "{}",
        text(&output.stderr)
    );

    let server = serve(
        Daemon::default()
            .answer("GET /v2/health", 200, &health(true))
            .answer("POST /v2/resume", 200, &stopped_answer()),
    );
    let output = andromeda(&server.path, &["--yes", "resume"]);
    assert_eq!(output.status.code(), Some(9));
    assert!(text(&output.stderr).contains("Still in emergency stop"));
}

/// `.` and `..` are no service names: refused before anything is sent.
#[test]
fn dot_names_are_not_services() {
    let server = serve(Daemon::default());
    for name in [".", ".."] {
        let output = andromeda(&server.path, &["services", "restart", name]);
        assert_eq!(output.status.code(), Some(2), "{name}");
    }
    assert_eq!(server.daemon.requests(), Vec::<String>::new());
}
