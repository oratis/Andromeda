//! `andromeda audit tail|query` (T10 §4.6.5, F06 §3.4) against a scripted
//! daemon on a real UNIX socket.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// Answers by request target (`GET /v2/audit?…`): each request takes the
/// next of its list, the last repeating. `CLOSE` closes the connection
/// without an answer (a daemon restart); `HANG` holds it for 30 s.
type Answers = HashMap<String, Vec<String>>;

#[derive(Clone, Default)]
struct Daemon {
    answers: Arc<Mutex<Answers>>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Daemon {
    fn answer(self, target: &str, body: &str) -> Self {
        self.answers
            .lock()
            .unwrap()
            .entry(format!("GET {target}"))
            .or_default()
            .push(body.to_owned());
        self
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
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
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).unwrap();
        if header == "\r\n" || header.is_empty() {
            break;
        }
    }
    daemon.seen.lock().unwrap().push(request.clone());
    let answer = {
        let mut answers = daemon.answers.lock().unwrap();
        match answers.get_mut(&request) {
            Some(list) if list.len() > 1 => Some(list.remove(0)),
            Some(list) => Some(list[0].clone()),
            None => None,
        }
    };
    let (status, text) = match answer.as_deref() {
        Some("CLOSE") => return,
        Some("HANG") => {
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        Some(body) => (200, body.to_owned()),
        None => (
            404,
            json!({"error": "not_found", "message": "no such route"}).to_string(),
        ),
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

fn command(socket: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_andromeda"));
    command
        .arg("--socket")
        .arg(socket)
        .args(args)
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .stdin(Stdio::null());
    command
}

fn andromeda(socket: &Path, args: &[&str]) -> Output {
    command(socket, args).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn record(seq: u64, kind: &str, summary: &str) -> Value {
    json!({"v": 1, "seq": seq, "ts": "2026-12-03T15:21:07.104Z", "prev": "9c1e", "kind": kind,
           "principal": "harness", "session": "7c3e0000-0000-4000-8000-000000000000",
           "call": "7979a783-3202-4c37-81e0-5504bb5f6049", "change": null, "generation": 17,
           "summary": summary, "data": {}})
}

fn page(records: &[Value], next: &Value, tail: u64) -> String {
    json!({"records": records, "next": next, "scanned_limit_hit": false, "tail_seq": tail})
        .to_string()
}

/// F06 §3.4: `tail -n N` asks for the newest N and prints them oldest
/// first; the harness's words are escaped.
#[test]
fn tail_prints_the_newest_oldest_first() {
    let mut authorized = record(48236, "call.authorized", "execute: cargo test");
    authorized["data"]["effect"] = json!("allow");
    let newest = [
        record(48238, "call.outcome", "bash: \u{1b}[2Jdone"),
        record(48237, "exec.started", "cargo test"),
        authorized,
    ];
    let body = page(&newest, &json!({"before_seq": 48236}), 48238);
    let server = serve(Daemon::default().answer("/v2/audit?limit=3", &body));
    let output = andromeda(&server.path, &["audit", "tail", "-n", "3"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{stdout}");
    assert_eq!(
        lines[0].split_whitespace().collect::<Vec<_>>(),
        [
            "48236",
            "2026-12-03",
            "15:21:07Z",
            "harness",
            "call.authorized",
            "7979a783",
            "execute:",
            "cargo",
            "test",
            "→",
            "allow"
        ],
        "{stdout}"
    );
    assert!(lines[1].starts_with("48237"));
    assert!(lines[2].contains("bash: \\x1b[2Jdone"), "{stdout}");
    assert!(!stdout.contains('\u{1b}'));
    // --json: the body as the daemon sent it.
    let output = andromeda(&server.path, &["--json", "audit", "tail", "-n", "3"]);
    assert_eq!(text(&output.stdout), format!("{body}\n"));
    for bad in ["0", "1001", "x"] {
        let output = andromeda(&server.path, &["audit", "tail", "-n", bad]);
        assert_eq!(output.status.code(), Some(2), "{bad}");
    }
    assert_eq!(server.daemon.requests().len(), 2);
}

/// Every filter of F06 §3.4, each value percent-encoded into the query.
#[test]
fn query_sends_every_filter() {
    let target = "/v2/audit?since=2026-12-03T00%3A00%3A00Z&until=2026-12-03T16%3A00%3A00Z\
                  &kind=call.%2A&kind=exec.started&principal=x%26limit%3D1000\
                  &session=7c3e0000-0000-4000-8000-000000000000\
                  &call=7979a783-3202-4c37-81e0-5504bb5f6049\
                  &change=0b6f2c1e-8d0a-4c57-9d1b-0f4f6a3c2e11\
                  &generation=17&after_seq=100&limit=1";
    let body = page(
        &[record(101, "exec.started", "make")],
        &json!({"after_seq": 101}),
        48238,
    );
    let server = serve(Daemon::default().answer(target, &body));
    let output = andromeda(
        &server.path,
        &[
            "audit",
            "query",
            "--since",
            "2026-12-03T01:00:00+01:00",
            "--until",
            "2026-12-03T16:00:00Z",
            "--kind",
            "call.*",
            "--kind",
            "exec.started",
            "--principal",
            "x&limit=1000",
            "--session",
            "7c3e0000-0000-4000-8000-000000000000",
            "--call",
            "7979a783-3202-4c37-81e0-5504bb5f6049",
            "--change",
            "0B6F2C1E-8D0A-4C57-9D1B-0F4F6A3C2E11",
            "--generation",
            "17",
            "--after-seq",
            "100",
            "--limit",
            "1",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(server.daemon.requests(), [format!("GET {target}")]);
    assert!(text(&output.stdout).starts_with("101  "));
    assert!(
        text(&output.stderr).contains(
            "more records may match; continue with --after-seq 101, keeping the same filters"
        ),
        "{}",
        text(&output.stderr)
    );
}

#[test]
fn relative_times_and_reverse_order() {
    let server = serve(Daemon::default());
    let output = andromeda(
        &server.path,
        &["audit", "query", "--since", "2h", "--reverse"],
    );
    assert_eq!(
        output.status.code(),
        Some(7),
        "the scripted daemon has no answer"
    );
    let requests = server.daemon.requests();
    let target = requests[0].strip_prefix("GET /v2/audit?since=").unwrap();
    let (since, rest) = target.split_once('&').unwrap();
    assert_eq!(rest, "after_seq=0");
    let since: chrono::DateTime<chrono::Utc> = since.replace("%3A", ":").parse().unwrap();
    let ago = chrono::Utc::now() - since;
    assert!((7190..=7210).contains(&ago.num_seconds()), "{ago}");
    for args in [
        &["audit", "query", "--reverse", "--after-seq", "5"][..],
        &["audit", "query", "--since", "15w"],
        &["audit", "query", "--since", "15分"],
        &["audit", "query", "--until", "yesterday"],
        &["audit", "query", "--limit", "0"],
        &["audit", "query", "--generation", "-1"],
    ] {
        let output = andromeda(&server.path, args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
    assert_eq!(server.daemon.requests().len(), 1);
}

#[test]
fn notes_say_what_was_not_shown() {
    let older = json!({"records": [record(9, "resume", "resumed")], "next": {"before_seq": 9},
                       "scanned_limit_hit": true, "tail_seq": 20})
    .to_string();
    let server = serve(
        Daemon::default()
            .answer("/v2/audit?principal=operator", &older)
            .answer("/v2/audit?principal=host", &page(&[], &Value::Null, 20)),
    );
    let output = andromeda(&server.path, &["audit", "query", "--principal", "operator"]);
    assert_eq!(output.status.code(), Some(0));
    let stderr = text(&output.stderr);
    assert!(stderr.contains("stopped at its scan limit"), "{stderr}");
    assert!(
        stderr.contains("older records may match; continue with --before-seq 9"),
        "{stderr}"
    );
    let output = andromeda(&server.path, &["audit", "query", "--principal", "host"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(&output.stdout), "");
    assert_eq!(text(&output.stderr), "no audit records match\n");
    let output = andromeda(
        &server.path,
        &["-q", "audit", "query", "--principal", "operator"],
    );
    assert_eq!(text(&output.stderr), "");
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(15), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn spawn(socket: &Path, args: &[&str]) -> Child {
    command(socket, args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// F06 §3.4, T10 §4.10: `tail -f` long-polls from `tail_seq`; a daemon
/// restart (the connection closes without an answer) is no change, and
/// the retry asks with the same `after_seq`, so nothing is missed.
#[test]
fn following_survives_a_restart_without_missing_records() {
    for json_mode in [false, true] {
        let first = page(
            &[record(48239, "exec.finished", "cargo test")],
            &Value::Null,
            48239,
        );
        let newer = page(
            &[record(48240, "call.outcome", "bash: ok")],
            &json!({"after_seq": 48240}),
            48240,
        );
        let server = serve(
            Daemon::default()
                .answer("/v2/audit?limit=1", &first)
                .answer("/v2/audit?after_seq=48239&wait_seconds=25", "CLOSE")
                .answer("/v2/audit?after_seq=48239&wait_seconds=25", &newer)
                .answer("/v2/audit?after_seq=48240&wait_seconds=25", "HANG"),
        );
        let mut args = vec!["audit", "tail", "-n", "1", "-f"];
        if json_mode {
            args.insert(0, "--json");
        }
        let mut child = spawn(&server.path, &args);
        wait_until("the poll after the new record", || {
            server
                .daemon
                .requests()
                .contains(&"GET /v2/audit?after_seq=48240&wait_seconds=25".to_owned())
        });
        child.kill().unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(
            server.daemon.requests(),
            [
                "GET /v2/audit?limit=1",
                "GET /v2/audit?after_seq=48239&wait_seconds=25",
                "GET /v2/audit?after_seq=48239&wait_seconds=25",
                "GET /v2/audit?after_seq=48240&wait_seconds=25",
            ]
        );
        let stdout = text(&output.stdout);
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 2, "{stdout}");
        if json_mode {
            // NDJSON: one record per line.
            let seqs: Vec<u64> = lines
                .iter()
                .map(|line| {
                    serde_json::from_str::<Value>(line).unwrap()["seq"]
                        .as_u64()
                        .unwrap()
                })
                .collect();
            assert_eq!(seqs, [48239, 48240]);
        } else {
            assert!(
                lines[0].starts_with("48239") && lines[1].starts_with("48240"),
                "{stdout}"
            );
            assert!(text(&output.stderr).contains("did not answer; trying again in 1 s"));
        }
    }
}

/// #226's `next` (#261 review): oldest first, `after_seq` is offered only
/// for a full page or a scan cut short (it names the last record read even
/// when nothing more matches); newest first, `--before-seq` goes on; a scan
/// cut short with nothing left says so and offers no cursor.
#[test]
fn page_hints_follow_the_cursor_the_daemon_gives() {
    let last = page(
        &[record(7, "resume", "resumed")],
        &json!({"after_seq": 7}),
        20,
    );
    let empty_cut =
        json!({"records": [], "next": null, "scanned_limit_hit": true, "tail_seq": 20}).to_string();
    let older = page(
        &[record(40, "resume", "resumed")],
        &json!({"before_seq": 40}),
        50,
    );
    let server = serve(
        Daemon::default()
            .answer("/v2/audit?after_seq=5", &last)
            .answer("/v2/audit?principal=kernel", &empty_cut)
            .answer("/v2/audit?before_seq=41&limit=1", &older),
    );
    let output = andromeda(&server.path, &["audit", "query", "--after-seq", "5"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(text(&output.stderr), "", "one record of 100: nothing more");
    let output = andromeda(&server.path, &["audit", "query", "--principal", "kernel"]);
    assert_eq!(output.status.code(), Some(0));
    let stderr = text(&output.stderr);
    assert!(stderr.contains("stopped at its scan limit"), "{stderr}");
    assert!(!stderr.contains("continue with"), "{stderr}");
    let output = andromeda(
        &server.path,
        &["audit", "query", "--before-seq", "41", "--limit", "1"],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("continue with --before-seq 40"),
        "{}",
        text(&output.stderr)
    );
    // IDs are whole: the 8 characters a list shows are refused before
    // anything is sent.
    let asked = server.daemon.requests().len();
    for args in [
        &["audit", "query", "--call", "7979a783"][..],
        &["audit", "query", "--session", "x&limit=1000"],
        &["audit", "query", "--before-seq", "4", "--reverse"],
    ] {
        let output = andromeda(&server.path, args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
    assert_eq!(server.daemon.requests().len(), asked);
}
