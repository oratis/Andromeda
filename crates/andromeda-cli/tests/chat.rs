//! `andromeda chat` and `chat pipe` (T10 §4.6.12) as commands: what they
//! refuse, how that is said and what is asked of andromedad first.
//!
//! The connection to LISA itself, on a port and a `/proc` of the test's
//! own, is tested in `src/cmd/chat.rs`: the commands have no option for
//! another target, and these tests must not find a LISA this computer runs.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri, header};
use axum::response::{IntoResponse as _, Response};
use serde_json::{Value, json};

type Log = Arc<Mutex<Vec<String>>>;

/// What andromedad answers, by path.
#[derive(Clone)]
struct Answers {
    services: (u16, Value),
    whoami: Value,
    stopped: Value,
    seen: Log,
}

impl Answers {
    fn new() -> Self {
        Self {
            services: (
                200,
                json!({"services": [{"name": "lisa", "state": "starting", "pid": null,
                    "detail": "first \u{1b}[2Jstart"}]}),
            ),
            whoami: json!({"principal": "operator", "uid": 0, "listener": "control"}),
            stopped: json!({"active": false, "since": null, "by": null}),
            seen: Log::default(),
        }
    }
}

async fn answer(State(answers): State<Answers>, method: Method, uri: Uri) -> Response {
    answers.seen.lock().unwrap().push(format!("{method} {uri}"));
    let (status, body) = match uri.path() {
        "/v2/services" => answers.services.clone(),
        "/v2/whoami" => (200, answers.whoami.clone()),
        "/v2/health" => (200, json!({"stopped": answers.stopped})),
        _ => (
            404,
            json!({"error": "not_found", "message": "no such route"}),
        ),
    };
    (
        StatusCode::from_u16(status).unwrap(),
        [(
            header::HeaderName::from_static("x-andromeda-api-version"),
            "2",
        )],
        axum::Json(body),
    )
        .into_response()
}

struct Server {
    path: PathBuf,
    seen: Log,
    _dir: tempfile::TempDir,
    _runtime: tokio::runtime::Runtime,
}

impl Server {
    fn start(answers: Answers) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("andromedad.sock");
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let listener = runtime
            .block_on(async { tokio::net::UnixListener::bind(&path) })
            .unwrap();
        let seen = answers.seen.clone();
        let router = Router::new().fallback(answer).with_state(answers);
        runtime.spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self {
            path,
            seen,
            _dir: dir,
            _runtime: runtime,
        }
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

fn command(socket: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_andromeda"));
    command
        .arg("--socket")
        .arg(socket)
        .args(args)
        .env_remove("LANG")
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .stdin(Stdio::null());
    command
}

fn run(socket: &Path, args: &[&str]) -> Output {
    command(socket, args).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Both commands ask andromedad first and stop at its answer: who the
/// caller is (exit 4), the emergency stop (9), whether LISA is ready (1),
/// whether it answers at all (3). Standard output carries LISA's bytes, so
/// nothing of this is on it.
#[test]
fn a_refusal_says_why_on_stderr_and_exits_with_its_code() {
    let forbidden = (
        403,
        json!({"error": "forbidden", "message": "needs operator, host or viewer"}),
    );
    let services = "GET /v2/services";
    let whoami = "GET /v2/whoami";
    let health = "GET /v2/health";
    let account = |principal: &str, uid: u32| json!({"principal": principal, "uid": uid});
    let cases: [(&str, Answers, i32, &str, &[&str]); 6] = [
        (
            "agent",
            Answers {
                services: forbidden.clone(),
                whoami: account("tool", 1000),
                ..Answers::new()
            },
            4,
            "tool",
            &[services, whoami],
        ),
        (
            "lisa",
            Answers {
                services: forbidden,
                whoami: account("harness", 1001),
                ..Answers::new()
            },
            4,
            "harness",
            &[services, whoami],
        ),
        (
            "unknown account",
            Answers {
                services: (
                    401,
                    json!({"error": "principal_unknown", "message": "no principal"}),
                ),
                ..Answers::new()
            },
            4,
            "does not recognize the current identity",
            &[services],
        ),
        (
            "viewer",
            Answers {
                whoami: account("viewer", 1003),
                ..Answers::new()
            },
            4,
            "viewer",
            &[services, whoami],
        ),
        (
            "stopped",
            Answers {
                stopped: json!({"active": true, "since": "2026-12-03T15:02:11Z", "by": "operator"}),
                ..Answers::new()
            },
            9,
            "andromeda resume",
            &[services, whoami, health],
        ),
        (
            "not ready",
            Answers::new(),
            1,
            "LISA is not ready (it is starting: first \\x1b[2Jstart)",
            &[services, whoami, health],
        ),
    ];
    for (name, answers, exit, says, asked) in cases {
        for args in [&["chat"][..], &["chat", "pipe"]] {
            let server = Server::start(answers.clone());
            answers.seen.lock().unwrap().clear();
            let output = run(&server.path, args);
            let stderr = text(&output.stderr);
            assert_eq!(
                output.status.code(),
                Some(exit),
                "{name} {args:?}: {stderr}"
            );
            assert_eq!(text(&output.stdout), "", "{name} {args:?}");
            assert!(stderr.contains(says), "{name} {args:?}: {stderr}");
            assert_eq!(server.seen(), asked, "{name} {args:?}");
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let output = run(&dir.path().join("andromedad.sock"), &["chat", "pipe"]);
    assert_eq!(output.status.code(), Some(3), "{}", text(&output.stderr));
    assert_eq!(text(&output.stdout), "");

    let server = Server::start(Answers::new());
    let output = run(&server.path, &["--json", "chat", "pipe"]);
    assert_eq!(text(&output.stdout), "");
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["error"], "lisa_not_ready");
    assert_eq!(error["exit_code"], 1);
}

/// With a terminal on either end (`docker exec -it`) the bytes would be
/// echoed and rewritten: refused before anything is asked.
#[test]
fn a_terminal_is_refused() {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let terminal = || {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(name.to_str().unwrap())
            .unwrap()
    };
    let server = Server::start(Answers::new());
    for (stdin, stdout) in [
        (Stdio::from(terminal()), Stdio::piped()),
        (Stdio::null(), Stdio::from(terminal())),
    ] {
        let output = command(&server.path, &["chat", "pipe"])
            .stdin(stdin)
            .stdout(stdout)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
            .wait_with_output()
            .unwrap();
        let stderr = text(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{stderr}");
        assert!(stderr.contains("`docker exec -i` (not `-it`)"), "{stderr}");
    }
    assert_eq!(server.seen(), Vec::<String>::new());
}

/// The target is fixed: no address, port or path can be given.
#[test]
fn no_other_target_can_be_named() {
    let server = Server::start(Answers::new());
    for args in [
        &["chat", "pipe", "5432"][..],
        &["chat", "pipe", "127.0.0.1:22"],
        &["chat", "pipe", "--port", "22"],
        &["chat", "pipe", "--host", "example.com"],
        &["chat", "--port", "22"],
        &["chat", "hello"],
    ] {
        let output = run(&server.path, args);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
    assert_eq!(server.seen(), Vec::<String>::new());
}
