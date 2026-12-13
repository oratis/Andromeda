//! `andromeda task` against andromedad's control socket, its default target
//! since T10-9 (T10 §4.6.10): the real binary and a fake andromedad on a
//! real UNIX socket that logs every request.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

const TASK: &str = "11111111-1111-4111-8111-111111111111";

#[derive(Default)]
struct Daemon {
    /// `None`: every `/v1/tasks` request is refused with 403 `forbidden`.
    tasks: Option<Value>,
    log: Vec<(String, Option<Value>)>,
}

type Shared = Arc<Mutex<Daemon>>;

fn v2(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [(
            header::HeaderName::from_static("x-andromeda-api-version"),
            "2",
        )],
        axum::Json(body.clone()),
    )
        .into_response()
}

async fn answer(State(state): State<Shared>, method: Method, uri: Uri, body: String) -> Response {
    let body = serde_json::from_str(&body).ok();
    let mut daemon = state.lock().unwrap();
    let path = uri
        .path_and_query()
        .map_or("", |path| path.as_str())
        .to_owned();
    daemon.log.push((format!("{method} {path}"), body));
    if uri.path() == "/v2/whoami" {
        return v2(
            StatusCode::OK,
            &json!({"principal": "operator", "uid": 1001, "listener": "control"}),
        );
    }
    match (&daemon.tasks, uri.path()) {
        (None, _) => v2(
            StatusCode::FORBIDDEN,
            &json!({"error": "forbidden", "message": "operators only"}),
        ),
        (Some(tasks), "/v1/tasks") => v2(StatusCode::OK, tasks),
        (Some(_), path) if path == format!("/v1/tasks/{TASK}") => v2(
            StatusCode::OK,
            &json!({"id": TASK, "event_count": 9, "events": [{"seq": 9}]}),
        ),
        (Some(_), path) if path.ends_with("/transition") => {
            v2(StatusCode::OK, &json!({"id": TASK, "state": "cancelling"}))
        }
        _ => v2(
            StatusCode::NOT_FOUND,
            &json!({"error": "not_found", "message": "no such task"}),
        ),
    }
}

struct Server {
    path: PathBuf,
    state: Shared,
    _dir: tempfile::TempDir,
    _runtime: tokio::runtime::Runtime,
}

impl Server {
    fn requests(&self) -> Vec<String> {
        let daemon = self.state.lock().unwrap();
        daemon.log.iter().map(|(line, _)| line.clone()).collect()
    }
}

fn serve(daemon: Daemon) -> Server {
    let state: Shared = Arc::new(Mutex::new(daemon));
    let router = Router::new()
        .fallback(answer)
        .with_state(Arc::clone(&state));
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("andromedad.sock");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime.block_on(async { tokio::net::UnixListener::bind(&path).unwrap() });
    runtime.spawn(async move { axum::serve(listener, router).await.unwrap() });
    Server {
        path,
        state,
        _dir: dir,
        _runtime: runtime,
    }
}

/// The binary with neither `--connect` nor `--state-dir`, from the
/// environment either.
fn andromeda(socket: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .arg("--socket")
        .arg(socket)
        .args(args)
        .env_remove("ANDROMEDA_SOCKET")
        .env_remove("ANDROMEDA_TASKD_URL")
        .env_remove("ANDROMEDA_STATE_DIR")
        .env_remove("ANDROMEDA_AUTH_TOKEN_FILE")
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// T10 §4.6.10: with no flag, `task` reads andromedad's own tasks over its
/// socket; the banner names the socket and the principal `whoami` gave.
#[test]
fn task_defaults_to_the_daemons_socket() {
    let server = serve(Daemon {
        tasks: Some(json!([{"id": TASK, "state": "ready"}])),
        ..Daemon::default()
    });
    let output = andromeda(&server.path, &["task", "list"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let listed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(listed, json!([{"id": TASK, "state": "ready"}]));
    assert!(
        text(&output.stderr).starts_with(&format!(
            "andromeda task: reading andromedad at {} as operator\n",
            server.path.display()
        )),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(server.requests(), ["GET /v2/whoami", "GET /v1/tasks"]);
}

/// The same paths and bodies as `--connect`: `--events` becomes the query,
/// the window is reported, and a transition posts its request.
#[test]
fn show_and_transition_use_the_same_requests() {
    let server = serve(Daemon {
        tasks: Some(json!([])),
        ..Daemon::default()
    });
    let output = andromeda(&server.path, &["task", "show", TASK, "--events", "1"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("showing 1 of 9 events"),
        "{}",
        text(&output.stderr)
    );
    let output = andromeda(
        &server.path,
        &[
            "task",
            "transition",
            TASK,
            "--to",
            "cancelling",
            "--expected-revision",
            "3",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        server.requests(),
        [
            "GET /v2/whoami".to_owned(),
            format!("GET /v1/tasks/{TASK}?events=1"),
            "GET /v2/whoami".to_owned(),
            format!("POST /v1/tasks/{TASK}/transition"),
        ]
    );
    let body = server.state.lock().unwrap().log[3].1.clone().unwrap();
    assert_eq!(body["to"], "cancelling");
    assert_eq!(body["expected_revision"], 3);
}

/// Failures keep T10 §4.4's exit codes: refused is 4, no daemon is 3. A
/// token file means nothing to the socket and is refused before anything
/// is sent.
#[test]
fn socket_failures_keep_their_exit_codes() {
    let refusing = serve(Daemon::default());
    let output = andromeda(&refusing.path, &["task", "list"]);
    assert_eq!(output.status.code(), Some(4), "{}", text(&output.stderr));
    assert_eq!(output.stdout, b"");

    let dir = tempfile::TempDir::new().unwrap();
    let output = andromeda(&dir.path().join("absent.sock"), &["task", "list"]);
    assert_eq!(output.status.code(), Some(3), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("absent.sock"),
        "the message names the socket: {}",
        text(&output.stderr)
    );

    let server = serve(Daemon {
        tasks: Some(json!([])),
        ..Daemon::default()
    });
    let output = andromeda(
        &server.path,
        &["--auth-token-file", "/run/token", "task", "list"],
    );
    // A usage error (T10 §4.4), as clap's are.
    assert_eq!(output.status.code(), Some(2));
    assert!(
        text(&output.stderr).contains("only applies to --connect"),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(server.requests(), Vec::<String>::new());
}
