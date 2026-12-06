//! `andromeda session show|close` (T10 §4.6.6, T03 §4.7) against a scripted
//! andromedad on a real UNIX socket.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

type Log = Arc<Mutex<Vec<(String, Option<Value>)>>>;

const ID: &str = "7c3e0000-0000-4000-8000-000000000000";

fn v2(body: &Value) -> Response {
    (
        StatusCode::OK,
        [(
            header::HeaderName::from_static("x-andromeda-api-version"),
            "2",
        )],
        axum::Json(body.clone()),
    )
        .into_response()
}

struct Server {
    path: PathBuf,
    log: Log,
    _dir: tempfile::TempDir,
    _runtime: tokio::runtime::Runtime,
}

fn serve() -> Server {
    let log: Log = Arc::default();
    let app = Router::new()
        .route(
            "/v2/sessions/{id}",
            get(|State(log): State<Log>, method: Method, uri: Uri| async move {
                log.lock().unwrap().push((format!("{method} {uri}"), None));
                v2(&json!({"session": {"id": ID, "state": "open", "created_by": "harness",
                    "origin": {"origin": "interactive"}, "mode": "auto", "client_ref": "lisa:sess_\u{1b}[2J",
                    "created_at": "2026-12-03T15:04:05Z", "expires_at": "2026-12-04T03:04:05Z", "closed": null,
                    "taint": {"sources": [{"kind": "web", "reference": "https://example.com"}], "dropped": 0},
                    "usage": {"uses": 3, "requests": 12}, "budget": {"uses": 20000, "requests": 5000},
                    "calls_total": 14, "recent_calls": [{"call": "7979a783-3202-4c37-81e0-5504bb5f6049",
                        "at": "2026-12-03T15:21:07Z", "tool": "bash", "effect": "allow", "outcome": "succeeded"}]}}))
            }),
        )
        .route(
            "/v2/sessions/{id}/close",
            post(|State(log): State<Log>, method: Method, uri: Uri, body: Bytes| async move {
                log.lock().unwrap().push((format!("{method} {uri}"), serde_json::from_slice(&body).ok()));
                v2(&json!({"session": ID, "state": "closed", "cascade": ["9d21"], "audit_seq": 48260}))
            }),
        )
        .with_state(Arc::clone(&log));
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("andromedad.sock");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime.block_on(async { tokio::net::UnixListener::bind(&path).unwrap() });
    runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        path,
        log,
        _dir: dir,
        _runtime: runtime,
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

#[test]
fn show_gives_taint_use_and_calls() {
    let server = serve();
    let output = andromeda(&server.path, &["session", "show", ID, "--calls", "5"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        format!(
            "Session {ID} · open · created by harness · origin interactive · mode auto\n\
             created 2026-12-03T15:04:05Z · expires 2026-12-04T03:04:05Z · lisa:sess_\\x1b[2J\n\
             taint: web https://example.com\n\
             use/budget: uses 3/20000 · requests 12/5000 · tokens_in 0/— · tokens_out 0/— · wall_seconds 0/— · egress_bytes 0/—\n\
             last 1 of 14 calls:\n  2026-12-03T15:21:07Z  7979a783  bash  allow → succeeded\n"
        )
    );
    assert_eq!(
        server.log.lock().unwrap()[0].0,
        format!("GET /v2/sessions/{ID}?calls=5")
    );
}

#[test]
fn close_sends_the_message_and_counts_the_cascade() {
    let server = serve();
    let output = andromeda(&server.path, &["session", "close", ID, "--message", "done"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        format!("Session {ID} is closed, with 1 subagent sessions.\n")
    );
    assert_eq!(
        server.log.lock().unwrap()[0].1,
        Some(json!({"message": "done"}))
    );
    let long = "x".repeat(201);
    let output = andromeda(&server.path, &["session", "close", ID, "--message", &long]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(server.log.lock().unwrap().len(), 1);
}
