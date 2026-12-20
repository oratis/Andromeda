//! `andromeda session list|show|close` (T10 §4.6.6, T03 §4.7) against a
//! scripted andromedad on a real UNIX socket.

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
/// A session whose answer says less, and that was closed already.
const TERSE: &str = "7c3e0000-0000-4000-8000-00000000000e";
const CORRUPT: &str = "7c3e0000-0000-4000-8000-00000000000c";

/// T03 §4.8's `FullView`.
fn session(id: &str) -> Value {
    let mut session = json!({"id": id, "state": "open", "created_by": "harness",
        "origin": {"origin": "interactive"}, "mode": "auto", "client_ref": "lisa:sess_\u{1b}[2J",
        "parent": null, "children": ["9d210000-0000-4000-8000-000000000000"], "predecessor": null,
        "successor": null, "created_at": "2026-12-03T15:04:05Z", "expires_at": "2026-12-04T03:04:05Z",
        "closed": null, "envelope_current": false,
        "taint": {"sources": [{"kind": "web", "reference": "https://example.com"}], "dropped": 2},
        "usage": {"uses": 3, "requests": 12, "tokens_in": 0, "tokens_out": 0, "cost_usd_micros": 0,
            "wall_seconds": 61, "cpu_seconds": 4, "egress_bytes": 0},
        "budget": {"uses": 20000, "requests": 5000, "tokens_in": null, "tokens_out": null,
            "cost_usd_micros": 2_000_000, "wall_seconds": null, "cpu_seconds": null, "egress_bytes": null},
        "calls_total": 14, "recent_calls": [{"call": "7979a783-3202-4c37-81e0-5504bb5f6049",
            "at": "2026-12-03T15:21:07Z", "tool": "bash", "effect": "ask", "risk": "high",
            "approval": "ap_01J", "audit_seq": 9, "outcome": "succeeded"}]});
    match id {
        TERSE => {
            let object = session.as_object_mut().unwrap();
            for key in ["taint", "usage", "envelope_current", "children"] {
                object.remove(key);
            }
            object["budget"]
                .as_object_mut()
                .unwrap()
                .remove("tokens_in");
        }
        CORRUPT => session = json!({"id": id, "state": "corrupt"}),
        _ => {}
    }
    session
}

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
                let id = uri.path().rsplit('/').next().unwrap_or_default().to_owned();
                if id == "unwrapped" {
                    return v2(&session(ID));
                }
                v2(&json!({"session": session(&id)}))
            }),
        )
        .route(
            "/v2/sessions/{id}/close",
            post(|State(log): State<Log>, method: Method, uri: Uri, body: Bytes| async move {
                log.lock().unwrap().push((format!("{method} {uri}"), serde_json::from_slice(&body).ok()));
                // T03's `CloseAck`; `audit_seq` is null for a second close.
                let again = uri.path().contains(TERSE);
                v2(&json!({"session": ID, "closed_at": "2026-12-03T16:00:00Z", "closed_by": "operator",
                    "reason": "operator", "cascade": if again { json!([]) } else { json!(["9d21"]) },
                    "audit_seq": if again { Value::Null } else { json!(48260) }}))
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

/// An andromedad whose `GET /v2/sessions` answers `body`.
fn serve_list(body: Value) -> Server {
    let log: Log = Arc::default();
    let app = Router::new()
        .route(
            "/v2/sessions",
            get(
                move |State(log): State<Log>, method: Method, uri: Uri| async move {
                    log.lock().unwrap().push((format!("{method} {uri}"), None));
                    v2(&body)
                },
            ),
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

/// Everything T03 §4.8 gives: lineage, the envelope, taint with the
/// sources dropped past the cap, all eight budget dimensions (a `null`
/// budget unlimited), the calls with risk and approval. `--json` is the
/// daemon's bytes.
#[test]
fn show_gives_taint_use_and_calls() {
    let server = serve();
    let output = andromeda(&server.path, &["session", "show", ID, "--calls", "5"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        format!(
            "Session {ID} · open · created by harness · origin interactive · mode auto\n\
             created 2026-12-03T15:04:05Z · expires 2026-12-04T03:04:05Z · client reference lisa:sess_\\x1b[2J\n\
             parent none · children 9d210000-0000-4000-8000-000000000000 · continues none · continued by none\n\
             envelope: stale (the generation or the posture changed since it was made)\n\
             taint: web https://example.com (and 2 more, not kept)\n\
             use/budget: uses 3/20000 · requests 12/5000 · tokens_in 0/∞ · tokens_out 0/∞ · cost_usd_micros 0/2000000 · \
             wall_seconds 61/∞ · cpu_seconds 4/∞ · egress_bytes 0/∞\n\
             last 1 of 14 calls:\n  2026-12-03T15:21:07Z  7979a783  bash  ask → succeeded · risk high · approval ap_01J\n"
        )
    );
    assert_eq!(
        server.log.lock().unwrap()[0].0,
        format!("GET /v2/sessions/{ID}?calls=5")
    );

    let output = andromeda(&server.path, &["--json", "session", "show", ID]);
    let mut daemon = serde_json::to_vec(&json!({"session": session(ID)})).unwrap();
    daemon.push(b'\n');
    assert_eq!(output.stdout, daemon);
}

/// ADR 0007: what the answer does not give is `?`, never clean, zero or
/// unlimited; a corrupt session shows its first line; an answer without
/// `session` cannot be read.
#[test]
fn what_the_answer_does_not_say_is_unknown() {
    let server = serve();
    let output = andromeda(&server.path, &["session", "show", TERSE]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    for expected in [
        "parent none · children ? · continues none · continued by none\n",
        "envelope: current?\n",
        "taint: ? (dropped: ?)\n",
        "use/budget: uses ?/20000 · requests ?/5000 · tokens_in ?/? · tokens_out ?/∞",
    ] {
        assert!(stdout.contains(expected), "{expected}\n{stdout}");
    }

    let output = andromeda(&server.path, &["session", "show", CORRUPT]);
    assert_eq!(
        text(&output.stdout),
        format!("Session {CORRUPT} · corrupt\n")
    );

    let output = andromeda(&server.path, &["session", "show", "unwrapped"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("it has no `session` object"));
}

#[test]
fn close_sends_the_message_and_counts_the_cascade() {
    let server = serve();
    let output = andromeda(&server.path, &["session", "close", ID, "--message", "done"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        format!("Session {ID} is closed, with 1 subagent session.\n")
    );
    assert_eq!(
        server.log.lock().unwrap()[0].1,
        Some(json!({"message": "done"}))
    );
    let long = "x".repeat(201);
    let output = andromeda(&server.path, &["session", "close", ID, "--message", &long]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(server.log.lock().unwrap().len(), 1);

    // Closed already: the first close, when, by whom and why.
    let output = andromeda(&server.path, &["session", "close", TERSE]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        format!(
            "Session {TERSE} was closed already, at 2026-12-03T16:00:00Z by operator (operator).\n"
        )
    );
}

/// `session list` (G-F2; T03 §10 item 4): `GET /v2/sessions` with no
/// query, one line per open session in the order given (oldest first):
/// the whole ID (what `show` and `close` take), origin (a channel's with its
/// name), mode, taint, parent (`—` for none), the envelope's generation,
/// created and expires. A field the answer leaves out is `?`, never clean
/// or none (ADR 0007); every cell is escaped. No session open says so; an
/// answer without the list fails (1). `--json` is the daemon's bytes.
#[test]
fn list_shows_the_open_sessions_oldest_first() {
    let parent = "7c3e0000-0000-4000-8000-0000000000aa";
    let child = "7c3e0000-0000-4000-8000-0000000000bb";
    let listed = json!({"sessions": [
        {"id": parent, "origin": {"origin": "interactive"}, "created_at": "2026-12-14T09:00:00Z",
         "mode": "ask_mutating", "tainted": false, "parent": null, "generation": 3,
         "expires_at": "2026-12-14T21:00:00Z"},
        {"id": child, "origin": {"origin": "subagent", "parent": parent}, "created_at": "2026-12-14T09:05:00Z",
         "mode": "auto", "tainted": true, "parent": parent, "generation": 3,
         "expires_at": "2026-12-14T21:00:00Z"},
        {"id": ID, "origin": {"origin": "channel", "name": "slack\u{1b}[2J"},
         "created_at": "2026-12-14T09:10:00Z", "mode": "read_only", "generation": 4}
    ]});
    let server = serve_list(listed.clone());
    let output = andromeda(&server.path, &["session", "list"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        server
            .log
            .lock()
            .unwrap()
            .first()
            .map(|(line, _)| line.clone()),
        Some("GET /v2/sessions".to_owned())
    );
    let stdout = text(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 4, "{stdout}");
    let words = |line: &str| {
        line.split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        words(lines[0]),
        [
            "SESSION",
            "ORIGIN",
            "MODE",
            "TAINT",
            "PARENT",
            "GENERATION",
            "CREATED",
            "EXPIRES"
        ]
    );
    assert_eq!(
        words(lines[1]),
        [
            parent,
            "interactive",
            "ask_mutating",
            "clean",
            "—",
            "3",
            "2026-12-14T09:00:00Z",
            "2026-12-14T21:00:00Z"
        ]
    );
    assert_eq!(
        words(lines[2]),
        [
            child,
            "subagent",
            "auto",
            "tainted",
            parent,
            "3",
            "2026-12-14T09:05:00Z",
            "2026-12-14T21:00:00Z"
        ]
    );
    // Taint, parent and expiry left out: not said, so `?`; the channel's
    // name escaped.
    let third = words(lines[3]);
    assert_eq!(third[0], ID);
    assert!(third[1].starts_with("channel:slack"), "{stdout}");
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    assert_eq!(
        (third[3].as_str(), third[4].as_str()),
        ("?", "?"),
        "{stdout}"
    );
    assert_eq!(third.last().map(String::as_str), Some("?"), "{stdout}");

    let output = andromeda(&server.path, &["--json", "session", "list"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        listed
    );

    let output = andromeda(&server.path, &["--lang", "zh", "session", "list"]);
    assert!(
        text(&output.stdout).starts_with("会话"),
        "{}",
        text(&output.stdout)
    );
    assert!(text(&output.stdout).contains("有污点"));
}

/// `session list` with no session open says so; an answer without the
/// `sessions` array fails (1), never read as none open.
#[test]
fn list_says_when_none_is_open_or_the_answer_has_no_list() {
    let none = serve_list(json!({"sessions": []}));
    let output = andromeda(&none.path, &["session", "list"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(&output.stdout), "No session is open.\n");

    let unreadable = serve_list(json!({"open": []}));
    let output = andromeda(&unreadable.path, &["session", "list"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("no `sessions` list"),
        "{}",
        text(&output.stderr)
    );
}
