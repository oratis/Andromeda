//! `andromeda gen …` (T10 §4.6.4, T08 §4.10–§4.11) against a scripted
//! andromedad on a real UNIX socket.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as UrlPath, State};
use axum::http::{Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

type Log = Arc<Mutex<Vec<(String, Option<Value>)>>>;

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

fn record(log: &Log, method: &Method, uri: &Uri, body: &Bytes) {
    let body = serde_json::from_slice(body).ok();
    log.lock().unwrap().push((format!("{method} {uri}"), body));
}

fn meta(n: u64, parent: Option<u64>, source: &Value, title: &str) -> Value {
    json!({"generation": n, "parent": parent, "created_at": "2026-12-03T15:20:00Z",
        "source": source, "proposer": "harness", "session": null, "tainted": n == 17,
        "classification": null, "title": title,
        "verify": {"ok": true, "checks": [{"name": "lisa.health", "ok": true, "ms": 212}]},
        "factory_conflicts": [], "marked_good_at": null})
}

fn generations() -> Value {
    json!({"current": 17, "good": 15, "pinned": [16], "generations": [
        meta(17, Some(16), &json!({"type": "change", "change": "5d21aa07-0000-4000-8000-000000000000"}), "新增 repo_digest 工具"),
        meta(16, Some(15), &json!({"type": "change", "change": "91c04e2b-0000-4000-8000-000000000000"}), "x"),
        meta(15, Some(14), &json!({"type": "rollback", "to": 12}), ""),
        meta(1, None, &json!({"type": "factory"}), "factory"),
    ]})
}

fn files() -> Value {
    json!({"files": [
        {"domain": "andromeda", "path": "tools/repo_digest/tool.toml", "op": "delete", "is_text": true,
         "diff": "--- a/tools/repo_digest/tool.toml\n+++ /dev/null\n@@ -1 +0,0 @@\n-name = \"repo\u{1b}[2J\"\n"},
        {"domain": "andromeda", "path": "tools/repo_digest/repo-digest", "op": "delete", "is_text": false,
         "size": 20480, "sha256": "9f2c41d7a0e35b1c6d02f4a98e7730c5521fbd09a6c4e83d17f0b2a45c9db7e1"},
    ]})
}

struct Server {
    path: PathBuf,
    log: Log,
    _dir: tempfile::TempDir,
    _runtime: tokio::runtime::Runtime,
}

impl Server {
    fn requests(&self) -> Vec<String> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .map(|(line, _)| line.clone())
            .collect()
    }

    fn body(&self, request: &str) -> Option<Value> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .find(|(line, _)| line == request)
            .and_then(|(_, body)| body.clone())
    }
}

fn serve() -> Server {
    let log: Log = Arc::default();
    let app = Router::new()
        .route(
            "/v2/generations",
            get(|State(log): State<Log>, method: Method, uri: Uri, body: Bytes| async move {
                record(&log, &method, &uri, &body);
                v2(StatusCode::OK, &generations())
            }),
        )
        .route(
            "/v2/generations/{n}",
            get(|State(log): State<Log>, UrlPath(n): UrlPath<u64>, method: Method, uri: Uri, body: Bytes| async move {
                record(&log, &method, &uri, &body);
                if n == 99 {
                    return v2(StatusCode::NOT_FOUND, &json!({"error": "not_found", "message": "no such generation"}));
                }
                let mut meta = meta(n, (n > 1).then(|| n - 1), &json!({"type": "change", "change": "5d21aa07-0000-4000-8000-000000000000"}),
                    "bad \u{1b}]0;title\u{7} title");
                meta["verify"]["checks"].as_array_mut().unwrap().push(json!({"name": "reload.policy", "ok": false, "ms": null}));
                v2(StatusCode::OK, &json!({"meta": meta, "entries": [
                    {"domain": "andromeda", "path": "tools/repo_digest/tool.toml", "mode": "0644",
                     "sha256": "9f2c41d7a0e35b1c6d02f4a98e7730c5521fbd09a6c4e83d17f0b2a45c9db7e1"}]}))
            }),
        )
        .route(
            "/v2/generations/{a}/diff/{b}",
            get(|State(log): State<Log>, UrlPath((a, b)): UrlPath<(u64, u64)>, method: Method, uri: Uri, body: Bytes| async move {
                record(&log, &method, &uri, &body);
                if a == b {
                    return v2(StatusCode::OK, &json!({"files": []}));
                }
                v2(StatusCode::OK, &files())
            }),
        )
        .route(
            "/v2/generations/rollback",
            post(|State(log): State<Log>, method: Method, uri: Uri, body: Bytes| async move {
                record(&log, &method, &uri, &body);
                let mut made = meta(18, Some(17), &json!({"type": "rollback", "to": 15}), "");
                made["verify"]["ok"] = json!(true);
                v2(StatusCode::OK, &made)
            }),
        )
        .route(
            "/v2/generations/{n}/{action}",
            post(|State(log): State<Log>, method: Method, uri: Uri, body: Bytes| async move {
                record(&log, &method, &uri, &body);
                v2(StatusCode::OK, &json!({"current": 17, "good": 17, "pinned": [9]}))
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

/// T10 §4.6.4's list: the current one starred, the source, the check, the
/// marks (pending review, pinned, good).
#[test]
fn list_shows_sources_and_marks() {
    let server = serve();
    let output = andromeda(&server.path, &["gen", "list", "--limit", "4"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines[0].contains("GEN") && lines[0].contains("MARKS"),
        "{stdout}"
    );
    assert!(
        lines[1].starts_with('*') && lines[1].contains("17"),
        "{stdout}"
    );
    assert!(lines[1].contains("change 5d21aa07 (harness)"), "{stdout}");
    assert!(
        lines[1].contains("passed") && lines[1].ends_with("pending review"),
        "{stdout}"
    );
    assert!(lines[2].ends_with("pinned"), "{stdout}");
    assert!(
        lines[3].contains("rollback → 12") && lines[3].ends_with("good"),
        "{stdout}"
    );
    assert!(lines[4].contains("factory"), "{stdout}");
    assert_eq!(server.requests(), ["GET /v2/generations?limit=4"]);

    let output = andromeda(&server.path, &["--json", "gen", "list"]);
    let raw: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(raw, generations());
}

/// `show`: the meta, every check (a failed one too) and the entries; the
/// title's escape sequences are shown, not run.
#[test]
fn show_gives_checks_and_entries() {
    let server = serve();
    let output = andromeda(&server.path, &["gen", "show", "17"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.starts_with("Generation 17: bad \\x1b]0;title\\x07 title\n"),
        "{stdout}"
    );
    assert!(!stdout.contains('\u{1b}'));
    assert!(stdout.contains("parent 16 · created 2026-12-03 15:20 UTC · source change 5d21aa07 (harness) · pending review"), "{stdout}");
    assert!(
        stdout.contains("  ✔ lisa.health (212 ms)\n  ✘ reload.policy\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("andromeda   tools/repo_digest/tool.toml   0644   9f2c41d7a0e3"),
        "{stdout}"
    );

    let missing = andromeda(&server.path, &["gen", "show", "99"]);
    assert_eq!(missing.status.code(), Some(7));
}

/// `diff`: a header per file, the text diff line by line (sanitized), the
/// binary as size and digest; the same content says so.
#[test]
fn diff_shows_files_safely() {
    let server = serve();
    let output = andromeda(&server.path, &["gen", "diff", "17", "15"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.starts_with("=== andromeda/tools/repo_digest/tool.toml (delete)\n--- a/tools"),
        "{stdout}"
    );
    assert!(stdout.contains("-name = \"repo\\x1b[2J\"\n"), "{stdout}");
    assert!(!stdout.contains('\u{1b}'));
    assert!(
        stdout.contains("binary, 20480 bytes, sha256 9f2c41d7a0e3…"),
        "{stdout}"
    );

    let same = andromeda(&server.path, &["gen", "diff", "15", "15"]);
    assert_eq!(same.status.code(), Some(0));
    assert_eq!(same.stdout, b"");
    assert!(text(&same.stderr).contains("have the same content"));
}

/// T08 §4.10: a rollback says what it does and needs a yes; without a
/// terminal and without `--yes` nothing is sent. `--last-good` is the good
/// pointer, `--previous` the current one's parent; the current one itself
/// is refused.
#[test]
fn rollback_asks_first_and_sends_the_target() {
    let server = serve();
    let output = andromeda(&server.path, &["gen", "rollback", "--last-good"]);
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains(
            "This makes generation 18 with the content of generation 15: 2 files change."
        ),
        "{stderr}"
    );
    assert!(stderr.contains("pass --yes"), "{stderr}");
    assert!(
        !server
            .requests()
            .iter()
            .any(|line| line.starts_with("POST"))
    );

    let output = andromeda(&server.path, &["--yes", "gen", "rollback", "--last-good"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "Generation 18 is active, with the content of generation 15. Verification passed.\n"
    );
    assert_eq!(
        server.body("POST /v2/generations/rollback"),
        Some(json!({"to": 15}))
    );

    let previous = serve();
    let output = andromeda(&previous.path, &["--yes", "gen", "rollback", "--previous"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        previous.body("POST /v2/generations/rollback"),
        Some(json!({"to": 16}))
    );

    let current = andromeda(&server.path, &["--yes", "gen", "rollback", "17"]);
    assert_eq!(current.status.code(), Some(2));
    assert!(text(&current.stderr).contains("is the current one"));
}

/// `pin`, `unpin`, `mark-good` (the current one when no number is given).
#[test]
fn pin_unpin_and_mark_good() {
    let server = serve();
    for (args, request, said) in [
        (
            vec!["gen", "pin", "9"],
            "POST /v2/generations/9/pin",
            "Generation 9 is pinned.\n",
        ),
        (
            vec!["gen", "unpin", "9"],
            "POST /v2/generations/9/unpin",
            "Generation 9 is no longer pinned.\n",
        ),
        (
            vec!["gen", "mark-good"],
            "POST /v2/generations/17/mark-good",
            "Generation 17 is marked good.\n",
        ),
    ] {
        let output = andromeda(&server.path, &args);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{args:?}: {}",
            text(&output.stderr)
        );
        assert_eq!(text(&output.stdout), said);
        assert!(
            server.requests().contains(&request.to_owned()),
            "{:?}",
            server.requests()
        );
    }
}
