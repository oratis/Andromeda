//! `andromeda change …` (T10 §4.6.4, T08 §4.5–§4.11) against a scripted
//! andromedad on a real UNIX socket.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::http::{Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

type Log = Arc<Mutex<Vec<(String, Option<Value>)>>>;

const DIGEST: &str = "0ca8cf69b131cb3fca8d8bd9b7a5aaa48da969e6ee5e752db2262e17c28bd27e";
const SKILL: &str = "# A skill\n";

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

fn sha(bytes: &[u8]) -> String {
    andromeda_core::encoding::hex::encode(&Sha256::digest(bytes))
}

/// The stored record's shape (T08-7): the proposal nested.
fn record() -> Value {
    json!({"id": "5d21aa07-0000-4000-8000-000000000000", "state": "awaiting_approval", "tainted": true,
        "created_at": "2026-12-03T15:00:00Z",
        "proposal": {"base_generation": 17, "title": "add \u{1b}[31mrepo_digest", "proposer": "harness",
            "digest": DIGEST, "classification": {"ring": "ring2", "kinds": ["tool"], "executable": true,
                "adds_egress": ["api.github.com"]},
            "operations": [{"op": "put", "domain": "andromeda", "path": "tools/x/tool.toml", "mode": "0644",
                "sha256": "326d", "size": 37}]},
        "validation": {"findings": [{"severity": "warning", "code": "secret_missing",
            "path": "tools/x/tool.toml", "message": "github_token is not stored"}]},
        "decision": {"effect": "ask", "reasons": [{"code": "executable_content",
            "message": "the change has executable content"}]}})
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
    let logged = |answer: fn(&str) -> Value| {
        move |axum::extract::State(log): axum::extract::State<Log>,
              method: Method,
              uri: Uri,
              body: Bytes| async move {
            log.lock().unwrap().push((
                format!("{method} {uri}"),
                serde_json::from_slice(&body).ok(),
            ));
            v2(StatusCode::OK, &answer(uri.path()))
        }
    };
    let app = Router::new()
        .route(
            "/v2/changes",
            get(logged(|_| json!({"changes": [record()]})))
                .post(logged(|_| json!({"change": {"id": "9e0c0000-0000-4000-8000-000000000000",
                    "state": "approved", "base_generation": 17, "digest": DIGEST,
                    "decision": {"effect": "allow", "reasons": []}}}))),
        )
        .route("/v2/changes/{id}", get(logged(|_| json!({"change": record()}))))
        .route(
            "/v2/changes/{id}/preview",
            post(logged(|_| json!({"files": [{"domain": "andromeda", "path": "tools/x/tool.toml",
                "op": "put", "is_text": true, "diff": "+name = \"x\"\n"}],
                "effects": {"restarts": ["lisa"], "new_egress": [], "new_secret_refs": [],
                    "packages": {"install": [], "remove": []}},
                "requires_confirmation": true,
                "why": [{"code": "executable_content", "message": "executable"}]}))),
        )
        .route("/v2/changes/{id}/withdraw", post(logged(|_| json!({}))))
        .route(
            "/v2/changes/{id}/apply",
            post(logged(|_| json!({"change": {"state": "applied", "result": {"generation": 18}}}))),
        )
        .route(
            "/v2/generations",
            get(logged(|_| json!({"current": 17, "good": 15, "pinned": [], "generations": []}))),
        )
        .route(
            "/v2/generations/{n}",
            get(logged(|_| json!({"meta": {"generation": 17}, "entries": [
                {"domain": "lisa", "path": "skills/s/SKILL.md", "mode": "0644", "sha256": sha(SKILL.as_bytes())},
                {"domain": "andromeda", "path": "policy/old.toml", "mode": "0644", "sha256": "aa"},
            ]}))),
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
fn list_and_show_read_the_stored_record() {
    let server = serve();
    let output = andromeda(
        &server.path,
        &["change", "list", "--state", "awaiting_approval"],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout
            .lines()
            .nth(1)
            .unwrap()
            .starts_with("5d21aa07   awaiting_approval   17     harness"),
        "{stdout}"
    );
    assert!(
        server
            .requests()
            .contains(&"GET /v2/changes?state=awaiting_approval".to_owned())
    );

    let output = andromeda(
        &server.path,
        &[
            "change",
            "show",
            "5d21aa07-0000-4000-8000-000000000000",
            "--diff",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(stdout.starts_with("Change 5d21aa07-0000-4000-8000-000000000000 · awaiting_approval · add \\x1b[31mrepo_digest\n"), "{stdout}");
    assert!(!stdout.contains('\u{1b}'));
    for expected in [
        "on generation 17 · proposed by harness · from a tainted session",
        "ring2 · tool · executable content · new egress: api.github.com",
        "  warning secret_missing tools/x/tool.toml: github_token is not stored",
        "policy: ask (executable_content: the change has executable content)",
        "  put andromeda/tools/x/tool.toml 0644",
        &format!("digest {DIGEST}"),
        "=== andromeda/tools/x/tool.toml (put)",
        "+name = \"x\"",
    ] {
        assert!(stdout.contains(expected), "{expected}\n{stdout}");
    }
}

/// T10 §4.6.4: `apply` sends back the digest `show` gave.
#[test]
fn apply_sends_the_digest_shown() {
    let server = serve();
    let output = andromeda(
        &server.path,
        &["change", "apply", "5d21aa07-0000-4000-8000-000000000000"],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "Change 5d21aa07-0000-4000-8000-000000000000 is applied as generation 18.\n"
    );
    assert_eq!(
        server.body("POST /v2/changes/5d21aa07-0000-4000-8000-000000000000/apply"),
        Some(json!({"expected_digest": DIGEST}))
    );

    let output = andromeda(&server.path, &["change", "preview", "5d21aa07"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(text(&output.stdout).contains("Effects: restarts lisa · new egress none"));
    assert!(text(&output.stdout).contains(
        "A person must approve it before it can be applied: executable_content: executable"
    ));
    let output = andromeda(&server.path, &["change", "withdraw", "5d21aa07"]);
    assert_eq!(text(&output.stdout), "Change 5d21aa07 is withdrawn.\n");
}

/// `propose --from`: new and different files are puts (0755 when
/// executable), an unchanged one is not sent, an entry missing from a
/// domain given is a delete; the base is the current generation.
#[test]
fn propose_sends_the_difference() {
    let server = serve();
    let dir = tempfile::TempDir::new().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("andromeda/tools/x")).unwrap();
    std::fs::create_dir_all(root.join("lisa/skills/s")).unwrap();
    std::fs::write(root.join("andromeda/tools/x/tool.toml"), "name = \"x\"\n").unwrap();
    std::fs::write(root.join("andromeda/tools/x/run"), "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(
        root.join("andromeda/tools/x/run"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::write(root.join("lisa/skills/s/SKILL.md"), SKILL).unwrap();
    let output = andromeda(
        &server.path,
        &[
            "change",
            "propose",
            "--from",
            root.to_str().unwrap(),
            "--title",
            "add tool x",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).starts_with("Change 9e0c0000-0000-4000-8000-000000000000 · approved")
    );
    let body = server.body("POST /v2/changes").unwrap();
    assert_eq!(body["base_generation"], 17);
    assert_eq!(body["title"], "add tool x");
    let mut operations: Vec<Value> = body["operations"].as_array().unwrap().clone();
    operations.sort_by_key(|op| op["path"].as_str().unwrap().to_owned());
    assert_eq!(
        operations,
        [
            json!({"op": "delete", "domain": "andromeda", "path": "policy/old.toml"}),
            json!({"op": "put", "domain": "andromeda", "path": "tools/x/run", "mode": "0755",
                "content_b64": "IyEvYmluL3NoCg=="}),
            json!({"op": "put", "domain": "andromeda", "path": "tools/x/tool.toml", "mode": "0644",
                "content_b64": "bmFtZSA9ICJ4Igo="}),
        ]
    );
}

/// Refused before anything is posted: a symlink, no domain directory,
/// nothing different, a title out of range.
#[test]
fn propose_refuses_what_it_cannot_send() {
    let server = serve();
    let dir = tempfile::TempDir::new().unwrap();
    let root = dir.path();
    let from = root.to_str().unwrap();
    let output = andromeda(
        &server.path,
        &["change", "propose", "--from", from, "--title", "x"],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("neither andromeda/ nor lisa/"));

    std::fs::create_dir_all(root.join("lisa/skills/s")).unwrap();
    std::fs::write(root.join("lisa/skills/s/SKILL.md"), SKILL).unwrap();
    let output = andromeda(
        &server.path,
        &["change", "propose", "--from", from, "--title", "x"],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("nothing to propose"));

    std::os::unix::fs::symlink("/etc/passwd", root.join("lisa/skills/s/link")).unwrap();
    let output = andromeda(
        &server.path,
        &["change", "propose", "--from", from, "--title", "x"],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output.stderr).contains("is not a regular file"));

    let long = "t".repeat(121);
    let output = andromeda(
        &server.path,
        &["change", "propose", "--from", from, "--title", &long],
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(
        !server
            .requests()
            .iter()
            .any(|line| line == "POST /v2/changes")
    );
}
