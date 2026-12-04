//! The global output and exit-code rules (T10 §4.3, §4.4), run against the
//! real binary and a real HTTP server on a real UNIX socket.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use serde_json::{Value, json};

struct Server {
    path: PathBuf,
    _dir: tempfile::TempDir,
    _runtime: tokio::runtime::Runtime,
}

fn v2(status: StatusCode, body: Value) -> axum::response::Response {
    (
        status,
        [(
            header::HeaderName::from_static("x-andromeda-api-version"),
            "2",
        )],
        axum::Json(body),
    )
        .into_response()
}

fn serve(router: Router) -> Server {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("andromedad.sock");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime.block_on(async { tokio::net::UnixListener::bind(&path).unwrap() });
    runtime.spawn(async move { axum::serve(listener, router).await.unwrap() });
    Server {
        path,
        _dir: dir,
        _runtime: runtime,
    }
}

fn andromeda(socket: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .arg("--socket")
        .arg(socket)
        .args(args)
        .env_remove("ANDROMEDA_SOCKET")
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn whoami_prints_one_data_line_or_the_raw_body() {
    let server = serve(Router::new().route(
        "/v2/whoami",
        get(|| async {
            v2(
                StatusCode::OK,
                json!({"principal":"operator","uid":1001,"listener":"control"}),
            )
        }),
    ));
    let output = andromeda(&server.path, &["whoami"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        text(&output.stdout),
        "operator (uid 1001, listener control)\n"
    );
    assert_eq!(text(&output.stderr), "");

    let output = andromeda(&server.path, &["--json", "whoami"]);
    assert_eq!(output.status.code(), Some(0));
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        body,
        json!({"principal":"operator","uid":1001,"listener":"control"})
    );
}

#[test]
fn an_unreachable_daemon_exits_3_with_guidance() {
    let dir = tempfile::TempDir::new().unwrap();
    let missing = dir.path().join("absent.sock");
    let output = andromeda(&missing, &["whoami"]);
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(output.stdout.len(), 0, "stdout carries data only");
    let stderr = text(&output.stderr);
    assert!(
        stderr.starts_with("error: cannot find the control interface"),
        "{stderr}"
    );
    assert!(stderr.contains("andromeda doctor"), "{stderr}");

    let output = andromeda(&missing, &["--json", "whoami"]);
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(output.stdout.len(), 0);
    let stderr = text(&output.stderr);
    let last: Value = serde_json::from_str(stderr.lines().last().unwrap()).unwrap();
    assert_eq!(last["exit_code"], 3);
    assert_eq!(last["error"], "cli_error");
    assert!(
        last["message"]
            .as_str()
            .unwrap()
            .contains("control interface")
    );
}

#[test]
fn a_forbidden_command_is_explained_by_the_identity_and_exits_4() {
    let server = serve(Router::new().route(
        "/v2/whoami",
        get(|| async {
            v2(
                StatusCode::FORBIDDEN,
                json!({"error":"forbidden","message":"operators only"}),
            )
        }),
    ));
    // whoami itself refused: the explanation's whoami lookup fails too, so
    // the plain error is kept, still with exit 4.
    let output = andromeda(&server.path, &["--json", "whoami"]);
    assert_eq!(output.status.code(), Some(4));
    let last: Value = serde_json::from_str(text(&output.stderr).lines().last().unwrap()).unwrap();
    assert_eq!(last["error"], "forbidden");
    assert_eq!(last["exit_code"], 4);
}

#[test]
fn a_wrong_api_version_exits_1() {
    let server = serve(Router::new().route(
        "/v2/whoami",
        get(|| async { axum::Json(json!({"principal":"operator"})) }),
    ));
    let output = andromeda(&server.path, &["whoami"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output.stderr).contains("do not match"));
}

#[test]
fn version_works_with_and_without_a_daemon() {
    let dir = tempfile::TempDir::new().unwrap();
    let output = andromeda(&dir.path().join("absent.sock"), &["--json", "version"]);
    assert_eq!(output.status.code(), Some(0));
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["cli_version"], env!("CARGO_PKG_VERSION"));
    assert!(body["target"].as_str().unwrap().contains('-'));
    assert_eq!(body["daemon_version"], Value::Null);

    let server = serve(Router::new().route(
        "/v2/health",
        get(|| async { v2(StatusCode::OK, json!({"status":"ok","version":"0.2.0"})) }),
    ));
    let output = andromeda(&server.path, &["version"]);
    assert_eq!(output.status.code(), Some(0));
    let stdout = text(&output.stdout);
    assert!(
        stdout.starts_with(&format!("andromeda {}", env!("CARGO_PKG_VERSION"))),
        "{stdout}"
    );
    assert!(stdout.ends_with("andromedad 0.2.0\n"), "{stdout}");
}

#[test]
fn usage_errors_exit_2() {
    let output = Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .arg("whoami")
        .arg("--no-such-flag")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
}
