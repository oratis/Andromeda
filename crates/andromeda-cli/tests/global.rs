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
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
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

fn raw_v2(status: StatusCode, body: &'static str) -> axum::response::Response {
    (
        status,
        [
            (
                header::HeaderName::from_static("x-andromeda-api-version"),
                "2",
            ),
            (header::CONTENT_TYPE, "application/json"),
        ],
        body,
    )
        .into_response()
}

fn andromeda_env(args: &[&str], socket_env: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_andromeda"));
    command
        .args(args)
        .env_remove("ANDROMEDA_SOCKET")
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG");
    if let Some(socket) = socket_env {
        command.env("ANDROMEDA_SOCKET", socket);
    }
    command.output().unwrap()
}

/// T10 §4.4 rule 2: `--json` prints the response body byte for byte, key
/// order and spacing included.
#[test]
fn json_output_is_the_body_byte_for_byte() {
    const BODY: &str = r#"{"uid":1001, "principal":"operator","listener":"control"}"#;
    let server =
        serve(Router::new().route("/v2/whoami", get(|| async { raw_v2(StatusCode::OK, BODY) })));
    let output = andromeda(&server.path, &["--json", "whoami"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(&output.stdout), format!("{BODY}\n"));
}

/// `--socket` wins over `ANDROMEDA_SOCKET`, which wins over the default.
#[test]
fn the_socket_comes_from_the_flag_then_the_environment_then_the_default() {
    let server = serve(Router::new().route(
        "/v2/whoami",
        get(|| async { raw_v2(StatusCode::OK, r#"{"principal":"operator"}"#) }),
    ));
    let dir = tempfile::TempDir::new().unwrap();
    let missing = dir.path().join("absent.sock");

    let output = andromeda_env(&["whoami"], Some(&server.path));
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));

    let flag = server.path.to_str().unwrap();
    let output = andromeda_env(&["--socket", flag, "whoami"], Some(&missing));
    assert_eq!(
        output.status.code(),
        Some(0),
        "the flag beats the environment"
    );

    let missing_flag = missing.to_str().unwrap();
    let output = andromeda_env(&["--socket", missing_flag, "whoami"], Some(&server.path));
    assert_eq!(output.status.code(), Some(3));
    assert!(text(&output.stderr).contains("absent.sock"));

    let output = andromeda_env(&["whoami"], None);
    assert_eq!(output.status.code(), Some(3), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("andromedad.sock"),
        "the default socket: {}",
        text(&output.stderr)
    );
}

#[test]
fn a_socket_without_a_listener_exits_3() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("andromedad.sock");
    // Bound, never listening: refused whoever holds the descriptor. A
    // listener bound and dropped outlives the drop in a child another test
    // thread forks before its exec (copied at fork, closed at exec): the
    // connect is then accepted and closed unanswered (seen once under load).
    let socket = rustix::net::socket(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::STREAM,
        None,
    )
    .unwrap();
    rustix::net::bind(&socket, &rustix::net::SocketAddrUnix::new(&path).unwrap()).unwrap();
    let output = andromeda(&path, &["whoami"]);
    assert_eq!(output.status.code(), Some(3));
    assert!(
        text(&output.stderr).contains("nothing is listening"),
        "{}",
        text(&output.stderr)
    );
}

/// Adversarial: text from the daemon, in the explanation path and in
/// `whoami`'s own line, cannot put an escape sequence on the terminal or
/// forge an extra line.
#[test]
fn hostile_daemon_text_is_escaped_everywhere() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const HOSTILE: &str = concat!(
        r#"{"principal":"viewer\u001b]0;pwned\u0007\nerror: forged","uid":7,"#,
        r#""listener":"x\u"#,
        "202e",
        r#"\u001b[2J"}"#
    );
    let server = serve(Router::new().route(
        "/v2/whoami",
        get(|| async { raw_v2(StatusCode::OK, HOSTILE) }),
    ));
    let output = andromeda(&server.path, &["whoami"]);
    assert_eq!(output.status.code(), Some(0));
    let stdout = text(&output.stdout);
    assert_eq!(stdout.lines().count(), 1, "{stdout:?}");
    assert!(
        !stdout.contains('\u{1b}') && !stdout.contains('\u{202e}'),
        "{stdout:?}"
    );

    // The first whoami is refused; the explanation's whoami answers with
    // hostile text, and the daemon's message is hostile too.
    let calls = Arc::new(AtomicUsize::new(0));
    let server = serve(Router::new().route(
        "/v2/whoami",
        get(move || {
            let calls = Arc::clone(&calls);
            async move {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    raw_v2(
                        StatusCode::FORBIDDEN,
                        r#"{"error":"forbidden","message":"no\u001b[31m\nerror: forged too"}"#,
                    )
                } else {
                    raw_v2(StatusCode::OK, HOSTILE)
                }
            }
        }),
    ));
    let output = andromeda(&server.path, &["whoami"]);
    assert_eq!(output.status.code(), Some(4));
    let stderr = text(&output.stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr:?}");
    assert!(
        !stderr.contains('\u{1b}') && !stderr.contains('\u{7}'),
        "{stderr:?}"
    );
    assert!(stderr.contains("not available to the viewer"), "{stderr}");
}

/// F04 §6.2.2: the operator refused from the agent's desktop is told why.
#[test]
fn a_403_reason_is_shown_instead_of_a_guess() {
    let server = serve(Router::new().route(
        "/v2/whoami",
        get(|| async {
            raw_v2(
                StatusCode::FORBIDDEN,
                r#"{"error":"forbidden","message":"refused","details":{"reason":"agent_surface","evidence":"controlling tty /dev/pts/3 owned by agent"}}"#,
            )
        }),
    ));
    let output = andromeda(&server.path, &["whoami"]);
    assert_eq!(output.status.code(), Some(4));
    let stderr = text(&output.stderr);
    assert!(stderr.contains("agent's own desktop"), "{stderr}");
    assert!(stderr.contains("/dev/pts/3"), "{stderr}");
}

#[test]
fn version_tells_refusal_mismatch_and_absence_apart() {
    let refused = serve(Router::new().route(
        "/v2/health",
        get(|| async { raw_v2(StatusCode::FORBIDDEN, r#"{"error":"forbidden"}"#) }),
    ));
    let output = andromeda(&refused.path, &["version"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(text(&output.stdout).contains("refused to tell its version (HTTP 403)"));

    let other = serve(Router::new().route(
        "/v2/health",
        get(|| async { axum::Json(json!({"version":"0.3.0"})) }),
    ));
    let output = andromeda(&other.path, &["--json", "version"]);
    assert_eq!(output.status.code(), Some(0));
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["daemon_error"], "api_version_mismatch");
    let output = andromeda(&other.path, &["version"]);
    assert!(text(&output.stdout).contains("answers with control API version (none)"));

    let dir = tempfile::TempDir::new().unwrap();
    let output = andromeda(&dir.path().join("absent.sock"), &["--json", "version"]);
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["daemon_error"], "unreachable");
}

/// T10 §4.4 rule 3 holds for usage errors and archived commands too.
#[test]
fn json_mode_ends_every_failure_with_a_json_line() {
    for (args, code, exit) in [
        (vec!["--json", "whoami", "--no-such-flag"], "usage", 2),
        (vec!["--json", "hardware", "check"], "archived", 2),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_andromeda"))
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(exit), "{args:?}");
        assert_eq!(output.stdout.len(), 0);
        let last: Value =
            serde_json::from_str(text(&output.stderr).lines().last().unwrap()).unwrap();
        assert_eq!(last["error"], code, "{args:?}");
        assert_eq!(last["exit_code"], exit);
    }
}

#[test]
fn quiet_suppresses_the_task_banner() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = dir.path().to_str().unwrap();
    let loud = andromeda_env(&["task", "list", "--state-dir", state], None);
    assert_eq!(loud.status.code(), Some(0), "{}", text(&loud.stderr));
    assert!(text(&loud.stderr).contains("andromeda task:"));
    let quiet = andromeda_env(&["-q", "task", "list", "--state-dir", state], None);
    assert_eq!(quiet.status.code(), Some(0));
    assert_eq!(text(&quiet.stderr), "");
}

/// A closed stdout is a runtime failure (exit 1), not a panic (101).
#[test]
fn a_closed_stdout_exits_1_not_101() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let dir = tempfile::TempDir::new().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .args(["--socket"])
        .arg(dir.path().join("absent.sock"))
        .args(["--json", "version"])
        .env_remove("ANDROMEDA_SOCKET")
        .stdout(writer)
        .stderr(std::process::Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("could not write to stdout"));
}

fn andromeda_locale(socket: &Path, args: &[&str], locale: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .arg("--socket")
        .arg(socket)
        .args(args)
        .env_remove("ANDROMEDA_SOCKET")
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .envs(locale.iter().copied())
        .output()
        .unwrap()
}

/// T10-4: `--lang zh` or a `zh` locale gives the Chinese catalog, for
/// local failures and daemon error codes alike; `--json` and the flag
/// `--lang en` stay English; exit codes do not change with the language.
#[test]
fn messages_follow_the_language() {
    let dir = tempfile::TempDir::new().unwrap();
    let absent = dir.path().join("absent.sock");
    let zh = andromeda_locale(&absent, &["--lang", "zh", "whoami"], &[]);
    assert_eq!(zh.status.code(), Some(3));
    assert!(
        text(&zh.stderr).contains("找不到控制接口"),
        "{}",
        text(&zh.stderr)
    );
    let locale = andromeda_locale(&absent, &["whoami"], &[("LANG", "zh_CN.UTF-8")]);
    assert!(text(&locale.stderr).contains("找不到控制接口"));
    let flag_wins = andromeda_locale(
        &absent,
        &["--lang", "en", "whoami"],
        &[("LC_ALL", "zh_CN.UTF-8")],
    );
    assert!(text(&flag_wins.stderr).contains("cannot find the control interface"));
    let json = andromeda_locale(&absent, &["--json", "whoami"], &[("LANG", "zh_CN.UTF-8")]);
    assert_eq!(json.status.code(), Some(3));
    let last: Value = serde_json::from_str(text(&json.stderr).lines().last().unwrap()).unwrap();
    assert!(
        last["message"]
            .as_str()
            .unwrap()
            .starts_with("cannot find the control interface"),
        "{last}"
    );

    let server = serve(Router::new().route(
        "/v2/whoami",
        get(|| async {
            v2(
                StatusCode::NOT_FOUND,
                json!({"error": "not_found", "message": "no such thing"}),
            )
        }),
    ));
    let zh = andromeda_locale(&server.path, &["--lang", "zh", "whoami"], &[]);
    assert_eq!(zh.status.code(), Some(7));
    let stderr = text(&zh.stderr);
    assert!(
        stderr.contains("对象不存在") && stderr.contains("andromedad 原文：no such thing"),
        "{stderr}"
    );
    let en = andromeda_locale(&server.path, &["whoami"], &[]);
    assert!(
        text(&en.stderr).contains("No such object: check the id. andromedad said: no such thing"),
        "{}",
        text(&en.stderr)
    );
    let bad = andromeda_locale(&server.path, &["--lang", "fr", "whoami"], &[]);
    assert_eq!(bad.status.code(), Some(2), "only zh and en");
}
