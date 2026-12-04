//! `andromeda gate` against a real HTTP server on a real UNIX socket
//! (T11 §4.5, §8). The central claim: `gate pre` exits 0 only on an `allow`
//! decision, and 2 on every failure — including the ones LISA would
//! otherwise treat as "allow" (a hook killed by SIGTERM, T11 F2).

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Path as UrlPath, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};

const SESSION: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";
const APPROVAL: &str = "0b6f2c1e-8d0a-4c57-9d1b-0f4f6a3c2e11";
const TOKEN: &str = "agw_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn v2(status: StatusCode, body: Value) -> Response {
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

/// Requests the server saw, `(method path, body)`.
type Seen = Arc<Mutex<Vec<(String, Value)>>>;

struct Server {
    path: PathBuf,
    seen: Seen,
    _dir: tempfile::TempDir,
    _runtime: tokio::runtime::Runtime,
}

/// Scripted daemon behaviour.
#[derive(Clone)]
struct Script {
    seen: Seen,
    /// Answers to successive `/authorize` calls.
    decisions: Arc<Mutex<Vec<Value>>>,
    /// Answers to successive approval polls (`None` = hang forever).
    approvals: Arc<Mutex<Vec<Option<Value>>>>,
    outcomes_status: StatusCode,
    health: Value,
    session: Value,
}

fn record(script: &Script, line: String, body: Value) {
    script.seen.lock().unwrap().push((line, body));
}

#[allow(clippy::too_many_lines)] // One route per endpoint the gate calls.
fn serve(script: Script) -> Server {
    let seen = Arc::clone(&script.seen);
    let router =
        Router::new()
            .route(
                "/v2/sessions",
                post(
                    |State(script): State<Script>, body: axum::Json<Value>| async move {
                        record(&script, "POST /v2/sessions".into(), body.0);
                        v2(StatusCode::CREATED, json!({"session": {"id": SESSION}}))
                    },
                ),
            )
            .route(
                "/v2/sessions/{id}/authorize",
                post(
                    |State(script): State<Script>,
                     UrlPath(id): UrlPath<String>,
                     body: axum::Json<Value>| async move {
                        record(&script, format!("POST /v2/sessions/{id}/authorize"), body.0);
                        let next = {
                            let mut decisions = script.decisions.lock().unwrap();
                            if decisions.len() > 1 {
                                decisions.remove(0)
                            } else {
                                decisions[0].clone()
                            }
                        };
                        if next == json!("hang") {
                            std::future::pending::<()>().await;
                        }
                        v2(StatusCode::OK, next)
                    },
                ),
            )
            .route(
                "/v2/sessions/{id}/taint",
                post(
                    |State(script): State<Script>,
                     UrlPath(id): UrlPath<String>,
                     body: axum::Json<Value>| async move {
                        record(&script, format!("POST /v2/sessions/{id}/taint"), body.0);
                        v2(StatusCode::OK, json!({"tainted": true}))
                    },
                ),
            )
            .route(
                "/v2/sessions/{id}/outcomes",
                post(
                    |State(script): State<Script>,
                     UrlPath(id): UrlPath<String>,
                     body: axum::Json<Value>| async move {
                        record(&script, format!("POST /v2/sessions/{id}/outcomes"), body.0);
                        v2(
                            script.outcomes_status,
                            json!({"recorded": true, "error": "not_found", "message": "no call"}),
                        )
                    },
                ),
            )
            .route(
                "/v2/sessions/{id}/close",
                post(
                    |State(script): State<Script>,
                     UrlPath(id): UrlPath<String>,
                     body: axum::Json<Value>| async move {
                        record(&script, format!("POST /v2/sessions/{id}/close"), body.0);
                        v2(StatusCode::OK, json!({"state": "closed"}))
                    },
                ),
            )
            .route(
                "/v2/sessions/{id}",
                get(|State(script): State<Script>| async move {
                    v2(StatusCode::OK, script.session.clone())
                }),
            )
            .route(
                "/v2/health",
                get(|State(script): State<Script>| async move {
                    v2(StatusCode::OK, script.health.clone())
                }),
            )
            .route(
                "/v2/approvals/{id}",
                get(
                    |State(script): State<Script>, UrlPath(id): UrlPath<String>| async move {
                        record(&script, format!("GET /v2/approvals/{id}"), Value::Null);
                        let next = {
                            let mut approvals = script.approvals.lock().unwrap();
                            if approvals.len() > 1 {
                                approvals.remove(0)
                            } else {
                                approvals[0].clone()
                            }
                        };
                        if let Some(answer) = next {
                            v2(StatusCode::OK, answer)
                        } else {
                            std::future::pending::<()>().await;
                            unreachable!()
                        }
                    },
                ),
            )
            .with_state(script);
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("andromedad.sock");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime.block_on(async { tokio::net::UnixListener::bind(&path).unwrap() });
    runtime.spawn(async move { axum::serve(listener, router).await.unwrap() });
    Server {
        path,
        seen,
        _dir: dir,
        _runtime: runtime,
    }
}

fn script(decisions: Vec<Value>) -> Script {
    Script {
        seen: Arc::default(),
        decisions: Arc::new(Mutex::new(decisions)),
        approvals: Arc::new(Mutex::new(vec![Some(
            json!({"approval": {"state": "pending"}}),
        )])),
        outcomes_status: StatusCode::OK,
        health: json!({"status": "ok", "stopped": {"active": false}}),
        session: json!({"session": {"budget": {"requests": 100}, "usage": {"requests": 1}}}),
    }
}

fn allow() -> Value {
    json!({"call": "c", "effect": "allow", "risk": "l1_sandboxed", "reasons": [], "approval": null, "constraints": null, "audit_seq": 1})
}

fn gate(socket: &Path, args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_andromeda"));
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .arg("--socket")
        .arg(socket)
        .arg("gate")
        .args(args)
        .envs(env.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn run(socket: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    gate(socket, args, env).output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

const BASH: [(&str, &str); 3] = [
    ("TOOL_NAME", "bash"),
    ("TOOL_INPUT", "{\"command\":\"cargo test\"}"),
    ("ANDROMEDA_SESSION", SESSION),
];

#[test]
fn allow_is_the_only_way_to_exit_0() {
    let server = serve(script(vec![allow()]));
    let output = run(&server.path, &["pre"], &BASH);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert_eq!(output.stdout.len(), 0, "no protocol noise on stdout");
    let seen = server.seen.lock().unwrap();
    let (line, body) = &seen[0];
    assert_eq!(line, &format!("POST /v2/sessions/{SESSION}/authorize"));
    assert_eq!(body["tool"], "bash");
    assert_eq!(body["summary"], "bash: cargo test");
    assert_eq!(body["input_digest"].as_str().unwrap().len(), 64);
    assert_eq!(body["actions"][0]["kind"], "external_call");
}

#[test]
fn a_denial_blocks_with_the_reason() {
    let server = serve(script(vec![
        json!({"effect": "deny", "reasons": [{"code": "deny_rule", "message": "writes to protected path"}]}),
    ]));
    let output = run(&server.path, &["pre"], &BASH);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).starts_with(
            "[andromeda] DENIED (deny_rule) — writes to protected path. Not executed."
        ),
        "{}",
        stderr(&output)
    );
}

/// T11 §8 ③: the daemon is not there.
#[test]
fn an_unreachable_daemon_blocks() {
    let dir = tempfile::TempDir::new().unwrap();
    let output = run(&dir.path().join("absent.sock"), &["pre"], &BASH);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).starts_with("[andromeda] UNAVAILABLE"),
        "{}",
        stderr(&output)
    );
}

/// Serves one raw response per connection, forever.
fn raw_server(response: &'static [u8]) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("raw.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut buffer = [0u8; 8192];
            let _ = stream.read(&mut buffer);
            let _ = stream.write_all(response);
        }
    });
    (dir, path)
}

/// T11 §8 ④: malformed answers never become "allow".
#[test]
fn malformed_answers_block() {
    for response in [
        &b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Length: 9\r\n\r\nnot json!"[..],
        b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Length: 16\r\n\r\n{\"risk\":\"l0\"}  ",
        b"HTTP/1.1 500 Internal Server Error\r\nX-Andromeda-API-Version: 2\r\nContent-Length: 2\r\n\r\n{}",
        b"HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Length: 400\r\n\r\n{\"effect\":\"al",
        b"HTTP/1.1 200 OK\r\nContent-Length: 18\r\n\r\n{\"effect\":\"allow\"}",
        b"",
    ] {
        let (_dir, path) = raw_server(response);
        let output = run(&path, &["pre"], &BASH);
        assert_eq!(output.status.code(), Some(2), "{}", String::from_utf8_lossy(response));
        assert!(stderr(&output).starts_with("[andromeda] UNAVAILABLE"), "{}", stderr(&output));
    }
}

#[test]
fn missing_inputs_block() {
    let server = serve(script(vec![allow()]));
    for env in [
        &[("TOOL_INPUT", "{}"), ("ANDROMEDA_SESSION", SESSION)][..],
        &[
            ("TOOL_NAME", "bash"),
            ("TOOL_INPUT", "{oops"),
            ("ANDROMEDA_SESSION", SESSION),
        ],
        &[("TOOL_NAME", "bash"), ("TOOL_INPUT", "{}")],
        &[("TOOL_NAME", "bash"), ("ANDROMEDA_SESSION", "not-a-uuid")],
        &[("TOOL_NAME", "Bad Tool"), ("ANDROMEDA_SESSION", SESSION)],
    ] {
        let output = run(&server.path, &["pre"], env);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{env:?}: {}",
            stderr(&output)
        );
    }
    assert_eq!(
        server.seen.lock().unwrap().len(),
        0,
        "nothing was authorized"
    );
}

fn spawn_waiting(socket: &Path) -> Child {
    let mut child = gate(socket, &["pre"], &BASH).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(400));
    assert!(
        child.try_wait().unwrap().is_none(),
        "gate must still be waiting"
    );
    child
}

fn send_signal(child: &Child, signal: &str) {
    let status = Command::new("kill")
        .args([&format!("-{signal}"), &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

/// T11 §8 ①②: SIGTERM (LISA's hook timeout), SIGINT and SIGHUP while the
/// gate waits all end with exit 2, never with the signal status LISA would
/// read as "allow".
#[test]
fn signals_while_waiting_block() {
    let server = serve(script(vec![json!("hang")]));
    for signal in ["TERM", "INT", "HUP"] {
        let child = spawn_waiting(&server.path);
        send_signal(&child, signal);
        let started = Instant::now();
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(2), "SIG{signal}");
        assert!(
            stderr(&output).contains("[andromeda] TIMEOUT"),
            "SIG{signal}: {}",
            stderr(&output)
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}

/// T11 §8 ①: SIGTERM while waiting for a human decision.
#[test]
fn sigterm_while_waiting_for_approval_blocks() {
    let mut script = script(vec![
        json!({"effect": "ask", "approval": APPROVAL, "reasons": [{"code": "needs_confirmation", "message": "egress"}]}),
    ]);
    script.approvals = Arc::new(Mutex::new(vec![None]));
    let server = serve(script);
    let child = spawn_waiting(&server.path);
    send_signal(&child, "TERM");
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("TIMEOUT"));
}

/// T11 §8 ⑥, a known residual risk locked as a test: SIGKILL cannot be
/// caught, so the process ends by signal and LISA v0.34.0 reads that as exit
/// code 0 ("allow"). When upstream L9 lands, the hook runner will treat
/// this as a block and this test's comment changes, not its assertion.
#[test]
fn sigkill_is_a_known_residual_risk() {
    use std::os::unix::process::ExitStatusExt as _;
    let server = serve(script(vec![json!("hang")]));
    let child = spawn_waiting(&server.path);
    send_signal(&child, "KILL");
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), None);
    assert_eq!(output.status.signal(), Some(9));
}

#[test]
fn an_approval_is_awaited_and_the_call_reauthorized() {
    let mut script = script(vec![
        json!({"effect": "ask", "approval": APPROVAL, "reasons": [{"code": "needs_confirmation", "message": "egress"}]}),
        allow(),
    ]);
    script.approvals = Arc::new(Mutex::new(vec![
        Some(json!({"approval": {"state": "pending", "expires_at": "2099-01-01T00:00:00Z"}})),
        Some(json!({"approval": {"state": "approved"}})),
    ]));
    let server = serve(script);
    let output = run(&server.path, &["pre"], &BASH);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let seen = server.seen.lock().unwrap();
    let authorizations: Vec<_> = seen
        .iter()
        .filter(|(line, _)| line.ends_with("/authorize"))
        .collect();
    assert_eq!(authorizations.len(), 2);
    assert_eq!(
        authorizations[0].1, authorizations[1].1,
        "the same request is resent"
    );
    assert!(
        seen.iter()
            .any(|(line, _)| line == &format!("GET /v2/approvals/{APPROVAL}"))
    );
}

#[test]
fn a_declined_or_unanswered_approval_blocks() {
    let ask = json!({"effect": "ask", "approval": APPROVAL, "reasons": [{"code": "needs_confirmation", "message": "egress"}]});
    let mut declined = script(vec![ask.clone()]);
    declined.approvals = Arc::new(Mutex::new(vec![Some(
        json!({"approval": {"state": "denied", "note": "do not push to main"}}),
    )]));
    let server = serve(declined);
    let output = run(&server.path, &["pre"], &BASH);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("DENIED (approval_denied)")
            && stderr(&output).contains("do not push to main"),
        "{}",
        stderr(&output)
    );

    let server = serve(script(vec![ask.clone()]));
    let output = run(&server.path, &["pre", "--wait-seconds", "1"], &BASH);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains(&format!("PENDING approval {APPROVAL}")),
        "{}",
        stderr(&output)
    );

    // A second ask that is not about a stale approval does not loop.
    let mut stale = script(vec![ask.clone(), ask]);
    stale.approvals = Arc::new(Mutex::new(vec![Some(
        json!({"approval": {"state": "approved"}}),
    )]));
    let server = serve(stale);
    let output = run(&server.path, &["pre"], &BASH);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn a_lisa_session_id_maps_to_a_session_and_untracked_surfaces_start_tainted() {
    let server = serve(script(vec![allow()]));
    let env = [
        ("TOOL_NAME", "bash"),
        ("TOOL_INPUT", "{}"),
        ("SESSION_ID", "1764774000-a1b2c3"),
        ("ANDROMEDA_LISA_SURFACE", "cli"),
    ];
    let output = run(&server.path, &["pre"], &env);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let seen = server.seen.lock().unwrap();
    assert_eq!(seen[0].0, "POST /v2/sessions");
    assert_eq!(
        seen[0].1,
        json!({"origin": {"origin": "interactive"}, "client_ref": "lisa:1764774000-a1b2c3"})
    );
    assert_eq!(
        seen[1].0,
        format!("POST /v2/sessions/{SESSION}/taint"),
        "taint before the first authorization"
    );
    assert_eq!(seen[1].1["sources"][0]["reference"], "taint-untracked:cli");
    assert!(seen[2].0.ends_with("/authorize"));

    let server = serve(script(vec![allow()]));
    let web = [
        ("TOOL_NAME", "bash"),
        ("TOOL_INPUT", "{}"),
        ("SESSION_ID", "1764774000-a1b2c3"),
        ("ANDROMEDA_LISA_SURFACE", "web"),
    ];
    assert_eq!(run(&server.path, &["pre"], &web).status.code(), Some(0));
    assert!(
        !server
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|(line, _)| line.ends_with("/taint"))
    );
}

/// T11 F13: a session imported with danger-full-access runs bash unsandboxed.
#[test]
fn bash_in_a_danger_full_access_session_is_refused() {
    let home = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(home.path().join("sessions")).unwrap();
    std::fs::write(
        home.path().join("sessions/s1.jsonl"),
        "{\"sandboxMode\":\"danger-full-access\"}\n{\"role\":\"user\"}\n",
    )
    .unwrap();
    let server = serve(script(vec![allow()]));
    let lisa_home = home.path().to_str().unwrap();
    let env = [
        ("TOOL_NAME", "bash"),
        ("TOOL_INPUT", "{}"),
        ("ANDROMEDA_SESSION", SESSION),
        ("SESSION_ID", "s1"),
        ("LISA_HOME", lisa_home),
    ];
    let output = run(&server.path, &["pre"], &env);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("danger_full_access_session"));
}

#[test]
fn post_reports_the_outcome_by_input_digest() {
    let server = serve(script(vec![allow()]));
    let env = [
        ("TOOL_NAME", "bash"),
        ("TOOL_INPUT", "{\"command\":\"ls\"}"),
        ("TOOL_RESULT", "a\nb\n"),
        ("ANDROMEDA_SESSION", SESSION),
    ];
    let output = run(&server.path, &["post"], &env);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let seen = server.seen.lock().unwrap();
    let body = &seen[0].1;
    assert_eq!(body["match"]["tool"], "bash");
    assert_eq!(body["status"], "succeeded");
    assert_eq!(body["output_bytes"], 4);
    assert_eq!(body["match"]["input_digest"].as_str().unwrap().len(), 64);
}

#[test]
fn post_redacts_a_leaked_token_and_reports_failures() {
    let server = serve(script(vec![allow()]));
    let result = format!("env dump: LISA_API_KEY={TOKEN} done");
    let env = [
        ("TOOL_NAME", "bash"),
        ("TOOL_INPUT", "{}"),
        ("TOOL_RESULT", result.as_str()),
        ("ANDROMEDA_SESSION", SESSION),
        ("LISA_API_KEY", TOKEN),
    ];
    let output = run(&server.path, &["post"], &env);
    assert_eq!(output.status.code(), Some(2), "exit 2 replaces the result");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout, "env dump: LISA_API_KEY=[REDACTED:andromeda] done");

    let mut failing = script(vec![allow()]);
    failing.outcomes_status = StatusCode::NOT_FOUND;
    let server = serve(failing);
    let env = [
        ("TOOL_NAME", "bash"),
        ("TOOL_INPUT", "{}"),
        ("TOOL_RESULT", "ok"),
        ("ANDROMEDA_SESSION", SESSION),
    ];
    let output = run(&server.path, &["post"], &env);
    assert_eq!(
        output.status.code(),
        Some(1),
        "a failed report is not silent"
    );
    assert!(stderr(&output).contains("outcome report failed"));
}

#[test]
fn prompt_blocks_when_stopped_or_out_of_budget() {
    let server = serve(script(vec![allow()]));
    assert_eq!(
        run(&server.path, &["prompt"], &[("ANDROMEDA_SESSION", SESSION)])
            .status
            .code(),
        Some(0)
    );

    let mut stopped = script(vec![allow()]);
    stopped.health = json!({"status": "ok", "stopped": {"active": true}});
    let server = serve(stopped);
    let output = run(&server.path, &["prompt"], &[("ANDROMEDA_SESSION", SESSION)]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("DENIED (stopped)"));

    let mut spent = script(vec![allow()]);
    spent.session = json!({"session": {"budget": {"requests": 10}, "usage": {"requests": 10}}});
    let server = serve(spent);
    let output = run(&server.path, &["prompt"], &[("ANDROMEDA_SESSION", SESSION)]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("budget_exhausted"));
}

#[test]
fn end_closes_and_never_blocks() {
    let server = serve(script(vec![allow()]));
    assert_eq!(
        run(&server.path, &["end"], &[("ANDROMEDA_SESSION", SESSION)])
            .status
            .code(),
        Some(0)
    );
    assert!(
        server
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|(line, _)| line == &format!("POST /v2/sessions/{SESSION}/close"))
    );
    let dir = tempfile::TempDir::new().unwrap();
    assert_eq!(
        run(
            &dir.path().join("absent.sock"),
            &["end"],
            &[("ANDROMEDA_SESSION", SESSION)]
        )
        .status
        .code(),
        Some(0)
    );
}
