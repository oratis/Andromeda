//! `andromeda doctor` (T10 §4.6.2, F06 §3.1), run as the real binary
//! against a fake andromedad on a real UNIX socket.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};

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

struct Server {
    path: PathBuf,
    _dir: tempfile::TempDir,
    _runtime: tokio::runtime::Runtime,
}

/// A daemon that answers `routes` (path → status and body) and 404 for
/// everything else, as andromedad does for what it does not serve.
fn serve(routes: Vec<(&'static str, StatusCode, Value)>) -> Server {
    listen(router(routes))
}

fn router(routes: Vec<(&'static str, StatusCode, Value)>) -> Router {
    let mut app = Router::new();
    for (path, status, body) in routes {
        app = app.route(path, get(move || async move { v2(status, &body) }));
    }
    app
}

/// [`serve`], also recording each request's path and query string.
fn serve_recording(
    routes: Vec<(&'static str, StatusCode, Value)>,
) -> (Server, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut app = Router::new();
    for (path, status, body) in routes {
        let seen = Arc::clone(&seen);
        app = app.route(
            path,
            get(move |uri: axum::http::Uri| async move {
                seen.lock().unwrap().push(uri.to_string());
                v2(status, &body)
            }),
        );
    }
    (listen(app), seen)
}

/// Serves `app` on a fresh socket, 404 for anything it does not route.
fn listen(app: Router) -> Server {
    let app = app.fallback(|| async {
        v2(
            StatusCode::NOT_FOUND,
            &json!({"error": "not_found", "message": "no such endpoint"}),
        )
    });
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("andromedad.sock");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime.block_on(async { tokio::net::UnixListener::bind(&path).unwrap() });
    runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        path,
        _dir: dir,
        _runtime: runtime,
    }
}

/// [`serve`], with `/v2/audit` answering `audit` in turn (the last one
/// repeating): a model request that shows up while the window runs.
/// `factory_update`'s read of the activations gets an empty page and
/// takes no turn.
fn serve_with_audit(routes: Vec<(&'static str, StatusCode, Value)>, audit: Vec<Value>) -> Server {
    let answers = std::sync::Arc::new(std::sync::Mutex::new(audit));
    let mut app = Router::new().route(
        "/v2/audit",
        get(move |query: axum::extract::RawQuery| {
            let answers = std::sync::Arc::clone(&answers);
            async move {
                // factory_update's own read of the activations: none, and
                // not one of the answers in turn.
                if query
                    .0
                    .as_deref()
                    .is_some_and(|q| q.contains("kind=generation.activated"))
                {
                    let none = json!({"records": [], "next": null,
                                      "scanned_limit_hit": false, "tail_seq": 3});
                    return v2(StatusCode::OK, &none);
                }
                let mut answers = answers.lock().unwrap();
                let answer = if answers.len() > 1 {
                    answers.remove(0)
                } else {
                    answers[0].clone()
                };
                v2(StatusCode::OK, &answer)
            }
        }),
    );
    for (path, status, body) in routes {
        if path != "/v2/audit" {
            app = app.route(path, get(move || async move { v2(status, &body) }));
        }
    }
    let app = app.fallback(|| async {
        v2(
            StatusCode::NOT_FOUND,
            &json!({"error": "not_found", "message": "no such endpoint"}),
        )
    });
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("andromedad.sock");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime.block_on(async { tokio::net::UnixListener::bind(&path).unwrap() });
    runtime.spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server {
        path,
        _dir: dir,
        _runtime: runtime,
    }
}

/// The CLI with `PATH` holding only `bin` (for `cli_path`), no terminal.
fn doctor(socket: &Path, bin: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .arg("--socket")
        .arg(socket)
        .args(args)
        .env_clear()
        .env("PATH", bin)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// What `andromedad` answers today (T04): most health fields null, only
/// `health` and `whoami` routed.
fn today() -> Vec<(&'static str, StatusCode, Value)> {
    vec![
        (
            "/v2/health",
            StatusCode::OK,
            json!({"status": "degraded", "version": "0.2.0", "api_version": 2, "volume_schema": 1,
                "started_at": "2026-12-06T10:00:00Z", "uptime_seconds": 7980, "build": null, "image": null,
                "stopped": {"active": false, "since": null, "by": null}, "safe_mode": null,
                "generation": null, "approvals": null, "posture": null,
                "audit": {"tail_seq": 12, "tail_hash": "ab", "writable": true}, "disk": null}),
        ),
        (
            "/v2/whoami",
            StatusCode::OK,
            json!({"principal": "operator", "uid": 0, "listener": "control"}),
        ),
    ]
}

/// A healthy posture (T07 §4.9), with the operator's report.
fn posture() -> Value {
    json!({"posture": {
        "kind": "disposable", "boundary": "container", "principal_separation": "full",
        "egress_control": "enforced", "sandbox_backend": "linux-landlock",
        "sandbox_features": [{"feature": "uid_separation"}, {"feature": "cgroup_limits"},
                             {"feature": "landlock", "abi": 6}, {"feature": "seccomp"}],
        "cpu_limit_millis": 2000, "memory_limit_bytes": 6_442_450_944_u64, "degraded": []},
      "report": {"harness_attestation": {"level": "sandbox"},
                 "sandbox": {"package_channel": {"mode": "off", "available": false}}}})
}

/// Everything F06 §3.1 reads, healthy.
fn complete() -> Vec<(&'static str, StatusCode, Value)> {
    let mut routes = today();
    routes[0].2 = json!({"status": "ok", "version": "0.2.0", "api_version": 2, "volume_schema": 1,
        "uptime_seconds": 60, "image": {"profile": "cli"},
        "stopped": {"active": false}, "safe_mode": {"active": false},
        "generation": {"current": 3, "good": 3, "current_tainted": false, "current_verified": true},
        "approvals": {"pending": 0, "oldest_pending_age_seconds": null},
        "audit": {"writable": true}, "disk": {"home_free_bytes": 44_236_001_280u64},
        "executor": {"open": true, "tool_home": null},
        "drift": {"escalated": false, "since": null, "unreverted": 0, "truncated": 0,
                  "checked_at": chrono::Utc::now().to_rfc3339(), "interval_seconds": 30,
                  "adoption_held": null, "adoption_held_since": null}});
    routes.extend([
        ("/v2/posture", StatusCode::OK, posture()),
        (
            "/v2/services",
            StatusCode::OK,
            json!({"services": [{"name": "lisa", "critical": true, "state": "ready"}],
                "components": [{"name": "spawner", "state": "ready", "backend": "linux-landlock"}]}),
        ),
        (
            "/v2/models/providers",
            StatusCode::OK,
            json!({"providers": [{"id": "anthropic", "enabled": true, "secret_present": true,
                "last_probe": {"ok": true, "http_status": 200}}]}),
        ),
        ("/v2/harness", StatusCode::OK, harness(&[])),
        (
            "/v2/audit",
            StatusCode::OK,
            audit_page(
                vec![activated(
                    40,
                    json!({"generation": 3, "previous": 2, "source": "factory_update", "overlay": "kept",
                       "overlay_dropped": null, "conflicts": 0, "conflict_paths": [],
                       "conflicts_unlisted": 0}),
                )],
                None,
            ),
        ),
    ]);
    routes
}

/// `GET /v2/harness` with the factory plugin, an Andromeda tool, and
/// `lisa` (extra LISA-domain items).
fn harness(lisa: &[Value]) -> Value {
    let mut hooks = vec![
        json!({"kind": "hook", "name": "andromeda", "domain": "lisa",
        "path": "plugins/andromeda", "ring": "ring0", "since_generation": 1,
        "source": "factory", "summary": "the policy gate (Ring 0)"}),
    ];
    let mut tools = vec![
        json!({"kind": "tool", "name": "repo_digest", "domain": "andromeda",
        "path": "tools/repo_digest", "ring": "ring2", "since_generation": 1,
        "source": "factory", "summary": "summarise a repository"}),
    ];
    for item in lisa {
        if item["path"] == "mcp.json" {
            tools.push(item.clone());
        } else {
            hooks.push(item.clone());
        }
    }
    json!({"generation": 3, "components": [
        {"component": "tools", "items": tools},
        {"component": "hooks", "items": hooks}]})
}

/// A LISA-domain item of `GET /v2/harness`.
fn lisa_item(path: &str, servers: Option<&[&str]>, summary: &str) -> Value {
    let mut item = json!({"kind": if path == "mcp.json" { "lisa_config" } else { "hook" },
        "name": path.rsplit('/').next().unwrap(), "domain": "lisa", "path": path,
        "ring": "ring2", "since_generation": 2, "source": "change", "summary": summary});
    if let Some(servers) = servers {
        item["mcp_servers"] = json!(servers);
    }
    item
}

/// A `generation.activated` record as `GET /v2/audit` gives the operator.
fn activated(seq: u64, data: Value) -> Value {
    let mut record = json!({"seq": seq, "ts": "2026-12-13T10:00:00Z",
                            "kind": "generation.activated", "principal": "kernel",
                            "summary": "a generation"});
    record["data"] = data;
    record
}

/// A page of `GET /v2/audit`, newest first; `before` continues it.
fn audit_page(records: Vec<Value>, before: Option<u64>) -> Value {
    let mut page = json!({"next": before.map_or(Value::Null, |b| json!({"before_seq": b})),
                          "scanned_limit_hit": false, "tail_seq": 100});
    page["records"] = Value::Array(records);
    page
}

/// A directory with an `andromeda` file, standing in for `PATH`.
fn bin() -> tempfile::TempDir {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::write(dir.path().join("andromeda"), "").unwrap();
    dir
}

fn checks(report: &Value) -> Vec<(String, String)> {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|check| {
            (
                check["name"].as_str().unwrap().to_owned(),
                check["status"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn status_of<'a>(checks: &'a [(String, String)], name: &str) -> &'a str {
    &checks.iter().find(|(check, _)| check == name).unwrap().1
}

/// F06 §3.1: every check, each `pass` against a healthy andromedad (but
/// `cli_path`, which is not /usr/bin here, and the terminal, absent).
#[test]
#[allow(clippy::too_many_lines)] // One line per check.
fn a_healthy_system_passes_and_reports_json() {
    let server = serve(complete());
    let path = bin();
    let output = doctor(&server.path, path.path(), &["--json", "doctor"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    for key in [
        "cli_version",
        "health",
        "whoami",
        "posture",
        "services",
        "providers",
        "checks",
    ] {
        assert!(report.get(key).is_some(), "{key}");
    }
    let checks = checks(&report);
    let names: Vec<&str> = checks.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "daemon",
            "api_version",
            "identity",
            "posture.boundary",
            "posture.principal_separation",
            "posture.sandbox",
            "posture.egress",
            "posture.limits",
            "posture.resources",
            "posture.personal_data",
            "posture.harness",
            "posture.lisa_web",
            "posture.package_channel",
            "sandbox",
            "services",
            "providers",
            "mcp_servers",
            "generation",
            "approvals",
            "stopped",
            "audit",
            "disk",
            "drift",
            "tool_home",
            "drift.adoption",
            "factory_update",
            "cli_path",
            "approval_provenance",
            "approval_no_new_privs",
            "operator_tty"
        ]
    );
    for (name, status) in &checks {
        let expected = match name.as_str() {
            "cli_path" => "warn",
            // Nothing reports it yet (T11-10): not a pass.
            "operator_tty" | "posture.lisa_web" => "skip",
            // Linux reads /proc; elsewhere there is none.
            "approval_provenance" if !Path::new("/proc/self/mountinfo").exists() => "skip",
            "approval_no_new_privs" if !Path::new("/proc/self/status").exists() => "skip",
            _ => "pass",
        };
        assert_eq!(status, expected, "{name}");
    }
    assert!(text(&output.stderr).is_empty(), "{}", text(&output.stderr));

    let human = doctor(&server.path, path.path(), &["doctor"]);
    assert_eq!(human.status.code(), Some(0));
    let stdout = text(&human.stdout);
    assert!(
        stdout.starts_with(&format!(
            "Andromeda {} · andromedad 0.2.0 · API v2 · state volume schema 1 · profile cli\n",
            env!("CARGO_PKG_VERSION")
        )),
        "{stdout}"
    );
    let line = |start: &str| {
        stdout
            .lines()
            .find(|line| line.starts_with(start))
            .unwrap_or_else(|| panic!("no {start:?} in {stdout}"))
            .to_owned()
    };
    assert!(
        line("✔ daemon ").ends_with("  andromedad 0.2.0 answers (up 1m 0s)"),
        "{stdout}"
    );
    // The posture block (T07 §4.10) follows the header, before the checks.
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(
        lines[1]
            .starts_with("Posture    disposable · boundary container · principal separation full"),
        "{stdout}"
    );
    assert_eq!(
        lines[2..7]
            .iter()
            .map(|l| l.split_whitespace().next().unwrap())
            .collect::<Vec<_>>(),
        ["Boundary", "Sandbox", "Limits", "Personal", "Degraded"],
        "{stdout}"
    );
    assert!(lines[7].starts_with("✔ "), "{stdout}");
    line("! cli_path ");
    assert!(stdout.ends_with("skipped\n"), "{stdout}");
}

/// Today's andromedad: what it does not serve or report is skipped, never
/// failed, so doctor exits 0; `--strict` counts the warning.
#[test]
fn what_andromedad_does_not_report_yet_is_skipped() {
    let server = serve(today());
    let path = bin();
    let output = doctor(&server.path, path.path(), &["--json", "doctor"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let checks = checks(&report);
    for name in [
        "posture",
        "sandbox",
        "services",
        "providers",
        "generation",
        "approvals",
        "disk",
        "drift",
    ] {
        assert_eq!(status_of(&checks, name), "skip", "{name}");
    }
    assert_eq!(status_of(&checks, "daemon"), "pass");
    assert_eq!(status_of(&checks, "audit"), "pass");
    let strict = doctor(&server.path, path.path(), &["--json", "doctor", "--strict"]);
    assert_eq!(strict.status.code(), Some(8), "cli_path warns");
    let last = text(&strict.stderr);
    let line: Value = serde_json::from_str(last.lines().last().unwrap()).unwrap();
    assert_eq!(line["exit_code"], 8);
    // The report is still printed: it is the answer.
    assert!(serde_json::from_slice::<Value>(&strict.stdout).is_ok());
    // Without a posture the human output still has its place, saying it
    // is unknown (ADR 0007; the posture check says why).
    let human = doctor(&server.path, path.path(), &["doctor"]);
    let stdout = text(&human.stdout);
    assert_eq!(
        stdout.lines().nth(1),
        Some("Posture    unknown (see the checks below)"),
        "{stdout}"
    );
}

/// F06 §3.1: a failed check exits 8, with the report.
#[test]
fn a_failed_check_exits_8() {
    let mut routes = complete();
    routes[0].2["audit"]["writable"] = json!(false);
    routes[4].2["providers"][0]["last_probe"] =
        json!({"ok": false, "error": {"kind": "auth_failed"}});
    let server = serve(routes);
    let path = bin();
    let output = doctor(&server.path, path.path(), &["doctor"]);
    assert_eq!(output.status.code(), Some(8));
    let stdout = text(&output.stdout);
    assert!(stdout.contains("✘ audit "), "{stdout}");
    assert!(stdout.contains("✘ providers "), "{stdout}");
    assert!(
        text(&output.stderr).contains("some checks failed"),
        "{}",
        text(&output.stderr)
    );
}

/// Another principal sees less: identity warns, operator-only views skip.
#[test]
fn another_principal_sees_less() {
    let mut routes = today();
    routes[1].2 = json!({"principal": "harness", "uid": 951});
    routes.push((
        "/v2/services",
        StatusCode::FORBIDDEN,
        json!({"error": "forbidden", "message": "no"}),
    ));
    let server = serve(routes);
    let path = bin();
    let output = doctor(&server.path, path.path(), &["--json", "doctor"]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let checks = checks(&report);
    assert_eq!(status_of(&checks, "identity"), "warn");
    assert_eq!(status_of(&checks, "services"), "skip");
    let services = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "services")
        .unwrap();
    assert_eq!(services["message"], "not shown to the harness principal");
}

/// T10 §4.4 rule 4: what andromedad says is sanitized before a terminal
/// sees it.
#[test]
fn daemon_text_is_sanitized() {
    let mut routes = today();
    routes[0].2["version"] = json!("0.2.0\u{1b}[2J");
    let server = serve(routes);
    let path = bin();
    let output = doctor(&server.path, path.path(), &["doctor"]);
    let stdout = text(&output.stdout);
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    assert!(stdout.contains("andromedad 0.2.0\\x1b[2J"), "{stdout}");
}

/// F06-A13: without andromedad, exit 3 with what can be found locally;
/// `--json` still answers JSON.
#[test]
fn an_unreachable_daemon_exits_3_with_local_facts() {
    let dir = tempfile::TempDir::new().unwrap();
    let missing = dir.path().join("absent.sock");
    let path = bin();
    let output = doctor(&missing, path.path(), &["doctor"]);
    assert_eq!(output.status.code(), Some(3));
    let stdout = text(&output.stdout);
    assert!(stdout.contains("andromedad is not reachable"), "{stdout}");
    assert!(stdout.contains("✘ daemon"), "{stdout}");
    assert!(
        stdout.contains(&format!("socket   {} does not exist", missing.display())),
        "{stdout}"
    );
    assert!(stdout.contains("volume   VERSION"), "{stdout}");

    let json = doctor(&missing, path.path(), &["--json", "doctor"]);
    assert_eq!(json.status.code(), Some(3));
    let report: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(report["health"], Value::Null);
    assert_eq!(report["offline"]["socket_exists"], false);
    // Every key of the shape, null (#245 review), and who is asking.
    for key in ["whoami", "posture", "services", "providers"] {
        assert_eq!(report.get(key), Some(&Value::Null), "{key}");
    }
    assert!(report["offline"]["uid"].is_u64());
    assert!(report["offline"]["operator_group"].is_string());
    assert_eq!(status_of(&checks(&report), "daemon"), "fail");
    let line: Value = serde_json::from_str(text(&json.stderr).lines().last().unwrap()).unwrap();
    assert_eq!(line["exit_code"], 3);
}

/// #245 review blocker: a withdrawn package channel fails, as "integrity
/// unknown", with where to clear it; so does a posture-less answer.
#[test]
fn a_degraded_posture_fails() {
    let mut routes = complete();
    let index = routes
        .iter()
        .position(|(path, _, _)| *path == "/v2/posture")
        .unwrap();
    routes[index].2["posture"]["degraded"] =
        json!([{"code": "package_channel_withdrawn", "message": "integrity_unknown"}]);
    routes[index].2["posture"]["boundary"] = json!("none");
    let server = serve(routes);
    let path = bin();
    let output = doctor(&server.path, path.path(), &["doctor"]);
    assert_eq!(output.status.code(), Some(8));
    let stdout = text(&output.stdout);
    assert!(stdout.contains("✘ posture.boundary"), "{stdout}");
    assert!(stdout.contains("✘ posture.package_channel"), "{stdout}");
    assert!(stdout.contains("integrity unknown"), "{stdout}");
    assert!(stdout.contains("-sandbox/withdrawn.json"), "{stdout}");

    let mut bare = complete();
    let index = bare
        .iter()
        .position(|(path, _, _)| *path == "/v2/posture")
        .unwrap();
    bare[index].2 = json!({"digest": "x"});
    let server = serve(bare);
    let output = doctor(&server.path, path.path(), &["--json", "doctor"]);
    assert_eq!(output.status.code(), Some(8));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status_of(&checks(&report), "posture"), "fail");
}

/// `current_verified: false` (F06 §3.2, #381 review M5): the generation
/// check fails, doctor exits 8, and the message points at `gen show` and
/// both ways out, never one cause.
#[test]
fn a_generation_that_failed_verification_fails() {
    let mut routes = complete();
    routes[0].2["generation"] =
        json!({"current": 4, "good": 3, "current_tainted": false, "current_verified": false});
    let server = serve(routes);
    let path = bin();
    let output = doctor(&server.path, path.path(), &["doctor"]);
    assert_eq!(output.status.code(), Some(8));
    let stdout = text(&output.stdout);
    let line = stdout
        .lines()
        .find(|line| line.starts_with("✘ generation"))
        .unwrap_or_else(|| panic!("no failed generation in {stdout}"));
    assert!(line.contains("andromeda gen show 4"), "{line}");
    assert!(line.contains("rollback --last-good"), "{line}");
    assert!(line.contains("factory (image) update"), "{line}");
    assert!(!line.contains("its rollback failed too"), "{line}");
    let output = doctor(&server.path, path.path(), &["--json", "doctor"]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status_of(&checks(&report), "generation"), "fail");
}

/// Escalated drift with protected content not put back fails
/// (coordinator 2026-12-20, #395): doctor exits 8, names the failures the
/// audit recorded since the escalation (paths, or a scan's code), gives
/// the command that lists them and both ways out; `--json` says fail.
/// With nothing unreverted it warns and exits 0.
#[test]
fn drift_that_could_not_be_put_back_fails() {
    let mut routes = complete();
    routes[0].2["drift"] = json!({"escalated": true, "since": "2026-12-20T09:00:00Z",
        "unreverted": 2, "truncated": 0, "checked_at": chrono::Utc::now().to_rfc3339(),
        "interval_seconds": 30, "adoption_held": null, "adoption_held_since": null});
    // The drift lookup's audit, in place of factory_update's (which then
    // finds no image update and skips).
    routes.retain(|(path, ..)| *path != "/v2/audit");
    routes.push((
        "/v2/audit",
        StatusCode::OK,
        json!({"records": [
            {"seq": 9, "kind": "drift.reverted", "data": {"path": "mcp.json", "failed": "EACCES", "code": "io"}},
            {"seq": 8, "kind": "drift.reverted", "data": {"path": "skills/x/SKILL.md", "restored": true}},
            {"seq": 7, "kind": "drift.reverted", "data": {"failed": "missing", "code": "system_skills_missing"}},
            {"seq": 6, "kind": "drift.reverted", "data": {"path": "mcp.json", "failed": "EACCES", "code": "io"}},
        ], "next": {}}),
    ));
    let (server, seen) = serve_recording(routes.clone());
    let path = bin();
    let output = doctor(&server.path, path.path(), &["doctor"]);
    assert_eq!(output.status.code(), Some(8));
    let stdout = text(&output.stdout);
    let line = stdout
        .lines()
        .find(|line| line.starts_with("✘ drift "))
        .unwrap_or_else(|| panic!("no failed drift in {stdout}"));
    assert!(line.contains("2 protected place(s)"), "{line}");
    assert!(
        line.contains("the most recent recorded failures: mcp.json, system_skills_missing."),
        "{line}"
    );
    assert!(!line.contains("SKILL.md"), "only failures: {line}");
    assert!(!line.contains("may hold more"), "{line}");
    // One scan period (30 s) before the start, to the second: the round
    // that escalated audits its failures just before `since` is set.
    assert!(
        line.contains("andromeda audit query --kind drift.reverted --since 2026-12-20T08:59:30Z"),
        "{line}"
    );
    let asked = seen.lock().unwrap().clone();
    let audit: Vec<&String> = asked
        .iter()
        .filter(|uri| uri.starts_with("/v2/audit?") && uri.contains("kind=drift.reverted"))
        .collect();
    assert_eq!(audit.len(), 1, "{asked:?}");
    for part in [
        "kind=drift.reverted",
        "since=2026-12-20T08%3A59%3A30Z",
        "limit=200",
    ] {
        assert!(
            audit[0].split(['?', '&']).any(|p| p == part),
            "{part} in {}",
            audit[0]
        );
    }
    assert!(line.contains("rescue fix-perms"), "{line}");
    assert!(line.contains("andromeda change propose --from"), "{line}");
    let output = doctor(&server.path, path.path(), &["--json", "doctor"]);
    assert_eq!(output.status.code(), Some(8));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status_of(&checks(&report), "drift"), "fail");

    routes[0].2["drift"]["unreverted"] = json!(0);
    routes[0].2["drift"]["truncated"] = json!(3);
    let server = serve(routes);
    let output = doctor(&server.path, path.path(), &["doctor"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "a warning: {}",
        text(&output.stdout)
    );
    assert!(
        text(&output.stdout).contains("! drift "),
        "{}",
        text(&output.stdout)
    );
}

/// The audit's strings are daemon text too: sanitized (#381 re-review S4).
/// A cut-short answer says the audit may hold more; one that cannot be
/// read (403, 404) leaves the count alone, still a failure.
#[test]
fn drift_failure_names_are_sanitized_and_fall_back_to_the_count() {
    let mut routes = complete();
    routes[0].2["drift"] = json!({"escalated": true, "since": "2026-12-20T09:00:00Z",
        "unreverted": 2, "truncated": 0, "checked_at": chrono::Utc::now().to_rfc3339(),
        "interval_seconds": 30, "adoption_held": null, "adoption_held_since": null});
    // Each case's audit answer replaces factory_update's.
    routes.retain(|(path, ..)| *path != "/v2/audit");
    let path = bin();
    let line_of = |stdout: &str| {
        stdout
            .lines()
            .find(|line| line.starts_with("✘ drift "))
            .unwrap_or_else(|| panic!("no failed drift in {stdout}"))
            .to_owned()
    };

    let mut hostile = routes.clone();
    hostile.push((
        "/v2/audit",
        StatusCode::OK,
        json!({"records": [
            {"seq": 2, "kind": "drift.reverted", "data": {"path": "x\u{1b}[2Jy", "failed": "e"}},
            {"seq": 1, "kind": "drift.reverted", "data": {"failed": "e", "code": "c\u{202e}d"}},
        ], "next": {"before_seq": 1}}),
    ));
    let server = serve(hostile);
    let output = doctor(&server.path, path.path(), &["doctor"]);
    assert_eq!(output.status.code(), Some(8));
    let stdout = text(&output.stdout);
    assert!(
        !stdout.contains('\u{1b}') && !stdout.contains('\u{202e}'),
        "{stdout:?}"
    );
    let line = line_of(&stdout);
    assert!(line.contains("x\\x1b[2Jy"), "{line}");
    assert!(line.contains("(the audit may hold more)"), "{line}");

    for status in [StatusCode::FORBIDDEN, StatusCode::NOT_FOUND] {
        let mut unreadable = routes.clone();
        unreadable.push((
            "/v2/audit",
            status,
            json!({"error": "forbidden", "message": "not for this principal"}),
        ));
        let server = serve(unreadable);
        let output = doctor(&server.path, path.path(), &["doctor"]);
        assert_eq!(output.status.code(), Some(8), "{status}");
        let line = line_of(&text(&output.stdout));
        assert!(
            line.contains("2 protected place(s) could not be put back or checked."),
            "{line}"
        );
        assert!(!line.contains("recorded failures"), "{line}");
    }
}

/// Release item 57: a tool home the executor cannot use fails doctor
/// (exit 8), naming why and the way out; `--json` says fail.
#[test]
fn a_missing_tool_home_fails() {
    let mut routes = complete();
    routes[0].2["executor"] = json!({"open": true, "tool_home": "missing"});
    let server = serve(routes);
    let path = bin();
    let output = doctor(&server.path, path.path(), &["doctor"]);
    assert_eq!(output.status.code(), Some(8));
    let stdout = text(&output.stdout);
    let line = stdout
        .lines()
        .find(|line| line.starts_with("✘ tool_home "))
        .unwrap_or_else(|| panic!("no failed tool_home in {stdout}"));
    assert!(line.contains("is missing"), "{line}");
    assert!(line.contains("503 tool_home_unavailable"), "{line}");
    assert!(
        line.contains("andromeda-init creates it, owned by agent, mode 0700"),
        "{line}"
    );
    // #494 re-review: init runs at container start (andromeda-prepare.service
    // in a VM), not with andromedad; the manual step runs as agent, not root.
    assert!(line.contains("restart the container"), "{line}");
    assert!(line.contains("andromeda-prepare.service"), "{line}");
    assert!(line.contains("sudo -u agent mkdir -m 0700"), "{line}");
    assert!(!line.contains("install -d"), "{line}");
    let output = doctor(&server.path, path.path(), &["--json", "doctor"]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status_of(&checks(&report), "tool_home"), "fail");
}

/// Today's main daemon sends `executor: {open: true}` with no `tool_home`
/// (#494 review): an andromedad older than release item 57, a warning
/// (doctor exits 0), never a skip the container boot test would reject.
#[test]
fn an_andromedad_without_the_tool_home_field_warns() {
    let mut routes = complete();
    routes[0].2["executor"] = json!({"open": true});
    let server = serve(routes);
    let path = bin();
    let output = doctor(&server.path, path.path(), &["doctor"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stdout));
    let stdout = text(&output.stdout);
    let line = stdout
        .lines()
        .find(|line| line.starts_with("! tool_home "))
        .unwrap_or_else(|| panic!("no warned tool_home in {stdout}"));
    assert!(line.contains("older than release item 57"), "{line}");
}

/// #245 review: a 401 from /v2/health is the caller's identity, explained
/// as for any command (T10 §4.3); the daemon did answer. The JSON keeps
/// every key, null.
#[test]
fn an_unknown_caller_is_explained() {
    let server = serve(vec![(
        "/v2/health",
        StatusCode::UNAUTHORIZED,
        json!({"error": "principal_unknown", "message": "no principal for this uid"}),
    )]);
    let path = bin();
    let output = doctor(&server.path, path.path(), &["doctor"]);
    assert_eq!(output.status.code(), Some(8));
    let stdout = text(&output.stdout);
    assert!(stdout.contains("✔ daemon"), "{stdout}");
    assert!(stdout.contains("✘ identity"), "{stdout}");
    assert!(
        stdout.contains("does not recognize the current identity"),
        "{stdout}"
    );
    let json = doctor(&server.path, path.path(), &["--json", "doctor"]);
    let report: Value = serde_json::from_slice(&json.stdout).unwrap();
    for key in ["health", "whoami", "posture", "services", "providers"] {
        assert_eq!(report.get(key), Some(&Value::Null), "{key}");
    }
}

/// #245 review: every string andromedad sends is sanitized: principals,
/// degraded codes, service names, provider ids; and `--probe`'s report,
/// whose strings come back as `\uXXXX` (still JSON) where a terminal would
/// act on them: CSI (U+009B), DEL, bidi overrides, zero-width, U+2028.
#[test]
fn every_daemon_string_is_sanitized() {
    let mut routes = complete();
    let evil = "x\u{1b}[2Jy";
    for (path, _, body) in &mut routes {
        match *path {
            // The one daemon string drift's message shows (#381 review M5).
            "/v2/health" => {
                body["drift"] = json!({"escalated": true, "since": evil, "unreverted": 1,
                    "truncated": 0, "checked_at": null, "interval_seconds": 30});
                body["executor"] = json!({"open": true, "tool_home": evil});
            }
            "/v2/whoami" => body["principal"] = json!(evil),
            "/v2/posture" => {
                body["posture"]["boundary"] = json!(evil);
                body["posture"]["degraded"] = json!([{"code": evil, "message": evil}]);
            }
            "/v2/services" => {
                body["services"] = json!([{"name": evil, "critical": false, "state": evil}]);
            }
            "/v2/models/providers" => {
                body["providers"] = json!([{"id": evil, "enabled": true, "secret_present": true,
                    "last_probe": {"ok": false}}]);
            }
            "/v2/harness" => *body = harness(&[lisa_item("mcp.json", Some(&[evil]), "")]),
            "/v2/audit" => {
                *body = audit_page(
                    vec![activated(
                        9,
                        json!({"generation": 3, "source": "factory_update", "overlay": "kept",
                               "overlay_dropped": null, "conflicts": 1,
                               "conflict_paths": [evil], "conflicts_unlisted": 0}),
                    )],
                    None,
                );
            }
            _ => {}
        }
    }
    let server = serve(routes);
    let path = bin();
    let output = doctor(&server.path, path.path(), &["doctor"]);
    let stdout = text(&output.stdout);
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    assert!(stdout.contains("x\\x1b[2Jy"), "{stdout}");

    let hostile = "a\u{9b}2J\u{7f}b\u{202e}c\u{200b}d\u{2028}e\u{1b}f";
    let mut routes = complete();
    routes[2].2["report"]["notes"] = json!([hostile]);
    let server = serve(routes);
    let output = doctor(&server.path, path.path(), &["doctor", "--probe"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    for c in [
        '\u{9b}', '\u{7f}', '\u{202e}', '\u{200b}', '\u{2028}', '\u{1b}',
    ] {
        assert!(!stdout.contains(c), "{c:?} in {stdout:?}");
    }
    assert!(
        stdout.contains("\\u009b") && stdout.contains("\\u202e"),
        "{stdout}"
    );
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["notes"][0], hostile, "the same JSON");
}

/// `doctor --probe` (T10 §4.6.2): the operator gets T07's environment
/// report whole, as andromedad collected it, and nothing else; `--json`
/// the same document.
#[test]
fn probe_prints_the_operators_environment_report() {
    let server = serve(complete());
    let path = bin();
    for args in [&["doctor", "--probe"][..], &["--json", "doctor", "--probe"]] {
        let output = doctor(&server.path, path.path(), args);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report, posture()["report"], "{args:?}");
    }
}

/// The report can name host users in mount roots: another principal does
/// not get it (exit 4); for the operator, a posture with no report yet
/// is not an empty report (exit 1); nor is an andromedad without the
/// route (exit 1). Without andromedad there is no report at all (exit 3):
/// the CLI alone lacks the helper's sandbox facts. `--strict` belongs to
/// the checks.
#[test]
fn probe_refuses_what_it_cannot_show() {
    let path = bin();
    let mut routes = complete();
    routes[1].2 = json!({"principal": "agent", "uid": 1002, "listener": "control"});
    routes[2].2 = json!({"posture": posture()["posture"].clone()});
    let server = serve(routes);
    let output = doctor(&server.path, path.path(), &["doctor", "--probe"]);
    assert_eq!(output.status.code(), Some(4), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("only the operator and the host"));
    assert!(text(&output.stderr).contains("agent"));
    assert_eq!(text(&output.stdout), "");

    let mut routes = complete();
    routes[2].2 = json!({"posture": posture()["posture"].clone(), "report": null});
    let server = serve(routes);
    let output = doctor(&server.path, path.path(), &["doctor", "--probe"]);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("no environment report yet"));
    assert_eq!(text(&output.stdout), "");

    let server = serve(today());
    let output = doctor(&server.path, path.path(), &["doctor", "--probe"]);
    assert_eq!(output.status.code(), Some(7), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("does not serve GET /v2/posture"));

    // A `whoami` that fails is that failure, not a refusal (exit 4).
    let mut routes = complete();
    routes[1].1 = axum::http::StatusCode::INTERNAL_SERVER_ERROR;
    routes[1].2 = json!({"error": "internal_error", "message": "boom"});
    routes[2].2 = json!({"posture": posture()["posture"].clone()});
    let server = serve(routes);
    let output = doctor(&server.path, path.path(), &["doctor", "--probe"]);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));

    let nowhere = tempfile::TempDir::new().unwrap();
    let output = doctor(
        &nowhere.path().join("andromedad.sock"),
        path.path(),
        &["doctor", "--probe"],
    );
    assert_eq!(output.status.code(), Some(3), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("andromedad does not answer"));
    assert_eq!(text(&output.stdout), "", "no report of the CLI's own");

    let output = doctor(
        &server.path,
        path.path(),
        &["doctor", "--probe", "--strict"],
    );
    assert_eq!(output.status.code(), Some(2));
}

/// Budgets as T17 writes them, with a 2-second window so the test is quick.
const BUDGETS: &str = r#"
schema = 1
calibrated = false

[limits]
cpus = 2
memory_bytes = 6442450944

[idle.cli]
settle_seconds = 60
window_seconds = 2
interval_seconds = 1
cpu_percent_of_one_core = 1.0
working_set_bytes = 629145600
groups = [
  { name = "kernel", pss_bytes = 52428800 },
  { name = "tool", pss_bytes = 0 },
]

[startup]
container_cli_seconds = 5

[latency]
authorize_p99_ms = 5
"#;

/// A healthy, idle andromedad for `--footprint`: up for long enough, no
/// tool process, no recent model request, and the services' numbers.
fn measurable(working_set: u64, tools: u64) -> Vec<(&'static str, StatusCode, Value)> {
    let mut routes = complete();
    routes[0].2["uptime_seconds"] = json!(7980);
    routes[0].2["started_at"] = json!("2026-12-03T13:08:02Z");
    routes[0].2["image"] = json!({"profile": "cli", "form": "container"});
    let services = routes
        .iter_mut()
        .find(|(path, ..)| *path == "/v2/services")
        .unwrap();
    services.2 = json!({
        "services": [{"name": "lisa", "critical": true, "state": "ready",
            "started_at": "2026-12-03T13:08:03Z", "ready_at": "2026-12-03T13:08:05.400Z"}],
        "components": [{"name": "spawner", "state": "ready", "backend": "linux-landlock"}],
        "groups": [{"group": "kernel", "processes": 1, "memory_bytes": 38_797_312, "cpu_seconds": 21.7},
                   {"group": "tool", "processes": tools, "memory_bytes": 0, "cpu_seconds": 0.0}],
        "limits": {"memory_limit_bytes": 6_442_450_944_u64, "cpu_limit_millis": 2000,
                   "working_set_bytes": working_set},
        "latency": {"since_start": {"authorize": {"count": 9822, "p99_ms": 3.1}}}});
    // The idle check's audit, in place of factory_update's (which then
    // finds no record and skips).
    routes.retain(|(path, ..)| *path != "/v2/audit");
    routes.push((
        "/v2/audit",
        StatusCode::OK,
        json!({"records": [], "next": null, "scanned_limit_hit": false, "tail_seq": 3}),
    ));
    routes
}

fn budgets_file(dir: &Path) -> PathBuf {
    let path = dir.join("budgets.toml");
    std::fs::write(&path, BUDGETS).unwrap();
    path
}

fn items(report: &Value) -> Vec<(String, String, Option<String>)> {
    report["footprint"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["name"].as_str().unwrap().to_owned(),
                item["status"].as_str().unwrap().to_owned(),
                item["note"].as_str().map(str::to_owned),
            )
        })
        .collect()
}

/// F06 §3.10 without root: PSS is skipped ("needs root"), never passed;
/// the working set, CPU, authorization p99 and startup are judged from
/// andromedad's numbers over the window.
#[test]
fn footprint_without_root_judges_what_andromedad_reports() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let server = serve(measurable(288 << 20, 0));
    let bin = bin();
    let budgets = budgets_file(bin.path());
    let budgets = budgets.to_str().unwrap();
    let output = doctor(
        &server.path,
        bin.path(),
        &["--json", "doctor", "--footprint", "--budgets", budgets],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["footprint"]["idle"], true);
    assert_eq!(report["footprint"]["window_seconds"], 2);
    assert_eq!(
        items(&report),
        [
            (
                "kernel_pss".into(),
                "skip".into(),
                Some("needs_root".into())
            ),
            ("tool_pss".into(), "skip".into(), Some("needs_root".into())),
            ("working_set".into(), "pass".into(), Some("headroom".into())),
            ("idle_cpu".into(), "pass".into(), None),
            (
                "authorize_p99".into(),
                "pass".into(),
                Some("samples".into())
            ),
            (
                "startup".into(),
                "pass".into(),
                Some("excludes_runtime".into())
            ),
        ]
    );
    assert_eq!(report["footprint"]["items"][2]["measured"], 288 << 20);
    assert_eq!(report["footprint"]["items"][5]["measured"], 3.4);
    // The whole object, as `--json` gives it.
    assert_eq!(
        report["footprint"],
        json!({"profile": "cli", "form": "container", "machine_memory_bytes": 6_442_450_944_u64,
            "idle": true, "window_seconds": 2, "calibrated": false, "items": [
            {"name": "kernel_pss", "measured": null, "budget": 52_428_800, "unit": "bytes",
             "status": "skip", "note": "needs_root"},
            {"name": "tool_pss", "measured": null, "budget": 0, "unit": "bytes",
             "status": "skip", "note": "needs_root"},
            {"name": "working_set", "measured": 288 << 20, "budget": 629_145_600, "unit": "bytes",
             "status": "pass", "note": "headroom"},
            {"name": "idle_cpu", "measured": 0.0, "budget": 1.0, "unit": "percent",
             "status": "pass", "note": null},
            {"name": "authorize_p99", "measured": 3.1, "budget": 5.0, "unit": "ms",
             "status": "pass", "note": "samples"},
            {"name": "startup", "measured": 3.4, "budget": 5.0, "unit": "seconds",
             "status": "pass", "note": "excludes_runtime"}]})
    );
    // Skipped items are skips in the checks, which `--strict` counts.
    let listed = checks(&report);
    assert_eq!(status_of(&listed, "footprint.kernel_pss"), "skip");
    assert_eq!(status_of(&listed, "footprint.tool_pss"), "skip");
    assert!(
        !listed
            .iter()
            .any(|(name, status)| name.starts_with("footprint") && status != "skip")
    );

    let output = doctor(
        &server.path,
        bin.path(),
        &["doctor", "--footprint", "--budgets", budgets],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains(
            "Footprint · profile cli · container · budget limits 2 CPUs / 6.0 GiB · this machine \
             6.0 GiB · idle ✔ · window 2 s"
        ),
        "{stdout}"
    );
    assert!(stdout.contains("kernel PSS"), "{stdout}");
    assert!(stdout.contains("- (needs root)"), "{stdout}");
    assert!(stdout.contains("288.0 MiB"), "{stdout}");
    assert!(text(&output.stderr).contains("measuring the footprint for 2 s"));
}

/// Over budget: a failed `footprint.<name>` check, exit 8.
#[test]
fn a_footprint_over_budget_fails() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let server = serve(measurable(700 << 20, 0));
    let bin = bin();
    let budgets = budgets_file(bin.path());
    let output = doctor(
        &server.path,
        bin.path(),
        &[
            "--json",
            "doctor",
            "--footprint",
            "--budgets",
            budgets.to_str().unwrap(),
        ],
    );
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status_of(&checks(&report), "footprint.working_set"), "fail");
    let check = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "footprint.working_set")
        .unwrap();
    assert_eq!(
        check["message"],
        "working set is 700.0 MiB, over its budget (≤ 600.0 MiB)"
    );
}

/// Not idle (a tool process): one sample, every item that needs idle
/// skipped, never failed.
#[test]
fn a_busy_machine_is_not_judged() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let server = serve(measurable(900 << 20, 1));
    let bin = bin();
    let budgets = budgets_file(bin.path());
    let output = doctor(
        &server.path,
        bin.path(),
        &[
            "--json",
            "doctor",
            "--footprint",
            "--budgets",
            budgets.to_str().unwrap(),
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["footprint"]["idle"], false);
    assert_eq!(report["footprint"]["window_seconds"], 0);
    let items = items(&report);
    assert_eq!(
        items[2],
        ("working_set".into(), "skip".into(), Some("not_idle".into()))
    );
    assert_eq!(items[3].2.as_deref(), Some("not_idle"));
    assert_eq!(report["footprint"]["items"][2]["measured"], 900 << 20);
    assert!(!text(&output.stderr).contains("measuring the footprint"));
}

/// Budgets that cannot be read: a warning (8 under `--strict`), nothing
/// measured. `--budgets` needs `--footprint`.
#[test]
fn unreadable_budgets_are_a_warning() {
    let server = serve(measurable(288 << 20, 0));
    let bin = bin();
    let output = doctor(
        &server.path,
        bin.path(),
        &[
            "--json",
            "doctor",
            "--footprint",
            "--budgets",
            "/nonexistent/budgets.toml",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status_of(&checks(&report), "footprint"), "warn");
    assert_eq!(report["footprint"], Value::Null);
    let output = doctor(
        &server.path,
        bin.path(),
        &[
            "doctor",
            "--strict",
            "--footprint",
            "--budgets",
            "/nonexistent/budgets.toml",
        ],
    );
    assert_eq!(output.status.code(), Some(8));
    let output = doctor(&server.path, bin.path(), &["doctor", "--budgets", "/x"]);
    assert_eq!(output.status.code(), Some(2));
}

/// ADR 0007 (#285 review): when idle cannot be told (no audit answer), or
/// andromedad has just started, nothing that needs idle is judged, and
/// `--strict` fails on those skips.
#[test]
fn unknown_or_settling_idle_is_not_judged() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let bin = bin();
    let budgets = budgets_file(bin.path());
    let budgets = budgets.to_str().unwrap();
    let mut routes = measurable(288 << 20, 0);
    routes.retain(|(path, ..)| *path != "/v2/audit");
    let server = serve(routes);
    let output = doctor(
        &server.path,
        bin.path(),
        &["--json", "doctor", "--footprint", "--budgets", budgets],
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["footprint"]["idle"], Value::Null);
    let listed = items(&report);
    assert_eq!(
        listed[2],
        (
            "working_set".into(),
            "skip".into(),
            Some("idle_unknown".into())
        )
    );
    assert_eq!(listed[3].2.as_deref(), Some("idle_unknown"));
    let strict = doctor(
        &server.path,
        bin.path(),
        &["doctor", "--strict", "--footprint", "--budgets", budgets],
    );
    assert_eq!(strict.status.code(), Some(8));

    let mut routes = measurable(288 << 20, 0);
    routes[0].2["uptime_seconds"] = json!(10);
    let server = serve(routes);
    let output = doctor(
        &server.path,
        bin.path(),
        &["--json", "doctor", "--footprint", "--budgets", budgets],
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(items(&report)[2].2.as_deref(), Some("settling"));
}

/// The blocking item of the #285 review, each signal: a model request in
/// the last minute is busy; one that shows up while the window runs is
/// busy too; no audit and no services, no uptime, or services without a
/// `tool` group, is unknown. Nothing that needs idle is judged.
#[test]
fn every_idle_signal_counts() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let bin = bin();
    let budgets = budgets_file(bin.path());
    let budgets = budgets.to_str().unwrap();
    let request = json!({"records": [{"seq": 9, "kind": "model.request"}], "next": null,
        "scanned_limit_hit": false, "tail_seq": 9});
    let none = json!({"records": [], "next": null, "scanned_limit_hit": false, "tail_seq": 3});
    let run = |server: &Server| -> Value {
        let output = doctor(
            &server.path,
            bin.path(),
            &["--json", "doctor", "--footprint", "--budgets", budgets],
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };

    let server = serve_with_audit(measurable(288 << 20, 0), vec![request.clone()]);
    let report = run(&server);
    assert_eq!(report["footprint"]["idle"], false);
    assert_eq!(items(&report)[2].2.as_deref(), Some("not_idle"));
    assert_eq!(report["footprint"]["window_seconds"], 0);

    // Quiet when asked first, a request by the end of the window.
    let server = serve_with_audit(measurable(288 << 20, 0), vec![none, request]);
    let report = run(&server);
    assert_eq!(report["footprint"]["idle"], false, "{report}");
    assert_eq!(report["footprint"]["window_seconds"], 2);
    assert_eq!(items(&report)[2].2.as_deref(), Some("not_idle"));

    let mut neither = measurable(288 << 20, 0);
    neither.retain(|(path, ..)| *path != "/v2/audit" && *path != "/v2/services");
    let mut no_uptime = measurable(288 << 20, 0);
    no_uptime[0].2["uptime_seconds"] = Value::Null;
    let mut no_tool_group = measurable(288 << 20, 0);
    for (path, _, body) in &mut no_tool_group {
        if *path == "/v2/services" {
            body["groups"]
                .as_array_mut()
                .unwrap()
                .retain(|group| group["group"] != "tool");
        }
    }
    for (case, routes) in [
        ("no audit, no services", neither),
        ("no uptime", no_uptime),
        ("no tool group", no_tool_group),
    ] {
        let report = run(&serve(routes));
        assert_eq!(report["footprint"]["idle"], Value::Null, "{case}");
        assert_eq!(
            items(&report)[2].2.as_deref(),
            Some("idle_unknown"),
            "{case}"
        );
    }
}

/// #285 review: the headroom is the machine's limit less the working
/// set, and the header names the machine's limit beside the budget's.
#[test]
fn the_headroom_is_the_machines() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let mut routes = measurable(288 << 20, 0);
    for (path, _, body) in &mut routes {
        if *path == "/v2/services" {
            body["limits"]["memory_limit_bytes"] = json!(2_u64 << 30);
        }
    }
    let server = serve(routes);
    let bin = bin();
    let budgets = budgets_file(bin.path());
    let output = doctor(
        &server.path,
        bin.path(),
        &[
            "doctor",
            "--footprint",
            "--budgets",
            budgets.to_str().unwrap(),
        ],
    );
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains("budget limits 2 CPUs / 6.0 GiB · this machine 2.0 GiB"),
        "{stdout}"
    );
    assert!(stdout.contains("1.7 GiB left"), "{stdout}");
}

/// `--footprint` with an andromedad that fails before health: the report
/// has `"footprint": null`, not a missing key.
#[test]
fn an_unmeasured_footprint_is_null() {
    let server = serve(vec![(
        "/v2/health",
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({"error": "internal_error", "message": "x"}),
    )]);
    let bin = bin();
    let budgets = budgets_file(bin.path());
    let output = doctor(
        &server.path,
        bin.path(),
        &[
            "--json",
            "doctor",
            "--footprint",
            "--budgets",
            budgets.to_str().unwrap(),
        ],
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        report.as_object().unwrap().contains_key("footprint"),
        "{report}"
    );
    assert_eq!(report["footprint"], Value::Null);
}

/// `complete()` with `/v2/audit` answering `status` and `body`.
fn with_audit(status: StatusCode, body: Value) -> Vec<(&'static str, StatusCode, Value)> {
    let mut routes = complete();
    routes.retain(|(path, _, _)| *path != "/v2/audit");
    routes.push(("/v2/audit", status, body));
    routes
}

/// `routes` with health's current generation set to `current`.
fn with_current(
    mut routes: Vec<(&'static str, StatusCode, Value)>,
    current: u64,
) -> Vec<(&'static str, StatusCode, Value)> {
    for (path, _, body) in &mut routes {
        if *path == "/v2/health" {
            body["generation"]["current"] = json!(current);
        }
    }
    routes
}

/// `factory_update`'s status and message from `--json doctor`, and its
/// human line.
fn factory_check(server: &Server) -> (String, String, String) {
    let path = bin();
    let output = doctor(&server.path, path.path(), &["--json", "doctor"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let check = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "factory_update")
        .unwrap_or_else(|| panic!("{report}"))
        .clone();
    let human = text(&doctor(&server.path, path.path(), &["doctor"]).stdout);
    let line = human
        .lines()
        .find(|l| l.contains(" factory_update "))
        .unwrap_or_else(|| panic!("{human}"))
        .to_owned();
    (
        check["status"].as_str().unwrap().to_owned(),
        check["message"].as_str().unwrap().to_owned(),
        line,
    )
}

/// Release item 30 (F06 §3.1): the latest image update's record says
/// which files kept the overlay's content over a newer factory version;
/// doctor warns and names them. A dropped overlay is said as that, not as
/// kept files.
#[test]
fn factory_update_names_the_files_the_overlay_kept() {
    let mut paths = vec![json!("andromeda:models/routes.toml")];
    paths.extend((1..32).map(|n| json!(format!("lisa:skills/s{n:02}/SKILL.md"))));
    // A change (generation 9) came after the update: said as history.
    let server = serve(with_current(
        with_audit(
            StatusCode::OK,
            audit_page(
                vec![
                    activated(90, json!({"generation": 9, "source": "change"})),
                    activated(
                        80,
                        json!({"generation": 8, "previous": 7, "source": "factory_update",
                           "overlay_dropped": null, "conflicts": 34, "conflict_paths": paths,
                           "conflicts_unlisted": 2}),
                    ),
                    activated(
                        40,
                        json!({"generation": 4, "source": "factory_update",
                           "overlay_dropped": null, "conflicts": 0, "conflict_paths": [],
                           "conflicts_unlisted": 0}),
                    ),
                ],
                None,
            ),
        ),
        9,
    ));
    let (status, message, line) = factory_check(&server);
    assert_eq!(status, "warn", "{message}");
    for part in [
        "the image update to generation 8 kept the overlay's content in 34 file(s)",
        "andromeda:models/routes.toml, lisa:skills/s01/SKILL.md",
        "lisa:skills/s31/SKILL.md and 2 more",
        "that was then: generation 9 is current now",
        "rescue reset-routes",
    ] {
        assert!(message.contains(part), "{part}: {message}");
    }
    assert!(!message.contains("may count files"), "{message}");
    assert!(line.starts_with("! factory_update "), "{line}");

    // Still current, and counted without an earlier factory list (#410).
    let server = serve(with_current(
        with_audit(
            StatusCode::OK,
            audit_page(
                vec![activated(
                    80,
                    json!({"generation": 8, "source": "factory_update", "overlay": "kept",
                           "overlay_dropped": null, "conflicts": 1,
                           "conflict_paths": ["andromeda:models/routes.toml"],
                           "conflicts_unlisted": 0, "conflicts_exact": false}),
                )],
                None,
            ),
        ),
        8,
    ));
    let (status, message, _) = factory_check(&server);
    assert_eq!(status, "warn", "{message}");
    assert!(
        message.contains("may count files it did not change"),
        "{message}"
    );
    assert!(!message.contains("is current now"), "{message}");

    let server = serve(with_audit(
        StatusCode::OK,
        audit_page(
            vec![activated(
                80,
                json!({"generation": 8, "previous": 7, "source": "factory_update",
                       "overlay": "dropped", "overlay_dropped": "harness.toml: unknown key",
                       "conflicts": 0, "conflict_paths": [], "conflicts_unlisted": 0}),
            )],
            None,
        ),
    ));
    let (status, message, _) = factory_check(&server);
    assert_eq!(status, "warn", "{message}");
    assert!(
        message.contains("dropped the overlay")
            && message.contains("harness.toml: unknown key")
            && message.contains("still in generation 7"),
        "{message}"
    );
    assert!(!message.contains("keep the overlay's content"), "{message}");
}

/// The other outcomes: a record from before release item 30 is skipped;
/// only the first start, or nothing, passes as no image update; an update
/// that kept nothing passes; 404 and 403 skip as for any endpoint.
#[test]
fn factory_update_without_kept_files() {
    for (records, status, part) in [
        (
            vec![activated(
                80,
                json!({"generation": 8, "source": "factory_update", "overlay_dropped": null}),
            )],
            "skip",
            "does not record what an image update kept",
        ),
        (
            vec![
                activated(20, json!({"generation": 2, "source": "change"})),
                activated(
                    1,
                    json!({"generation": 1, "source": "factory", "overlay": "kept", "overlay_dropped": null,
                           "conflicts": 0, "conflict_paths": [], "conflicts_unlisted": 0}),
                ),
            ],
            "pass",
            "no image update recorded",
        ),
        // Records run out before the first start: pruned, so unknown.
        (vec![], "skip", "older records were pruned"),
        (
            vec![activated(20, json!({"generation": 2, "source": "change"}))],
            "skip",
            "older records were pruned",
        ),
        (
            vec![activated(
                80,
                json!({"generation": 8, "source": "factory_update", "overlay": "kept",
                       "overlay_dropped": null, "conflicts": 0, "conflict_paths": [], "conflicts_unlisted": 0}),
            )],
            "pass",
            "(generation 8) kept no overlay over a file it changed",
        ),
    ] {
        let server = serve(with_audit(StatusCode::OK, audit_page(records, None)));
        let (got, message, _) = factory_check(&server);
        assert_eq!(got, status, "{message}");
        assert!(message.contains(part), "{part}: {message}");
    }

    for (code, part) in [
        (StatusCode::NOT_FOUND, "does not report it yet"),
        (StatusCode::FORBIDDEN, "not shown to the operator principal"),
    ] {
        let server = serve(with_audit(code, json!({"error": "x", "message": "x"})));
        let (got, message, _) = factory_check(&server);
        assert_eq!(got, "skip", "{message}");
        assert!(message.contains(part), "{part}: {message}");
    }
}

/// A viewer's records carry `source`, `overlay` and the counts, never
/// the paths or the reason (F06 §3.7, #410): doctor warns with the count,
/// names no path, and says the operator's doctor does; a dropped overlay
/// is said as dropped, without its reason.
#[test]
fn factory_update_for_a_viewer_is_the_count_only() {
    let viewer = |update: Value| {
        let mut routes = with_audit(
            StatusCode::OK,
            audit_page(
                vec![
                    json!({"seq": 90, "kind": "generation.activated", "summary": null,
                           "redacted": true, "data": {"generation": 9, "kind": "change"}}),
                    json!({"seq": 80, "kind": "generation.activated", "summary": null,
                           "redacted": true, "data": update}),
                ],
                None,
            ),
        );
        for (path, _, body) in &mut routes {
            if *path == "/v2/whoami" {
                body["principal"] = json!("viewer");
            }
        }
        serve(routes)
    };
    let server = viewer(
        json!({"generation": 8, "source": "factory_update", "overlay": "dropped",
                               "conflicts": 0, "conflicts_unlisted": 0}),
    );
    let (status, message, _) = factory_check(&server);
    assert_eq!(status, "warn", "{message}");
    assert!(
        message.contains(
            "dropped the overlay, which did not pass the check on the new factory layer;"
        ),
        "no reason for a viewer: {message}"
    );
    assert!(message.contains("an earlier generation"), "{message}");

    let server = viewer(
        json!({"generation": 8, "source": "factory_update", "overlay": "kept",
                               "conflicts": 3, "conflicts_unlisted": 0}),
    );
    let (status, message, _) = factory_check(&server);
    assert_eq!(status, "warn", "{message}");
    assert!(
        message.contains("generation 8") && message.contains("3 file(s)"),
        "{message}"
    );
    assert!(
        message.contains("operator's `andromeda doctor`"),
        "{message}"
    );
    assert!(
        !message.contains("andromeda:") && !message.contains("lisa:"),
        "{message}"
    );
}

/// The latest image update may be older than a page: doctor follows
/// `next.before_seq`, newest first, and reads at most 5 pages of 1000.
#[test]
fn factory_update_pages_back_for_the_latest_image_update() {
    use std::sync::{Arc, Mutex};
    let serve_pages = |found_on: Option<&'static str>| {
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let log = Arc::clone(&seen);
        let mut routes = complete();
        routes.retain(|(path, _, _)| *path != "/v2/audit");
        let app = router(routes).route(
            "/v2/audit",
            get(
                move |axum::extract::RawQuery(query): axum::extract::RawQuery| {
                    let log = Arc::clone(&log);
                    async move {
                        let query = query.unwrap_or_default();
                        log.lock().unwrap().push(query.clone());
                        let body = if found_on.is_some_and(|cursor| query.contains(cursor)) {
                            audit_page(
                                vec![activated(
                                    12,
                                    json!({"generation": 5, "source": "factory_update", "overlay": "kept",
                                       "overlay_dropped": null, "conflicts": 1,
                                       "conflict_paths": ["andromeda:models/routes.toml"],
                                       "conflicts_unlisted": 0}),
                                )],
                                None,
                            )
                        } else {
                            audit_page(
                                vec![activated(
                                    600,
                                    json!({"generation": 60, "source": "change"}),
                                )],
                                Some(500),
                            )
                        };
                        v2(StatusCode::OK, &body)
                    }
                },
            ),
        );
        (listen(app), seen)
    };

    let (server, seen) = serve_pages(Some("before_seq=500"));
    let (status, message, _) = factory_check(&server);
    assert_eq!(status, "warn", "{message}");
    assert!(message.contains("generation 5"), "{message}");
    let queries = seen.lock().unwrap().clone();
    assert_eq!(
        queries[0], "kind=generation.activated&limit=1000",
        "{queries:?}"
    );
    assert_eq!(
        queries[1], "kind=generation.activated&limit=1000&before_seq=500",
        "{queries:?}"
    );

    let (server, seen) = serve_pages(None);
    let (status, message, _) = factory_check(&server);
    assert_eq!(status, "skip", "{message}");
    assert!(message.contains("latest 5000"), "{message}");
    // Two runs (JSON and human), five pages each.
    assert_eq!(seen.lock().unwrap().len(), 10);
}

/// T11-15 deferred (coordinator, 2026-12-13): doctor names the third-party
/// MCP servers LISA has, and says they run unsandboxed in this version,
/// with LISA's credentials. The factory plugin and Andromeda's tools are
/// not among them; a plugin without a `.mcp.json` (`[]`) adds none; a
/// configuration whose servers the answer does not name (it does not
/// parse, or `mcp.json` on an andromedad from before `mcp_servers`) is
/// said by path; none passes. Unknown is not none (ADR 0007): a plugin the
/// answer says nothing about, or no `components`, skips; a plugin name is
/// sanitized.
#[test]
fn mcp_servers_are_named_and_said_to_run_unsandboxed() {
    let run = |items: Vec<Value>| {
        let mut routes = complete();
        for (path, _, body) in &mut routes {
            if *path == "/v2/harness" {
                *body = harness(&items);
            }
        }
        let server = serve(routes);
        let path = bin();
        let output = doctor(&server.path, path.path(), &["--json", "doctor"]);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let check = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "mcp_servers")
            .unwrap()
            .clone();
        (
            check["status"].as_str().unwrap().to_owned(),
            check["message"].as_str().unwrap().to_owned(),
        )
    };

    let (status, message) = run(vec![]);
    assert_eq!(
        (status.as_str(), message.as_str()),
        ("pass", "no third-party MCP server is configured for LISA")
    );

    let (status, message) = run(vec![
        lisa_item("mcp.json", Some(&["github", "zeta"]), ""),
        lisa_item("plugins/notes", Some(&["notes-db"]), ""),
        lisa_item("plugins/quiet", Some(&[]), ""),
        lisa_item("plugins/broken", None, "plugins/broken/.mcp.json: not JSON"),
    ]);
    assert_eq!(status, "warn", "{message}");
    for part in [
        "3 third-party MCP server(s): github, zeta, notes-db (plugin notes)",
        "also in plugins/broken (servers not named here)",
        "not sandboxed by the executor",
        "LISA's own child with LISA's privileges, network and environment",
        "the model gateway token and LISA_WEB_TOKEN included",
        "`andromeda mcp wrap` (v0.2.x)",
    ] {
        assert!(message.contains(part), "{part}: {message}");
    }
    assert!(
        !message.contains("quiet") && !message.contains("andromeda (plugin"),
        "{message}"
    );

    // An andromedad from before `mcp_servers`: the configuration is said.
    let (status, message) = run(vec![lisa_item("mcp.json", None, "")]);
    assert_eq!(status, "warn", "{message}");
    assert!(
        message.starts_with("LISA has third-party MCP configuration in mcp.json"),
        "{message}"
    );

    // A plugin the answer says nothing about is not "none".
    let (status, message) = run(vec![lisa_item("plugins/old", None, "")]);
    assert_eq!(status, "skip", "{message}");
    assert!(
        message.contains("did not say whether plugins/old"),
        "{message}"
    );
    let (status, message) = run(vec![
        lisa_item("mcp.json", Some(&["github"]), ""),
        lisa_item("plugins/old", None, ""),
    ]);
    assert_eq!(status, "warn", "{message}");
    assert!(
        message.contains("did not say about plugins/old"),
        "{message}"
    );

    // The plugin's name comes from andromedad: sanitized.
    let (_, message) = run(vec![lisa_item("plugins/x\u{1b}[2Jy", Some(&["s"]), "")]);
    assert!(!message.contains('\u{1b}'), "{message}");

    // No `components`: skip, not pass.
    let mut routes = complete();
    for (path, _, body) in &mut routes {
        if *path == "/v2/harness" {
            *body = json!({"generation": 3});
        }
    }
    let server = serve(routes);
    let path = bin();
    let report: Value =
        serde_json::from_slice(&doctor(&server.path, path.path(), &["--json", "doctor"]).stdout)
            .unwrap();
    assert_eq!(status_of(&checks(&report), "mcp_servers"), "skip");

    let mut routes = complete();
    routes.retain(|(path, _, _)| *path != "/v2/harness");
    let server = serve(routes);
    let path = bin();
    let report: Value =
        serde_json::from_slice(&doctor(&server.path, path.path(), &["--json", "doctor"]).stdout)
            .unwrap();
    assert_eq!(status_of(&checks(&report), "mcp_servers"), "skip");
}

/// F04 §6.2.2 check 4(a): from a shell with `no_new_privs` (here a thread
/// that set it, as `--security-opt no-new-privileges` would), every
/// approval decision is refused; `doctor` warns and names the usual
/// causes, never fails. Without the flag the check passes.
#[cfg(target_os = "linux")]
#[test]
fn a_shell_with_no_new_privs_is_warned_that_decisions_are_refused() {
    let server = serve(complete());
    let path = bin();
    let socket = server.path.clone();
    let dir = path.path().to_owned();
    let run = move |no_new_privs: bool, args: &'static [&'static str]| {
        let (socket, dir) = (socket.clone(), dir.clone());
        std::thread::spawn(move || {
            if no_new_privs {
                rustix::thread::set_no_new_privs(true).unwrap();
            }
            doctor(&socket, &dir, args)
        })
        .join()
        .unwrap()
    };
    let output = run(false, &["--json", "doctor"]);
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let own = std::fs::read_to_string("/proc/self/status").unwrap();
    if own.contains("NoNewPrivs:\t1") {
        eprintln!("skipped: this test process runs with no_new_privs");
        return;
    }
    assert_eq!(status_of(&checks(&report), "approval_no_new_privs"), "pass");

    let output = run(true, &["--json", "doctor"]);
    assert_eq!(output.status.code(), Some(0), "a warning, not a failure");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(status_of(&checks(&report), "approval_no_new_privs"), "warn");
    let human = text(&run(true, &["doctor"]).stdout);
    let line = human
        .lines()
        .find(|line| line.contains("approval_no_new_privs"))
        .unwrap_or_else(|| panic!("{human}"));
    for named in [
        "refuses every approval decision",
        "--security-opt no-new-privileges",
        "NoNewPrivileges=",
    ] {
        assert!(line.contains(named), "{line}");
    }
}
