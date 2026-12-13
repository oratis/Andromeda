//! `andromeda doctor` (T10 §4.6.2, F06 §3.1), run as the real binary
//! against a fake andromedad on a real UNIX socket.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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
    let mut app = Router::new();
    for (path, status, body) in routes {
        app = app.route(path, get(move || async move { v2(status, &body) }));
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
        "generation": {"current": 3, "good": 3, "current_tainted": false},
        "approvals": {"pending": 0, "oldest_pending_age_seconds": null},
        "audit": {"writable": true}, "disk": {"home_free_bytes": 44_236_001_280u64}});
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
/// degraded codes, service names, provider ids.
#[test]
fn every_daemon_string_is_sanitized() {
    let mut routes = complete();
    let evil = "x\u{1b}[2Jy";
    for (path, _, body) in &mut routes {
        match *path {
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
            _ => {}
        }
    }
    let server = serve(routes);
    let path = bin();
    let output = doctor(&server.path, path.path(), &["doctor"]);
    let stdout = text(&output.stdout);
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    assert!(stdout.contains("x\\x1b[2Jy"), "{stdout}");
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
