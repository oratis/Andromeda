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
    serve_router(router(routes))
}

fn router(routes: Vec<(&'static str, StatusCode, Value)>) -> Router {
    let mut app = Router::new();
    for (path, status, body) in routes {
        app = app.route(path, get(move || async move { v2(status, &body) }));
    }
    app
}

fn serve_router(app: Router) -> Server {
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
            "generation",
            "approvals",
            "stopped",
            "audit",
            "disk",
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
        (serve_router(app), seen)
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
