//! G-F2, the cli part (T10-20, T10 §4.5, T17 §4.11): every endpoint of
//! andromedad's table that the operator may call has an `andromeda` command
//! that sends it.
//!
//! - **The checklist is the daemon's own table** (`endpoints::ENDPOINTS`,
//!   00 §4.3): every row that admits `Operator`. A row added to the table
//!   without a command here fails `the_table_is_every_operator_endpoint`,
//!   and so does an entry for a row that is gone or not the operator's.
//! - **Each command is run** against a recording andromedad on a socket,
//!   and must send its row's method and path (`{…}` matches one segment).
//!   What the command does with the answer is its own tests' business.
//! - **The exemptions** say why a row has no command in v0.2.0, each from
//!   the document that decides it.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use andromeda_core::Principal;
use andromeda_daemon::endpoints::ENDPOINTS;
use serde_json::{Value, json};

/// One row and the command that sends it.
struct Equivalent {
    method: &'static str,
    path: &'static str,
    /// The command line, after `--socket`. `{dir}` is a directory with one
    /// harness file in it (for `change propose --from`).
    args: &'static [&'static str],
    /// Written to the command's standard input.
    stdin: Option<&'static str>,
    /// Interrupt the command (SIGINT) once its first request is in.
    interrupt: bool,
    /// Answers of its own, before the shared ones: `(method, path, JSON)`.
    answers: &'static [(&'static str, &'static str, &'static str)],
}

const fn run(
    method: &'static str,
    path: &'static str,
    args: &'static [&'static str],
) -> Equivalent {
    Equivalent {
        method,
        path,
        args,
        stdin: None,
        interrupt: false,
        answers: &[],
    }
}

const APPROVAL: &str = "a1b2c3d4-0000-4000-8000-000000000001";
const CHANGE: &str = "c1b2c3d4-0000-4000-8000-000000000002";
const SESSION: &str = "7979a783-3202-4c37-81e0-5504bb5f6049";
const EXEC: &str = "3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10";
const TASK: &str = "c0ffee00-0000-4000-8000-000000000003";
/// The approval's digest, as `approvals approve --digest` takes it.
const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// The operator's rows and their commands (T10 §4.5's table).
const EQUIVALENTS: &[Equivalent] = &[
    run("GET", "/v2/health", &["doctor"]),
    run("GET", "/v2/whoami", &["whoami"]),
    run("GET", "/v2/posture", &["doctor"]),
    run("GET", "/v2/sessions", &["session", "list"]),
    run("GET", "/v2/sessions/{id}", &["session", "show", SESSION]),
    run(
        "POST",
        "/v2/sessions/{id}/close",
        &["session", "close", SESSION, "--yes"],
    ),
    Equivalent {
        method: "POST",
        path: "/v2/exec",
        args: &["exec", "--", "true"],
        stdin: None,
        interrupt: true,
        answers: &[],
    },
    Equivalent {
        method: "POST",
        path: "/v2/exec/{id}/signal",
        args: &["exec", "--", "sleep", "100"],
        stdin: None,
        interrupt: true,
        answers: &[],
    },
    run("GET", "/v2/approvals", &["approvals", "list"]),
    run(
        "GET",
        "/v2/approvals/{id}",
        &["approvals", "show", APPROVAL],
    ),
    run(
        "POST",
        "/v2/approvals/{id}/decide",
        &[
            // `approve` and `deny` both decide; `deny` needs no digest of a
            // kind this CLI checks itself.
            "approvals",
            "deny",
            APPROVAL,
            "--digest",
            DIGEST,
        ],
    ),
    run(
        "POST",
        "/v2/approvals/{id}/cancel",
        &["approvals", "cancel", APPROVAL],
    ),
    run(
        "POST",
        "/v2/changes",
        &[
            "change", "propose", "--from", "{dir}", "--title", "t", "--yes",
        ],
    ),
    run("GET", "/v2/changes", &["change", "list"]),
    run("GET", "/v2/changes/{id}", &["change", "show", CHANGE]),
    run(
        "POST",
        "/v2/changes/{id}/preview",
        &["change", "preview", CHANGE],
    ),
    run(
        "POST",
        "/v2/changes/{id}/apply",
        &["change", "apply", CHANGE, "--yes"],
    ),
    run(
        "POST",
        "/v2/changes/{id}/withdraw",
        &["change", "withdraw", CHANGE, "--yes"],
    ),
    run("GET", "/v2/generations", &["gen", "list"]),
    run("GET", "/v2/generations/{n}", &["gen", "show", "3"]),
    run(
        "GET",
        "/v2/generations/{a}/diff/{b}",
        &["gen", "diff", "2", "3"],
    ),
    run(
        "POST",
        "/v2/generations/rollback",
        &["gen", "rollback", "2", "--yes"],
    ),
    run(
        "POST",
        "/v2/generations/{n}/pin",
        &["gen", "pin", "2", "--yes"],
    ),
    run(
        "POST",
        "/v2/generations/{n}/unpin",
        &["gen", "unpin", "2", "--yes"],
    ),
    run(
        "POST",
        "/v2/generations/{n}/mark-good",
        &["gen", "mark-good", "3", "--yes"],
    ),
    run("GET", "/v2/harness", &["harness", "describe"]),
    run("GET", "/v2/secrets", &["keys", "list"]),
    Equivalent {
        method: "PUT",
        path: "/v2/secrets/{name}",
        args: &["keys", "add", "anthropic", "--stdin", "--no-probe", "--yes"],
        stdin: Some("sk-ant-api03-0123456789abcdefghijklmnopqrstuvwxyz\n"),
        interrupt: false,
        answers: &[],
    },
    run(
        "DELETE",
        "/v2/secrets/{name}",
        &["keys", "rm", "anthropic_api_key", "--yes"],
    ),
    run("GET", "/v2/models/providers", &["doctor"]),
    run("GET", "/v2/models/routes", &["keys", "test", "anthropic"]),
    run("POST", "/v2/models/probe", &["keys", "test", "anthropic"]),
    run("GET", "/v2/usage", &["usage"]),
    run("GET", "/v2/audit", &["audit", "tail"]),
    run("POST", "/v2/audit/export", &["audit", "export", "-"]),
    run("GET", "/v2/services", &["services", "list"]),
    run(
        "POST",
        "/v2/services/{name}/restart",
        &["services", "restart", "lisa", "--yes"],
    ),
    run("POST", "/v2/stop-all", &["stop"]),
    Equivalent {
        method: "POST",
        path: "/v2/resume",
        args: &["resume", "--yes"],
        stdin: None,
        interrupt: false,
        answers: &[(
            "GET",
            "/v2/health",
            r#"{"status": "stopped", "version": "0.2.0", "api_version": 2,
                "stopped": {"active": true, "since": "2026-12-14T09:00:00Z", "by": "operator"},
                "safe_mode": {"active": false}}"#,
        )],
    },
];

/// The v0.1 task interface (`/v1/tasks…`, every method), kept as it is,
/// is one group covered by `task …` (T10 §4.5's row; the coordinator's
/// ruling, coordinator-release-blockers.md row 27). Each of its rows a
/// `task` subcommand sends is run here like the others; `ANY` matches the
/// method the subcommand uses.
const V1_EQUIVALENTS: &[Equivalent] = &[
    run("ANY", "/v1/tasks", &["task", "list"]),
    run("ANY", "/v1/tasks/{task_id}", &["task", "show", TASK]),
    run(
        "ANY",
        "/v1/tasks/{task_id}/outcomes",
        &[
            "task",
            "record-outcome",
            TASK,
            "--action-id",
            "a0000000-0000-4000-8000-000000000004",
            "--expected-revision",
            "1",
        ],
    ),
    run(
        "ANY",
        "/v1/tasks/{task_id}/evaluate",
        &["task", "evaluate", TASK],
    ),
    run(
        "ANY",
        "/v1/tasks/{task_id}/transition",
        &[
            "task",
            "transition",
            TASK,
            "--to",
            "running",
            "--expected-revision",
            "1",
        ],
    ),
];

/// Rows of the v0.1 group no `task` subcommand sends, and why (row 27).
const V1_KNOWN_GAPS: &[(&str, &str)] = &[(
    "/v1/tasks/{task_id}/capabilities",
    "no task subcommand sends it; the v0.1 interface is kept as it is and \
     gets none (coordinator-release-blockers.md row 27)",
)];

/// Rows the operator may call that have no command in v0.2.0, and why: the
/// documents' decisions, recorded with the rest of G-F2's rulings in
/// coordinator-release-blockers.md row 27.
const EXEMPT: &[(&str, &str, &str)] = &[
    (
        "POST",
        "/v2/approvals/{id}/signed-decide",
        "signed approvals: v0.4, with T16 (T10-21; T04 §4.5, coordinator 2026-12-06)",
    ),
    (
        "GET",
        "/v2/approvers",
        "registered approvers: v0.4, with T16 (T10-21)",
    ),
    (
        "POST",
        "/v2/approvers",
        "registered approvers: v0.4, with T16 (T10-21)",
    ),
    (
        "POST",
        "/v2/approvers/{id}/revoke",
        "registered approvers: v0.4, with T16 (T10-21)",
    ),
    (
        "GET",
        "/v2/events",
        "not served in v0.2.0: optional, M3 (v0.3); clients long-poll (00 §4.3)",
    ),
];

/// A row as the table has it: `ANY` for the v0.1 task routes.
fn rows() -> Vec<(String, &'static str)> {
    ENDPOINTS
        .iter()
        .filter(|e| e.allows(Principal::Operator))
        .map(|e| {
            (
                e.method()
                    .map_or_else(|| "ANY".to_owned(), |m| m.to_string()),
                e.path(),
            )
        })
        .collect()
}

/// Every row the operator may call has a command or an exemption, and every
/// entry names such a row, once.
#[test]
fn the_table_is_every_operator_endpoint() {
    let rows = rows();
    let mut problems = Vec::new();
    let mut named: Vec<(String, &str)> = EQUIVALENTS
        .iter()
        .map(|e| (e.method.to_owned(), e.path))
        .chain(EXEMPT.iter().map(|(m, p, _)| ((*m).to_owned(), *p)))
        .collect();
    named.sort();
    for pair in named.windows(2) {
        if pair[0] == pair[1] {
            problems.push(format!("{} {} is named twice", pair[0].0, pair[0].1));
        }
    }
    // The v0.1 group: every `ANY` row has a `task` subcommand or is a known
    // gap, and every entry of either names such a row, once.
    let v1: Vec<&str> = V1_EQUIVALENTS
        .iter()
        .map(|e| e.path)
        .chain(V1_KNOWN_GAPS.iter().map(|(p, _)| *p))
        .collect();
    for (method, path) in &rows {
        if method == "ANY" && v1.iter().filter(|p| *p == path).count() != 1 {
            problems.push(format!(
                "ANY {path}: not once a task subcommand or a known gap"
            ));
        }
    }
    for path in &v1 {
        if !rows.iter().any(|(m, p)| m == "ANY" && p == path) {
            problems.push(format!("{path} is no row of the v0.1 group"));
        }
    }
    for (_, why) in V1_KNOWN_GAPS {
        assert_ne!(why.trim(), "", "say why");
    }
    for (method, path) in &rows {
        if method == "ANY" {
            continue;
        }
        if !named.iter().any(|(m, p)| m == method && p == path) {
            problems.push(format!("{method} {path}: no command and no exemption"));
        }
    }
    for (method, path) in &named {
        if !rows.iter().any(|(m, p)| m == method && p == path) {
            problems.push(format!(
                "{method} {path} is not a row the operator may call"
            ));
        }
    }
    for (_, _, why) in EXEMPT {
        assert_ne!(why.trim(), "", "say why");
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

/// Whether `seen` holds a request of `method` (any, for `ANY`) to a path of
/// `template`: both, never either.
fn sends(seen: &[(String, String)], method: &str, template: &str) -> bool {
    seen.iter()
        .any(|(m, p)| (method == "ANY" || m == method) && matches(template, p))
}

/// The command check's test of a request: the method (any for `ANY`) and
/// the path, both.
#[test]
fn a_command_sends_its_row_only_by_method_and_path() {
    let seen = |m: &str, p: &str| vec![(m.to_owned(), p.to_owned())];
    assert!(sends(&seen("GET", "/v2/usage"), "GET", "/v2/usage"));
    assert!(!sends(&seen("GET", "/v2/health"), "GET", "/v2/usage"));
    assert!(!sends(&seen("POST", "/v2/usage"), "GET", "/v2/usage"));
    assert!(sends(
        &seen("PUT", "/v1/tasks/t1"),
        "ANY",
        "/v1/tasks/{task_id}"
    ));
    assert!(!sends(
        &seen("GET", "/v1/tasks"),
        "ANY",
        "/v1/tasks/{task_id}"
    ));
}

/// The matcher the command check leans on: `{…}` is exactly one
/// non-empty segment, the rest literal, so a command cannot pass by sending
/// a neighbour of its row.
#[test]
fn a_template_matches_only_its_own_paths() {
    assert!(matches("/v2/changes/{id}/apply", "/v2/changes/c1/apply"));
    assert!(matches(
        "/v2/generations/{a}/diff/{b}",
        "/v2/generations/2/diff/3"
    ));
    assert!(!matches("/v2/changes/{id}/apply", "/v2/changes/c1"));
    assert!(!matches("/v2/changes/{id}/apply", "/v2/changes//apply"));
    assert!(!matches(
        "/v2/changes/{id}/apply",
        "/v2/changes/c1/withdraw"
    ));
    assert!(!matches("/v2/changes", "/v2/changes/c1"));
    assert!(!matches("/v2/sessions", "/v2/sessions/claim"));
}

/// What the recording andromedad answers.
#[derive(Clone)]
enum Answer {
    Json(u16, Value),
    /// `exec`'s stream: accepted and started, then held until a signal
    /// comes in, then the exit.
    ExecUntilSignal,
}

#[derive(Clone, Default)]
struct Daemon {
    answers: Arc<Vec<(&'static str, &'static str, Answer)>>,
    seen: Arc<Mutex<Vec<(String, String)>>>,
}

impl Daemon {
    fn seen(&self) -> Vec<(String, String)> {
        self.seen.lock().unwrap().clone()
    }
}

/// Whether `path` (no query) is the template's: `{…}` is one segment.
fn matches(template: &str, path: &str) -> bool {
    let (t, p): (Vec<&str>, Vec<&str>) = (template.split('/').collect(), path.split('/').collect());
    t.len() == p.len()
        && t.iter()
            .zip(&p)
            .all(|(t, p)| (t.starts_with('{') && !p.is_empty()) || t == p)
}

fn respond(stream: &mut UnixStream, status: u16, body: &Value) {
    let text = body.to_string();
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{text}",
        text.len()
    );
}

fn handle(mut stream: UnixStream, daemon: &Daemon) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("").to_owned();
    let mut length = 0usize;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).is_err() || header == "\r\n" || header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; length];
    let _ = reader.read_exact(&mut body);
    let path = target.split('?').next().unwrap_or("").to_owned();
    daemon
        .seen
        .lock()
        .unwrap()
        .push((method.clone(), path.clone()));
    let answer = daemon
        .answers
        .iter()
        .find(|(m, t, _)| *m == method && matches(t, &path))
        .map(|(_, _, a)| a.clone());
    match answer {
        Some(Answer::Json(status, body)) => respond(&mut stream, status, &body),
        Some(Answer::ExecUntilSignal) => {
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n"
            );
            let chunk = |stream: &mut UnixStream, event: Value| {
                let data = format!("{event}\n");
                let _ = write!(stream, "{:x}\r\n{data}\r\n", data.len());
                let _ = stream.flush();
            };
            chunk(
                &mut stream,
                json!({"event": "accepted", "exec": EXEC, "profile": "workspace", "account": "tool", "network": "none"}),
            );
            chunk(
                &mut stream,
                json!({"event": "started", "exec": EXEC, "pid": 42, "program": "/usr/bin/true"}),
            );
            let started = Instant::now();
            while !daemon.seen().iter().any(|(_, p)| p.ends_with("/signal"))
                && started.elapsed() < Duration::from_secs(20)
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            chunk(
                &mut stream,
                json!({"event": "exit", "exec": EXEC, "reason": "killed", "exit_code": null, "signal": "INT", "truncated": false, "spill_dropped_bytes": 0}),
            );
            let _ = write!(stream, "0\r\n\r\n");
        }
        None => respond(
            &mut stream,
            404,
            &json!({"error": "not_found", "message": "no such route"}),
        ),
    }
}

struct Server {
    path: PathBuf,
    daemon: Daemon,
    _dir: tempfile::TempDir,
}

fn serve(daemon: Daemon) -> Server {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("andromedad.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let served = daemon.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let daemon = served.clone();
            std::thread::spawn(move || handle(stream, &daemon));
        }
    });
    Server {
        path,
        daemon,
        _dir: dir,
    }
}

/// Plausible answers for every row, enough for each command to reach the
/// request it is listed for.
#[allow(clippy::too_many_lines)] // A catalog: one answer per row of the table.
fn answers() -> Vec<(&'static str, &'static str, Answer)> {
    let ok = |body: Value| Answer::Json(200, body);
    let approval = json!({
        "id": APPROVAL, "kind": "call", "state": "pending", "digest": DIGEST,
        "digest_kind": "call", "session": SESSION, "call": null, "change": null,
        "subject": null, "summary": "run cargo test", "reason_codes": ["mutating"],
        "scopes": ["once"], "tainted": false, "created_at": "2026-12-14T09:00:00Z",
        "expires_at": "2026-12-14T09:10:00Z", "details": {}, "audit": {}
    });
    let change = json!({
        "id": CHANGE, "state": "approved", "proposer": "operator", "title": "t",
        "base_generation": 3, "digest": "b".repeat(64), "tainted": false,
        "validation": {"ok": true, "findings": []}, "decision": {"effect": "allow", "reasons": [], "approval": null},
        "restarts": [], "created_at": "2026-12-14T09:00:00Z", "updated_at": "2026-12-14T09:00:00Z"
    });
    let meta = |n: u64| {
        json!({
            "generation": n, "parent": n - 1, "created_at": "2026-12-14T09:00:00Z",
            "source": {"type": "factory"}, "proposer": "system", "session": null, "tainted": false,
            "classification": null, "title": "", "verify": null, "factory_conflicts": [],
            "marked_good_at": null
        })
    };
    vec![
        (
            "GET",
            "/v2/health",
            ok(json!({
                "status": "ok", "version": "0.2.0", "api_version": 2, "volume_schema": 1,
                "uptime_seconds": 60, "image": {"profile": "cli"},
                "stopped": {"active": false}, "safe_mode": {"active": false},
                "generation": {"current": 3, "good": 2, "current_tainted": false},
                "approvals": {"pending": 0, "oldest_pending_age_seconds": null},
                "audit": {"writable": true, "tail_seq": 7, "tail_hash": "c".repeat(64)},
                "disk": null
            })),
        ),
        (
            "GET",
            "/v2/whoami",
            ok(
                json!({"principal": "operator", "uid": 1001, "user": "alice", "listener": "control"}),
            ),
        ),
        (
            "GET",
            "/v2/posture",
            ok(
                json!({"posture": {"kind": "disposable", "boundary": "container",
            "principal_separation": "full", "egress_control": "enforced", "sandbox_backend": "linux-landlock",
            "sandbox_features": [], "degraded": []}, "report": {}}),
            ),
        ),
        (
            "GET",
            "/v2/sessions/{id}",
            ok(json!({"id": SESSION, "state": "open", "calls": []})),
        ),
        (
            "POST",
            "/v2/sessions/{id}/close",
            ok(json!({"id": SESSION, "closed": true, "audit_seq": 9})),
        ),
        ("POST", "/v2/exec", Answer::ExecUntilSignal),
        (
            "POST",
            "/v2/exec/{id}/signal",
            ok(json!({"exec": EXEC, "delivered": true, "state": "running"})),
        ),
        (
            "GET",
            "/v2/approvals",
            ok(json!({"items": [approval.clone()], "rev": 1})),
        ),
        (
            "GET",
            "/v2/approvals/{id}",
            ok(json!({"approval": approval})),
        ),
        (
            "POST",
            "/v2/approvals/{id}/decide",
            ok(json!({"id": APPROVAL, "state": "approved"})),
        ),
        (
            "POST",
            "/v2/approvals/{id}/cancel",
            ok(json!({"approval": {"id": APPROVAL, "state": "cancelled"}})),
        ),
        ("GET", "/v2/sessions", ok(json!({"sessions": []}))),
        (
            "POST",
            "/v2/changes",
            Answer::Json(201, json!({"change": change.clone()})),
        ),
        (
            "GET",
            "/v2/changes",
            ok(json!({"changes": [change.clone()]})),
        ),
        (
            "GET",
            "/v2/changes/{id}",
            ok(json!({"change": change.clone()})),
        ),
        (
            "POST",
            "/v2/changes/{id}/preview",
            ok(json!({"files": [], "effects": {}})),
        ),
        (
            "POST",
            "/v2/changes/{id}/apply",
            ok(json!({"change": change.clone()})),
        ),
        (
            "POST",
            "/v2/changes/{id}/withdraw",
            ok(json!({"change": change})),
        ),
        (
            "GET",
            "/v2/generations",
            ok(json!({"current": 3, "good": 2, "pinned": null, "generations": [meta(3), meta(2)]})),
        ),
        (
            "GET",
            "/v2/generations/{a}/diff/{b}",
            ok(json!({"files": [], "effects": {}})),
        ),
        (
            "GET",
            "/v2/generations/{n}",
            ok(json!({"meta": meta(3), "entries": []})),
        ),
        (
            "POST",
            "/v2/generations/rollback",
            ok(
                json!({"generation": 4, "previous": 3, "to": 2, "verify": {"ok": true, "checks": []}}),
            ),
        ),
        (
            "POST",
            "/v2/generations/{n}/pin",
            ok(json!({"generation": 2, "pinned": true})),
        ),
        (
            "POST",
            "/v2/generations/{n}/unpin",
            ok(json!({"generation": 2, "pinned": false})),
        ),
        (
            "POST",
            "/v2/generations/{n}/mark-good",
            ok(json!({"generation": 3, "good": 3})),
        ),
        (
            "GET",
            "/v2/harness",
            ok(json!({"generation": 3, "items": []})),
        ),
        (
            "GET",
            "/v2/secrets",
            ok(json!({"secrets": [{"name": "anthropic_api_key",
            "provider": "anthropic", "created_at": "2026-12-14T09:00:00Z", "updated_at": "2026-12-14T09:00:00Z"}]})),
        ),
        (
            "PUT",
            "/v2/secrets/{name}",
            ok(json!({"name": "anthropic_api_key", "created": true})),
        ),
        (
            "DELETE",
            "/v2/secrets/{name}",
            ok(json!({"name": "anthropic_api_key", "deleted": true})),
        ),
        (
            "GET",
            "/v2/models/providers",
            ok(json!({"providers": [{"id": "anthropic", "enabled": true,
            "secret": "anthropic_api_key", "secret_present": true, "last_probe": null}]})),
        ),
        ("GET", "/v2/models/routes", ok(json!({"routes": []}))),
        (
            "POST",
            "/v2/models/probe",
            ok(
                json!({"provider": "anthropic", "ok": true, "http_status": 200,
            "latency_ms": 10, "error": null, "model_listed": null}),
            ),
        ),
        (
            "GET",
            "/v2/usage",
            ok(
                json!({"window": {"since": "2026-12-14T00:00:00Z"}, "by": "provider",
            "attribution": "unattributed", "pricing_enabled": false, "budgets": [], "rows": []}),
            ),
        ),
        (
            "GET",
            "/v2/audit",
            ok(json!({"records": [], "tail_seq": 7, "next": null})),
        ),
        ("POST", "/v2/audit/export", ok(json!({}))),
        (
            "GET",
            "/v2/services",
            ok(
                json!({"services": [{"name": "lisa", "critical": true, "state": "ready"}], "components": []}),
            ),
        ),
        (
            "POST",
            "/v2/services/{name}/restart",
            ok(json!({"name": "lisa", "state": "starting"})),
        ),
        (
            "POST",
            "/v2/stop-all",
            ok(json!({"stopped": true, "audit_seq": 8})),
        ),
        (
            "POST",
            "/v2/resume",
            ok(json!({"stopped": false, "audit_seq": 9})),
        ),
        ("GET", "/v1/tasks", ok(json!({"tasks": []}))),
        ("GET", "/v1/tasks/{task_id}", ok(json!({"id": TASK}))),
    ]
}

/// Runs `equivalent` against `server`, interrupting it when asked, and
/// gives up on it after 30 s.
fn drive(server: &Server, equivalent: &Equivalent, dir: &Path) -> String {
    let args: Vec<String> = equivalent
        .args
        .iter()
        .map(|a| a.replace("{dir}", &dir.display().to_string()))
        .collect();
    let mut command = Command::new(env!("CARGO_BIN_EXE_andromeda"));
    // Nothing from the environment the tests run in (a session, a socket,
    // a connect URL) steers the command.
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("ANDROMEDA_") {
            command.env_remove(name);
        }
    }
    let mut child = command
        .arg("--socket")
        .arg(&server.path)
        .args(&args)
        // `change propose`'s factory layer (a test-build hook): empty.
        .env("ANDROMEDA_TEST_FACTORY_HARNESS", dir.join("factory"))
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .stdin(if equivalent.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = equivalent.stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    let started = Instant::now();
    if equivalent.interrupt {
        while server.daemon.seen().is_empty() && started.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        // Again until the signal is forwarded (or the command is gone): an
        // interrupt that lands before the CLI installs its handler is
        // otherwise lost.
        while !server
            .daemon
            .seen()
            .iter()
            .any(|(_, p)| p.ends_with("/signal"))
            && child.try_wait().unwrap().is_none()
            && started.elapsed() < Duration::from_secs(10)
        {
            std::thread::sleep(Duration::from_millis(200));
            let _ = Command::new("kill")
                .args(["-INT", &child.id().to_string()])
                .status();
        }
    }
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if started.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let output = child.wait_with_output().unwrap();
    format!(
        "exit {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Each command sends its row's method and path.
#[test]
fn every_operator_endpoint_is_sent_by_its_command() {
    let dir = tempfile::TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("factory")).unwrap();
    std::fs::create_dir_all(dir.path().join("andromeda/schedules")).unwrap();
    std::fs::write(
        dir.path().join("andromeda/schedules/beat.toml"),
        "schema = 1\nname = \"beat\"\n",
    )
    .unwrap();
    let mut missing = Vec::new();
    for equivalent in EQUIVALENTS.iter().chain(V1_EQUIVALENTS) {
        let mut answers: Vec<(&'static str, &'static str, Answer)> = equivalent
            .answers
            .iter()
            .map(|(m, p, body)| {
                (
                    *m,
                    *p,
                    Answer::Json(200, serde_json::from_str(body).unwrap()),
                )
            })
            .collect();
        answers.extend(self::answers());
        let server = serve(Daemon {
            answers: Arc::new(answers),
            seen: Arc::default(),
        });
        let output = drive(&server, equivalent, dir.path());
        let seen = server.daemon.seen();
        if !sends(&seen, equivalent.method, equivalent.path) {
            missing.push(format!(
                "{} {} by `andromeda {}`: sent {:?}\n{output}",
                equivalent.method,
                equivalent.path,
                equivalent.args.join(" "),
                seen
            ));
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n\n"));
}
