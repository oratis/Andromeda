//! `andromeda usage` (T10 §4.6.5, F05 §3.7) and `andromeda harness
//! describe` (T10 §4.6.4) against a scripted daemon on a UNIX socket.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

/// Answers by path (without the query); every request target is logged.
#[derive(Clone, Default)]
struct Daemon {
    answers: Arc<Mutex<HashMap<String, (u16, String)>>>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Daemon {
    fn answer(self, path: &str, body: &Value) -> Self {
        self.answer_with(path, 200, body)
    }

    fn answer_with(self, path: &str, status: u16, body: &Value) -> Self {
        self.answers
            .lock()
            .unwrap()
            .insert(path.to_owned(), (status, body.to_string()));
        self
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

fn handle(mut stream: UnixStream, daemon: &Daemon) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return;
    }
    let target = line.split_whitespace().nth(1).unwrap_or("").to_owned();
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).unwrap();
        if header == "\r\n" || header.is_empty() {
            break;
        }
    }
    daemon.seen.lock().unwrap().push(target.clone());
    let path = target.split('?').next().unwrap_or("");
    let (status, text) = daemon.answers.lock().unwrap().get(path).map_or_else(
        || {
            (
                404,
                json!({"error": "not_found", "message": "no such route"}).to_string(),
            )
        },
        |(status, body)| (*status, body.clone()),
    );
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{text}",
        text.len()
    );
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

fn words(line: &str) -> Vec<&str> {
    line.split_whitespace().collect()
}

/// T05 §4.11.4's shape (the gateway's `view_usage` golden), with a
/// session budget that ran out and a provider name that moves the cursor.
fn usage_answer() -> Value {
    json!({
        "generated_at": "2026-12-03T15:21:44Z",
        "window": {"since": "2026-12-03T00:00:00Z", "until": "2026-12-03T16:00:00Z"},
        "by": "provider", "attribution": "unattributed", "pricing_enabled": false,
        "budgets": [
            {"scope": "day", "key": "2026-12-03",
             "limit": {"requests": 2000, "tokens_in": 10_000_000, "tokens_out": 1_000_000},
             "used": {"requests": 212, "tokens_in": 1_840_000, "tokens_out": 96_000, "cost_usd_micros": 0},
             "exhausted": null, "resets_at": "2026-12-04T00:00:00Z"},
            {"scope": "month", "key": "2026-12", "limit": {},
             "used": {"requests": 3410, "tokens_in": 31_200_000, "tokens_out": 1_520_000, "cost_usd_micros": 0},
             "exhausted": null, "resets_at": "2027-01-01T00:00:00Z"},
            {"scope": "session", "key": "7979a783-3202-4c37-81e0-5504bb5f6049",
             "limit": {"tokens_out": 18_000},
             "used": {"requests": 41, "tokens_in": 402_000, "tokens_out": 18_000, "cost_usd_micros": 0},
             "exhausted": "tokens_out", "resets_at": null},
        ],
        "rows": [
            {"key": {"provider": "anthropic"}, "requests": 198, "failed": 0, "tokens_in": 1_800_000,
             "tokens_out": 92_000, "cache_read_tokens": 1_500_000, "cache_write_tokens": 40_000,
             "estimated_requests": 0, "cost_usd_micros": null},
            {"key": {"provider": "evil\u{1b}[2J"}, "requests": 14, "failed": 14, "tokens_in": 41_000,
             "tokens_out": 4000, "cache_read_tokens": null, "cache_write_tokens": null,
             "estimated_requests": 2, "cost_usd_micros": null},
        ],
        "totals": {"requests": 212, "failed": 14, "tokens_in": 1_840_000, "tokens_out": 96_000, "cost_usd_micros": null},
    })
}

#[test]
fn usage_shows_budgets_rows_and_resets() {
    let server = serve(Daemon::default().answer("/v2/usage", &usage_answer()));
    let output = andromeda(&server.path, &["usage"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    // F05 §3.7's defaults: by provider, since today 00:00 UTC.
    let midnight = chrono::Utc::now()
        .format("%Y-%m-%dT00%%3A00%%3A00Z")
        .to_string();
    assert_eq!(
        server.daemon.requests(),
        [format!("/v2/usage?by=provider&since={midnight}")]
    );
    let stdout = text(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines[0],
        "Usage since 2026-12-03 00:00 UTC · session attribution: unattributed (LISA has not \
         declared sessions) · pricing: off"
    );
    assert!(lines[1].starts_with("BUDGET"), "{stdout}");
    assert_eq!(
        words(lines[2]),
        [
            "today",
            "212/2,000",
            "1.84M/10M",
            "██░░░░░░",
            "96k/1M",
            "█░░░░░░░",
            "—"
        ]
    );
    // Pricing off: no cost was recorded, so `—` as in the rows, never
    // `$0.00` (ADR 0007, #263 review).
    assert_eq!(
        words(lines[3]),
        ["this", "month", "3,410", "31.2M", "1.52M", "—"]
    );
    assert_eq!(
        words(lines[4]),
        [
            "session",
            "7979a783",
            "41",
            "402k",
            "18k/18k",
            "████████",
            "—",
            "exhausted:",
            "tokens_out"
        ]
    );
    assert_eq!(lines[5], "By provider");
    assert!(lines[6].starts_with("PROVIDER"), "{stdout}");
    assert_eq!(
        words(lines[7]),
        ["anthropic", "198", "0", "1.8M", "1.5M", "92k", "0", "—"]
    );
    assert_eq!(
        words(lines[8]),
        ["evil\\x1b[2J", "14", "14", "41k", "—", "4k", "2", "—"]
    );
    assert_eq!(
        words(lines[9]),
        ["total", "212", "14", "1.84M", "—", "96k", "—", "—"]
    );
    assert_eq!(
        lines[10],
        "Resets: today 2026-12-04 00:00 UTC · this month 2027-01-01 00:00 UTC"
    );
    assert_eq!(lines.len(), 11);
    assert!(!stdout.contains('\u{1b}'));
    // --json: the body as the daemon sent it.
    let output = andromeda(&server.path, &["--json", "usage"]);
    assert_eq!(text(&output.stdout), format!("{}\n", usage_answer()));
}

#[test]
fn usage_options_shape_the_query() {
    let mut answer = usage_answer();
    answer["by"] = json!("model");
    answer["budgets"] = json!([]);
    answer["rows"] = json!([{"key": {"provider": "anthropic", "model": "claude-sonnet-4-5"},
                             "requests": 3, "failed": null, "tokens_in": 10, "tokens_out": 2}]);
    let server = serve(Daemon::default().answer("/v2/usage", &answer));
    let output = andromeda(
        &server.path,
        &[
            "usage",
            "--by",
            "model",
            "--since",
            "2026-12-01T00:00:00Z",
            "--session",
            "7979a783-3202-4c37-81e0-5504bb5f6049",
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert_eq!(
        server.daemon.requests(),
        [
            "/v2/usage?by=model&since=2026-12-01T00%3A00%3A00Z&session=7979a783-3202-4c37-81e0-5504bb5f6049"
        ]
    );
    let stdout = text(&output.stdout);
    assert!(stdout.contains("By model\nMODEL"), "{stdout}");
    assert!(stdout.contains("anthropic/claude-sonnet-4-5"), "{stdout}");
    for args in [
        &["usage", "--by", "week"][..],
        &["usage", "--since", "soon"],
    ] {
        assert_eq!(
            andromeda(&server.path, args).status.code(),
            Some(2),
            "{args:?}"
        );
    }
    assert_eq!(server.daemon.requests().len(), 1);
}

/// andromedad keeps no per-session usage history in v0.2.0: `--by session`
/// and `--session` get its 400 `per_session_usage_not_recorded`, which the
/// CLI says plainly (en and zh), pointing at the totals, with exit 1, in
/// `--json` too. Another 400 keeps the usual explanation.
#[test]
fn per_session_usage_is_said_to_be_unrecorded() {
    let refusal = json!({"error": "bad_request",
        "message": "per-session usage is not recorded",
        "details": {"reason": "per_session_usage_not_recorded"}});
    let server = serve(Daemon::default().answer_with("/v2/usage", 400, &refusal));
    for args in [
        &["usage", "--by", "session"][..],
        &["usage", "--session", "7979a783-3202-4c37-81e0-5504bb5f6049"],
    ] {
        let output = andromeda(&server.path, args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        let stderr = text(&output.stderr);
        assert!(
            stderr.contains("per-session usage history isn't recorded in this version"),
            "{stderr}"
        );
        assert!(
            stderr.contains("see the totals of andromeda usage"),
            "{stderr}"
        );
        assert_eq!(text(&output.stdout), "");
    }
    let output = andromeda(&server.path, &["--lang", "zh", "usage", "--by", "session"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stderr).contains("不记录按会话的用量历史"),
        "{}",
        text(&output.stderr)
    );
    let output = andromeda(&server.path, &["--json", "usage", "--by", "session"]);
    assert_eq!(output.status.code(), Some(1));
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["error"], "bad_request");
    assert!(
        error["message"]
            .as_str()
            .unwrap()
            .contains("per-session usage history isn't recorded"),
        "{error}"
    );
    assert_eq!(text(&output.stdout), "");

    let other = json!({"error": "bad_request", "message": "since is in the future",
        "details": {"reason": "since_in_future"}});
    let server = serve(Daemon::default().answer_with("/v2/usage", 400, &other));
    let output = andromeda(&server.path, &["usage", "--by", "session"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = text(&output.stderr);
    assert!(!stderr.contains("per-session usage history"), "{stderr}");
    assert!(stderr.contains("since is in the future"), "{stderr}");
}

/// Release item 48 (T05 §4.11.4): with pricing on, a row nothing could
/// price says "cost unknown (N unpriced calls)", never `$0.00`; a sum that
/// leaves calls out (`partial`) says "≥ $X (N unpriced calls)"; a fully
/// priced one is the amount. Pricing off stays `—`, and an andromedad that
/// sends neither field shows the amount as before.
#[test]
fn unpriced_calls_are_cost_unknown_never_zero() {
    let mut answer = usage_answer();
    answer["pricing_enabled"] = json!(true);
    answer["budgets"] = json!([]);
    answer["rows"] = json!([
        {"key": {"provider": "anthropic"}, "requests": 198, "failed": 0, "tokens_in": 1_800_000,
         "tokens_out": 92_000, "cache_read_tokens": null, "cache_write_tokens": null,
         "estimated_requests": 0, "cost_usd_micros": 3_120_000, "unpriced_requests": 0, "partial": false},
        {"key": {"provider": "openai"}, "requests": 14, "failed": 0, "tokens_in": 41_000,
         "tokens_out": 4000, "cache_read_tokens": null, "cache_write_tokens": null,
         "estimated_requests": 0, "cost_usd_micros": null, "unpriced_requests": 14, "partial": true},
    ]);
    answer["totals"] = json!({"requests": 212, "failed": 0, "tokens_in": 1_841_000, "tokens_out": 96_000,
        "cost_usd_micros": 3_120_000, "unpriced_requests": 14, "partial": true});
    let server = serve(Daemon::default().answer("/v2/usage", &answer));
    let stdout = text(&andromeda(&server.path, &["usage"]).stdout);
    let line = |name: &str| {
        stdout
            .lines()
            .find(|line| line.starts_with(name))
            .unwrap_or_else(|| panic!("{name}: {stdout}"))
            .to_owned()
    };
    assert!(line("anthropic").ends_with("$3.12"), "{stdout}");
    assert!(
        line("openai").ends_with("cost unknown (14 unpriced calls)"),
        "{stdout}"
    );
    assert!(!line("openai").contains("$0.00"), "{stdout}");
    assert!(
        line("total").ends_with("≥ $3.12 (14 unpriced calls)"),
        "{stdout}"
    );

    let zh = text(&andromeda(&server.path, &["--lang", "zh", "usage"]).stdout);
    assert!(zh.contains("花费未知（14 次未定价）"), "{zh}");
    assert!(zh.contains("≥ $3.12（14 次未定价）"), "{zh}");

    // The ledger cannot say how many: a lower bound all the same.
    let mut unknown = answer.clone();
    unknown["totals"]["unpriced_requests"] = Value::Null;
    let server = serve(Daemon::default().answer("/v2/usage", &unknown));
    let stdout = text(&andromeda(&server.path, &["usage"]).stdout);
    assert!(
        stdout.contains("≥ $3.12 (unpriced calls not recorded)"),
        "{stdout}"
    );

    // An andromedad before item 48: no such fields, the amount as before.
    let mut older = answer;
    let strip = |cell: &mut Value| {
        let cell = cell.as_object_mut().unwrap();
        cell.remove("partial");
        cell.remove("unpriced_requests");
    };
    older["rows"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .for_each(strip);
    strip(&mut older["totals"]);
    older["rows"][1]["cost_usd_micros"] = json!(0);
    let server = serve(Daemon::default().answer("/v2/usage", &older));
    let stdout = text(&andromeda(&server.path, &["usage"]).stdout);
    assert!(stdout.contains("$3.12"), "{stdout}");
    assert!(!stdout.contains("unpriced"), "{stdout}");

    // Pricing off: every call is unpriced and partial, and the cost column
    // stays `—` (no price table, so no cost to be unknown).
    let mut off = usage_answer();
    off["budgets"] = json!([]);
    for cell in off["rows"].as_array_mut().unwrap() {
        cell["unpriced_requests"] = cell["requests"].clone();
        cell["partial"] = json!(true);
    }
    off["totals"]["unpriced_requests"] = json!(212);
    off["totals"]["partial"] = json!(true);
    let server = serve(Daemon::default().answer("/v2/usage", &off));
    let stdout = text(&andromeda(&server.path, &["usage"]).stdout);
    assert!(!stdout.contains("unpriced"), "{stdout}");
    assert!(
        stdout
            .lines()
            .any(|l| l.starts_with("total") && l.ends_with('—')),
        "{stdout}"
    );
}

#[test]
fn usage_with_no_rows_says_so() {
    let mut answer = usage_answer();
    answer["rows"] = json!([]);
    answer["budgets"] = json!([]);
    let server = serve(Daemon::default().answer("/v2/usage", &answer));
    let output = andromeda(&server.path, &["--lang", "zh", "usage", "--by", "day"]);
    let stdout = text(&output.stdout);
    assert_eq!(
        stdout,
        "用量 · 2026-12-03 00:00 UTC 起 · 会话归属：未归属（LISA 尚未声明会话） · 价格表：未启用\n\
         按服务商\n这段时间没有模型请求\n"
    );
}

fn harness() -> Value {
    json!({
        "generation": 17,
        "components": [
            {"component": "tools", "items": [
                {"kind": "tool", "name": "repo_digest", "domain": "andromeda", "path": "tools/repo_digest",
                 "ring": "ring2", "since_generation": 17, "source": "change",
                 "summary": "summarize a git repo \u{1b}]0;owned\u{7}"}]},
            {"component": "skills", "items": [
                {"kind": "skill", "name": "andromeda-system", "domain": "andromeda", "ring": "ring1",
                 "since_generation": 1, "source": "factory", "summary": "how the system works"}]},
        ],
    })
}

#[test]
fn harness_describe_lists_items_by_component() {
    let server = serve(Daemon::default().answer("/v2/harness", &harness()));
    let output = andromeda(&server.path, &["harness", "describe"]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(lines[0].starts_with("COMPONENT"), "{stdout}");
    assert_eq!(
        words(lines[1]),
        [
            "tools",
            "repo_digest",
            "ring2",
            "andromeda",
            "17",
            "change",
            "summarize",
            "a",
            "git",
            "repo",
            "\\x1b]0;owned\\x07"
        ]
    );
    assert_eq!(words(lines[2])[..2], ["skills", "andromeda-system"]);
    assert!(!stdout.contains('\u{1b}'));
    assert_eq!(text(&output.stderr), "generation 17\n");
    let output = andromeda(
        &server.path,
        &["-q", "harness", "describe", "--component", "skills"],
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(&output.stdout).lines().count(), 2);
    assert_eq!(text(&output.stderr), "");
    let output = andromeda(
        &server.path,
        &["harness", "describe", "--component", "tool"],
    );
    assert_eq!(output.status.code(), Some(7));
    assert!(
        text(&output.stderr)
            .contains("this generation has no component tool; it has: tools, skills"),
        "{}",
        text(&output.stderr)
    );
    let output = andromeda(&server.path, &["--json", "harness", "describe"]);
    assert_eq!(text(&output.stdout), format!("{}\n", harness()));
    // `--component` holds with `--json` too (#263 review): that entry, and
    // an unknown one is 7.
    let output = andromeda(
        &server.path,
        &["--json", "harness", "describe", "--component", "skills"],
    );
    assert_eq!(output.status.code(), Some(0));
    let entry: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(entry["component"], "skills");
    let output = andromeda(
        &server.path,
        &["--json", "harness", "describe", "--component", "tool"],
    );
    assert_eq!(output.status.code(), Some(7));
}
