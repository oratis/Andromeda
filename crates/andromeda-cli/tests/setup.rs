//! `andromeda setup --non-interactive` (T10 §4.6.1, F01 §3.4), run as the
//! real binary against a scripted andromedad on a real UNIX socket: the
//! key stored and probed as `keys add` does, then the model routes as the
//! operator's change. Every request is logged, so each test can say what
//! was sent, and that nothing was.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

const KEY: &str = "sk-test-0123456789abcdef";
const CHANGE: &str = "0b6f2c1e-7a2d-4c3b-9e1f-5a6b7c8d9e0f";
const APPROVAL: &str = "7d1e4b2a-9c3f-4e5d-8a1b-2c3d4e5f6a7b";

type Log = Arc<Mutex<Vec<(String, Option<Value>)>>>;

/// Answers by request line: the first `(prefix, answers)` whose prefix
/// starts it takes its next `(status, body)`, the last again once they
/// run out. Every request is logged with its JSON body.
fn daemon(socket: &Path, routes: Vec<(String, Vec<(u16, Value)>)>) -> Log {
    let listener = UnixListener::bind(socket).unwrap();
    let log: Log = Arc::default();
    let seen = Arc::clone(&log);
    std::thread::spawn(move || {
        let mut used = vec![0_usize; routes.len()];
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            let _ = reader.read_line(&mut first);
            let mut length = 0;
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    length = value.trim().parse().unwrap_or(0);
                }
                line.clear();
            }
            let mut body = vec![0; length];
            let _ = reader.read_exact(&mut body);
            let first = first.trim().to_owned();
            seen.lock()
                .unwrap()
                .push((first.clone(), serde_json::from_slice(&body).ok()));
            let (status, answer) = match routes
                .iter()
                .position(|(p, _)| first.starts_with(p.as_str()))
            {
                Some(i) => {
                    let answers = &routes[i].1;
                    let answer = answers[used[i].min(answers.len() - 1)].clone();
                    used[i] += 1;
                    answer
                }
                None => (404, json!({"error": "not_found", "message": "no route"})),
            };
            let text = answer.to_string();
            let mut stream = stream;
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nX-Andromeda-API-Version: 2\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{text}",
                text.len()
            );
        }
    });
    log
}

fn provider(enabled: bool, suggested: &str) -> Value {
    json!({"id": "anthropic", "display_name": "Anthropic", "family": "anthropic", "enabled": enabled,
           "secret": "anthropic_api_key", "secret_present": false, "models": ["claude-*"],
           "suggested": {"strong": suggested, "small": ""}})
}

fn view(routed: bool) -> Value {
    let listed = if routed {
        json!([{"purpose": "chat", "provider": "anthropic", "model": "claude-old", "lisa_model": "claude-old",
                "tier": "strong", "inherited": false}])
    } else {
        json!([])
    };
    json!({"generation": 3, "routes": listed, "fallback": [], "allow": [],
           "allow_extra": [], "model_grants": [], "lisa_env": {}, "lisa_env_digest": "x"})
}

/// The routes of a well-configured daemon, `extra` first so it wins.
fn routes(
    extra: Vec<(&str, Vec<(u16, Value)>)>,
    providers: &Value,
    routed: bool,
) -> Vec<(String, Vec<(u16, Value)>)> {
    let mut all: Vec<(String, Vec<(u16, Value)>)> =
        extra.into_iter().map(|(p, a)| (p.to_owned(), a)).collect();
    all.extend([
        ("GET /v2/health".to_owned(), vec![(200, json!({"status": "ok", "stopped": {"active": false}}))]),
        ("GET /v2/models/providers".to_owned(), vec![(200, json!({"generation": 3,
            "pricing_enabled": false, "providers": [providers]}))]),
        ("GET /v2/models/routes".to_owned(), vec![(200, view(routed))]),
        ("PUT /v2/secrets/".to_owned(), vec![(200, json!({"name": "anthropic_api_key", "created": true}))]),
        ("POST /v2/models/probe".to_owned(), vec![(200, json!({"provider": "anthropic", "ok": true,
            "http_status": 200, "latency_ms": 190, "model_listed": true, "models_sample": ["claude-x"]}))]),
        (format!("POST /v2/changes/{CHANGE}/apply"), vec![(200, json!({"change": {"id": CHANGE,
            "state": "applied", "result": {"generation": 4, "previous": 3}}}))]),
        ("POST /v2/changes".to_owned(), vec![(201, json!({"change": {"id": CHANGE, "state": "approved",
            "digest": "ab".repeat(32), "base_generation": 3, "decision": {"effect": "allow", "reasons": []}}}))]),
    ]);
    all
}

fn andromeda(socket: &Path, args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .arg("--socket")
        .arg(socket)
        .args(args)
        .env_remove("ANDROMEDA_SOCKET")
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = child.stdin.take().unwrap().write_all(stdin) {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe, "{error}");
    }
    child.wait_with_output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn key_file(dir: &Path, mode: u32) -> std::path::PathBuf {
    let path = dir.join("anthropic.key");
    std::fs::write(&path, format!("{KEY}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

fn sent(log: &Log, prefix: &str) -> Vec<Option<Value>> {
    log.lock()
        .unwrap()
        .iter()
        .filter(|(line, _)| line.starts_with(prefix))
        .map(|(_, body)| body.clone())
        .collect()
}

fn decoded(b64: &str) -> String {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bits = 0_u32;
    let mut count = 0;
    let mut out = Vec::new();
    for c in b64.bytes().filter(|c| *c != b'=') {
        bits = (bits << 6) | u32::try_from(alphabet.iter().position(|a| *a == c).unwrap()).unwrap();
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push(u8::try_from((bits >> count) & 0xff).unwrap());
        }
    }
    String::from_utf8(out).unwrap()
}

/// F01 §3.4, F01-A2: the key from a file only its owner reads is stored
/// under the provider's name (source `file`) and probed with the model;
/// the routes become the operator's change, approved and applied, and
/// generation 4 is said. The key shows nowhere.
#[test]
fn setup_stores_the_key_probes_it_and_writes_the_routes() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("d.sock");
    let log = daemon(&socket, routes(vec![], &provider(true, ""), false));
    let file = key_file(dir.path(), 0o600);
    let output = andromeda(
        &socket,
        &[
            "setup",
            "--non-interactive",
            "--provider",
            "anthropic",
            "--key-file",
            file.to_str().unwrap(),
            "--model",
            "claude-x",
        ],
        b"",
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let out = text(&output.stdout);
    assert!(out.contains("Generation 4 is active"), "{out}");
    assert!(out.contains("Talk to LISA: andromeda chat "), "{out}");
    assert!(out.contains("anthropic claude-x"), "{out}");
    for stream in [&output.stdout, &output.stderr] {
        assert!(!text(stream).contains(KEY));
    }
    let put = sent(&log, "PUT /v2/secrets/anthropic_api_key");
    assert_eq!(put, [Some(json!({"value": KEY, "source": "file"}))]);
    let probe = sent(&log, "POST /v2/models/probe");
    assert_eq!(
        probe,
        [Some(json!({"provider": "anthropic", "model": "claude-x"}))]
    );
    let change = sent(&log, "POST /v2/changes HTTP")[0].clone().unwrap();
    assert_eq!(change["base_generation"], 3);
    let op = &change["operations"][0];
    assert_eq!(
        (op["op"].as_str(), op["path"].as_str(), op["mode"].as_str()),
        (Some("put"), Some("models/routes.toml"), Some("0644"))
    );
    assert_eq!(
        decoded(op["content_b64"].as_str().unwrap()),
        "schema = 1\n\n[routes]\nchat = { provider = \"anthropic\", model = \"claude-x\" }\n\
         triage = { provider = \"anthropic\", model = \"claude-x\" }\n"
    );
    assert_eq!(
        sent(&log, &format!("POST /v2/changes/{CHANGE}/apply")),
        [Some(json!({"expected_digest": "ab".repeat(32)}))]
    );

    // --json: the report F01 §3.4 names, stdout one object.
    let socket = dir.path().join("json.sock");
    let _log = daemon(&socket, routes(vec![], &provider(true, ""), false));
    let output = andromeda(
        &socket,
        &[
            "--json",
            "setup",
            "--non-interactive",
            "--provider",
            "anthropic",
            "--key-file",
            "-",
            "--model",
            "claude-x",
        ],
        format!("{KEY}\n").as_bytes(),
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["secret"], "anthropic_api_key");
    assert_eq!(report["created"], true);
    assert_eq!(report["probe"]["ok"], true);
    assert_eq!(report["change"], CHANGE);
    assert_eq!(report["generation"], 4);
    assert_eq!(report["routes"]["generation"], 3);
}

/// Without --model: no routes yet takes the registry's suggestion; routes
/// already written are kept and only the key is stored.
#[test]
fn without_a_model_the_suggestion_or_the_routes_as_they_are() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("suggested.sock");
    let log = daemon(
        &socket,
        routes(vec![], &provider(true, "claude-suggested"), false),
    );
    let output = andromeda(
        &socket,
        &[
            "setup",
            "--non-interactive",
            "--provider",
            "anthropic",
            "--key-file",
            "-",
        ],
        KEY.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    let change = sent(&log, "POST /v2/changes HTTP")[0].clone().unwrap();
    assert!(
        decoded(change["operations"][0]["content_b64"].as_str().unwrap())
            .contains("claude-suggested")
    );

    let socket = dir.path().join("kept.sock");
    let log = daemon(&socket, routes(vec![], &provider(true, ""), true));
    let output = andromeda(
        &socket,
        &[
            "setup",
            "--non-interactive",
            "--provider",
            "anthropic",
            "--key-file",
            "-",
        ],
        KEY.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains("only the key was stored"),
        "{}",
        text(&output.stdout)
    );
    assert_eq!(sent(&log, "PUT /v2/secrets/").len(), 1);
    assert_eq!(sent(&log, "POST /v2/changes"), Vec::<Option<Value>>::new());
}

/// Everything that refuses without writing does so before the key is read
/// or anything is stored (F01 §3.4, F01-A15): the wizard without a terminal, a
/// key on the command line, the emergency stop, a provider not enabled or
/// not listed, no model to route to, a model LISA cannot route to it, a
/// key file others can read or another user owns.
/// One refusal: its name, the arguments, the provider listed, routes the
/// daemon answers first, the exit and what stderr says.
type Refusal = (
    &'static str,
    Vec<String>,
    Value,
    Vec<(&'static str, Vec<(u16, Value)>)>,
    i32,
    &'static str,
);

#[test]
#[allow(clippy::too_many_lines)] // One case per refusal.
fn refusals_write_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let exposed = key_file(dir.path(), 0o640);
    let exposed = exposed.to_str().unwrap().to_owned();
    let cases: Vec<Refusal> = vec![
        (
            "wizard",
            vec!["setup".into()],
            provider(true, ""),
            vec![],
            2,
            "asks its questions on a terminal",
        ),
        (
            "flags without --non-interactive",
            vec!["setup".into(), "--provider".into(), "anthropic".into()],
            provider(true, ""),
            vec![],
            2,
            "setup --non-interactive needs --provider and --key-file",
        ),
        (
            "stray",
            vec![
                "setup".into(),
                "--non-interactive".into(),
                "--provider".into(),
                "anthropic".into(),
                "--key-file".into(),
                "-".into(),
                KEY.into(),
            ],
            provider(true, ""),
            vec![],
            2,
            "",
        ),
        (
            "stopped",
            flags("claude-x"),
            provider(true, ""),
            vec![(
                "GET /v2/health",
                vec![(200, json!({"status": "ok", "stopped": {"active": true}}))],
            )],
            9,
            "emergency stop",
        ),
        (
            "disabled",
            flags("claude-x"),
            provider(false, ""),
            vec![],
            2,
            "is not enabled",
        ),
        (
            "unlisted",
            flags("claude-x"),
            {
                let mut openai = provider(true, "");
                openai["id"] = json!("openai");
                openai
            },
            vec![],
            7,
            "",
        ),
        (
            "no model",
            flags_without_model(),
            provider(true, ""),
            vec![],
            2,
            "--model is needed",
        ),
        (
            "unroutable",
            flags("gpt-4o"),
            provider(true, ""),
            vec![],
            2,
            "claude- prefix",
        ),
        (
            "no stop field",
            flags("claude-x"),
            provider(true, ""),
            vec![("GET /v2/health", vec![(200, json!({"status": "ok"}))])],
            1,
            "did not carry stopped.active",
        ),
        (
            "routes unreadable",
            flags_without_model(),
            provider(true, ""),
            vec![(
                "GET /v2/models/routes",
                vec![(
                    200,
                    json!({"generation": 3, "routes": [{"purpose": "chat", "provider": "anthropic",
                           "model": "claude-old"}], "fallback": [], "allow": []}),
                )],
            )],
            1,
            "did not carry routes[]",
        ),
        (
            "exposed file",
            vec![
                "setup".into(),
                "--non-interactive".into(),
                "--provider".into(),
                "anthropic".into(),
                "--key-file".into(),
                exposed.clone(),
                "--model".into(),
                "claude-x".into(),
            ],
            provider(true, ""),
            vec![],
            2,
            "group or by others",
        ),
    ];
    for (name, args, providers, extra, exit, says) in cases {
        let socket = dir.path().join(format!("{}.sock", name.replace(' ', "-")));
        let log = daemon(&socket, routes(extra, &providers, false));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let output = andromeda(&socket, &args, KEY.as_bytes());
        assert_eq!(
            output.status.code(),
            Some(exit),
            "{name}: {}",
            text(&output.stderr)
        );
        assert!(
            text(&output.stderr).contains(says),
            "{name}: {}",
            text(&output.stderr)
        );
        for stream in [&output.stdout, &output.stderr] {
            assert!(!text(stream).contains(KEY), "{name}");
        }
        assert_eq!(
            sent(&log, "PUT"),
            Vec::<Option<Value>>::new(),
            "{name}: a key was stored"
        );
        assert_eq!(
            sent(&log, "POST /v2/changes"),
            Vec::<Option<Value>>::new(),
            "{name}: a change was submitted"
        );
    }
}

fn flags(model: &str) -> Vec<String> {
    let mut args = flags_without_model();
    args.extend(["--model".into(), model.into()]);
    args
}

fn flags_without_model() -> Vec<String> {
    [
        "setup",
        "--non-interactive",
        "--provider",
        "anthropic",
        "--key-file",
        "-",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// A probe that fails, or a model the provider does not list, keeps the
/// key and writes no routes (exit 8); what T02 or the activation decide
/// is said as for `rescue reset-routes` (the shared opchange): asked for
/// an approval, the change is withdrawn (exit 5); rolled back, exit 8.
#[test]
fn a_failed_probe_or_a_refused_change_leaves_the_routes() {
    let dir = tempfile::tempdir().unwrap();
    let run = |name: &str, extra: Vec<(&str, Vec<(u16, Value)>)>| {
        let socket = dir.path().join(format!("{name}.sock"));
        let log = daemon(&socket, routes(extra, &provider(true, ""), false));
        (
            andromeda(
                &socket,
                &flags("claude-x")
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                KEY.as_bytes(),
            ),
            log,
        )
    };
    let (output, log) = run(
        "probe",
        vec![(
            "POST /v2/models/probe",
            vec![(
                200,
                json!({"provider": "anthropic",
        "ok": false, "http_status": 401, "error": {"kind": "auth", "message": "invalid x-api-key"}}),
            )],
        )],
    );
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    assert_eq!(sent(&log, "PUT").len(), 1, "the key is kept");
    assert_eq!(sent(&log, "POST /v2/changes"), Vec::<Option<Value>>::new());

    let (output, log) = run(
        "unlisted-model",
        vec![(
            "POST /v2/models/probe",
            vec![(
                200,
                json!({"provider": "anthropic",
        "ok": true, "http_status": 200, "model_listed": false}),
            )],
        )],
    );
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("is not in the model list"),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(sent(&log, "POST /v2/changes"), Vec::<Option<Value>>::new());

    // T02 asks: the change is left waiting (release item 35), the
    // approval and the change to apply named, exit 6; nothing withdrawn,
    // decided or applied.
    let ask = json!({"change": {"id": CHANGE, "state": "awaiting_approval", "digest": "ab".repeat(32),
        "decision": {"effect": "ask", "reasons": [{"code": "adds_egress"}], "approval": APPROVAL}}});
    let (output, log) = run("ask", vec![("POST /v2/changes", vec![(201, ask)])]);
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    let err = text(&output.stderr);
    for part in [
        format!("`andromeda approvals approve {APPROVAL}`"),
        format!("`andromeda change apply {CHANGE}`"),
        "The key is stored".to_owned(),
    ] {
        assert!(err.contains(&part), "{part}: {err}");
    }
    let requests: Vec<String> = log.lock().unwrap().iter().map(|(l, _)| l.clone()).collect();
    assert!(
        !requests
            .iter()
            .any(|r| r.contains("/withdraw") || r.contains("/decide") || r.contains("/apply")),
        "{requests:?}"
    );

    // An approval andromedad did not name (ADR 0007: none is made up).
    let unnamed = json!({"change": {"id": CHANGE, "state": "awaiting_approval",
        "digest": "ab".repeat(32), "decision": {"effect": "ask", "reasons": [], "approval": "x y"}}});
    let (output, _) = run(
        "ask-unnamed",
        vec![("POST /v2/changes", vec![(201, unnamed)])],
    );
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("`andromeda approvals list` shows it"),
        "{}",
        text(&output.stderr)
    );

    let apply = format!("POST /v2/changes/{CHANGE}/apply");
    let (output, _) = run(
        "rolled-back",
        vec![(
            apply.as_str(),
            vec![(
                422,
                json!({"error": "invalid_change",
        "message": "model.route failed", "details": {"reason": "verification_failed"}}),
            )],
        )],
    );
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("was rolled back"),
        "{}",
        text(&output.stderr)
    );
}

/// A scripted outcome: its name, the answers that differ from the happy
/// path, the exit and what the error says.
type Outcome<'a> = (&'a str, Vec<(&'a str, Vec<(u16, Value)>)>, i32, &'a str);

/// Every outcome of the change, with T10 §4.4's exit (#434 review): a
/// stale base is superseded (6), not refused; a validation refusal 1,
/// T02's deny 5, a state none of those 1, a 409 at apply 6, applied but
/// unverified 8; each stores the key once.
#[test]
fn every_outcome_of_the_change_has_its_exit() {
    let dir = tempfile::tempdir().unwrap();
    let run = |name: &str, extra: Vec<(&str, Vec<(u16, Value)>)>| {
        let socket = dir.path().join(format!("{name}.sock"));
        let log = daemon(&socket, routes(extra, &provider(true, ""), false));
        (
            andromeda(
                &socket,
                &flags("claude-x")
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                KEY.as_bytes(),
            ),
            log,
        )
    };
    let apply = format!("POST /v2/changes/{CHANGE}/apply");
    let cases = outcomes(&apply);
    for (name, extra, exit, says) in cases {
        let (output, log) = run(&name.replace(' ', "-"), extra);
        assert_eq!(
            output.status.code(),
            Some(exit),
            "{name}: {}",
            text(&output.stderr)
        );
        assert!(
            text(&output.stderr).contains(says),
            "{name}: {}",
            text(&output.stderr)
        );
        assert_eq!(sent(&log, "PUT").len(), 1, "{name}: the key is stored");
    }
}

/// The outcomes `every_outcome_of_the_change_has_its_exit` scripts, with
/// the change's apply route `apply`.
fn outcomes(apply: &str) -> Vec<Outcome<'_>> {
    let changes = |state: &str, decision: &Value, result: &Value| {
        json!({"change": {"id": CHANGE, "state": state, "digest": "ab".repeat(32),
                          "decision": decision, "result": result}})
    };
    vec![
        (
            "stale base",
            vec![(
                "POST /v2/changes",
                vec![(
                    201,
                    changes(
                        "rejected",
                        &json!({"effect": "deny", "reasons": [{"code": "generation_conflict"}]}),
                        &json!({"code": "generation_conflict"}),
                    ),
                )],
            )],
            6,
            "Run the command again",
        ),
        (
            "validation",
            vec![(
                "POST /v2/changes",
                vec![(
                    201,
                    changes(
                        "rejected",
                        &Value::Null,
                        &json!({"code": "manifest_invalid"}),
                    ),
                )],
            )],
            1,
            "refused change",
        ),
        (
            "deny",
            vec![(
                "POST /v2/changes",
                vec![(
                    201,
                    changes(
                        "rejected",
                        &json!({"effect": "deny", "reasons": [{"code": "ring0_immutable"}]}),
                        &Value::Null,
                    ),
                )],
            )],
            5,
            "refused change",
        ),
        (
            "unknown state",
            vec![(
                "POST /v2/changes",
                vec![(201, changes("proposed", &Value::Null, &Value::Null))],
            )],
            1,
            "what became of it is not known",
        ),
        (
            "superseded",
            vec![(
                apply,
                vec![(409, json!({"error": "generation_conflict", "message": "x"}))],
            )],
            6,
            "Run the command again",
        ),
        (
            "unverified",
            vec![(
                apply,
                vec![(
                    200,
                    json!({"change": {"id": CHANGE, "state": "applied",
            "result": {"generation": 4, "verified": false, "code": "verification_unrecovered"}}}),
                )],
            )],
            8,
            "needs a person",
        ),
    ]
}

/// `--json` prints the report on a failure after the key was stored
/// (#434 review): rolled back, it names the change; applied but
/// unverified, the generation now current as well.
#[test]
fn json_reports_a_failure_after_the_key_is_stored() {
    let dir = tempfile::tempdir().unwrap();
    let apply = format!("POST /v2/changes/{CHANGE}/apply");
    let socket = dir.path().join("json-failed.sock");
    let _log = daemon(
        &socket,
        routes(
            vec![(
                apply.as_str(),
                vec![(
                    422,
                    json!({"error": "invalid_change",
        "message": "model.route failed", "details": {"reason": "verification_failed"}}),
                )],
            )],
            &provider(true, ""),
            false,
        ),
    );
    let mut args = vec!["--json".to_owned()];
    args.extend(flags("claude-x"));
    let output = andromeda(
        &socket,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
        KEY.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["secret"], "anthropic_api_key");
    assert_eq!(report["change"], CHANGE);
    assert_eq!(report["generation"], Value::Null);

    // Applied but unverified: the report names the generation now current.
    let socket = dir.path().join("json-unverified.sock");
    let _log = daemon(
        &socket,
        routes(
            vec![(
                apply.as_str(),
                vec![(
                    200,
                    json!({"change": {"id": CHANGE,
        "state": "applied", "result": {"generation": 4, "verified": false,
        "code": "verification_unrecovered"}}}),
                )],
            )],
            &provider(true, ""),
            false,
        ),
    );
    let output = andromeda(
        &socket,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
        KEY.as_bytes(),
    );
    assert_eq!(output.status.code(), Some(8), "{}", text(&output.stderr));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["change"], CHANGE);
    assert_eq!(report["generation"], 4);
}

/// The wizard on a pseudo-terminal: the child's stdin, stdout and stderr
/// are the terminal; what it shows is read as it comes, and each answer
/// is typed only once its prompt is there.
struct Terminal {
    master: std::fs::File,
    slave: std::fs::File,
    child: std::process::Child,
    shown: std::sync::mpsc::Receiver<Vec<u8>>,
    seen: Vec<u8>,
    /// Where the next [`Terminal::expect`] starts looking.
    cursor: usize,
}

impl Terminal {
    fn start(socket: &Path) -> Self {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(name.to_str().unwrap())
            .unwrap();
        let master = std::fs::File::from(master);
        let child = Command::new(env!("CARGO_BIN_EXE_andromeda"))
            .arg("--socket")
            .arg(socket)
            .arg("setup")
            .env_remove("ANDROMEDA_SOCKET")
            .env_remove("LC_ALL")
            .env_remove("LC_MESSAGES")
            .env_remove("LANG")
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave.try_clone().unwrap())
            .spawn()
            .unwrap();
        let mut reader = master.try_clone().unwrap();
        let (sender, shown) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut chunk = [0_u8; 4096];
            while let Ok(read) = reader.read(&mut chunk) {
                if read == 0 || sender.send(chunk[..read].to_vec()).is_err() {
                    return;
                }
            }
        });
        Self {
            master,
            slave,
            child,
            shown,
            seen: Vec::new(),
            cursor: 0,
        }
    }

    /// Waits until `text` is shown after what was already matched.
    fn expect(&mut self, text: &str) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            let after = String::from_utf8_lossy(&self.seen[self.cursor..]).into_owned();
            if let Some(at) = after.find(text) {
                self.cursor += after[..at + text.len()].len();
                return;
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let chunk = self
                .shown
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("{text:?} never shown; the terminal: {after}"));
            self.seen.extend(chunk);
        }
    }

    /// Types `line` and Enter.
    fn type_line(&mut self, line: &str) {
        self.master
            .write_all(format!("{line}\n").as_bytes())
            .unwrap();
    }

    /// Ends the input (^D at the start of a line).
    fn end_input(&mut self) {
        self.master.write_all(&[4]).unwrap();
    }

    /// The exit code and everything the terminal showed.
    fn finish(mut self) -> (Option<i32>, String) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "still running; the terminal: {}",
                String::from_utf8_lossy(&self.seen)
            );
            while let Ok(chunk) = self
                .shown
                .recv_timeout(std::time::Duration::from_millis(50))
            {
                self.seen.extend(chunk);
            }
        };
        while let Ok(chunk) = self
            .shown
            .recv_timeout(std::time::Duration::from_millis(300))
        {
            self.seen.extend(chunk);
        }
        let echo = rustix::termios::tcgetattr(&self.slave)
            .unwrap()
            .local_modes
            .contains(rustix::termios::LocalModes::ECHO);
        assert!(echo, "echo is back on");
        (
            status.code(),
            String::from_utf8_lossy(&self.seen).into_owned(),
        )
    }
}

/// A probe that passes, with the provider's models (`gpt-4o` is not one
/// the `claude-*` pattern allows, so it is not listed).
fn probe_ok() -> (u16, Value) {
    (
        200,
        json!({"provider": "anthropic", "ok": true, "http_status": 200, "latency_ms": 190,
               "models_sample": ["claude-mock-a", "claude-mock-b", "gpt-4o"]}),
    )
}

fn probe_failed() -> (u16, Value) {
    (
        200,
        json!({"provider": "anthropic", "ok": false, "http_status": 401,
               "error": {"kind": "auth", "message": "invalid x-api-key"}}),
    )
}

/// The routes file the one change put, decoded, and how many operations
/// it had.
fn routes_put(log: &Log) -> (String, usize) {
    let changes = sent(log, "POST /v2/changes HTTP");
    assert_eq!(changes.len(), 1, "one change: {changes:?}");
    let operations = changes[0].as_ref().unwrap()["operations"]
        .as_array()
        .unwrap()
        .clone();
    let routes = operations
        .iter()
        .find(|op| op["path"] == "models/routes.toml")
        .unwrap();
    (
        decoded(routes["content_b64"].as_str().unwrap()),
        operations.len(),
    )
}

/// F01 §3.2, F01-A1: on a first run the wizard's four steps. A provider
/// is chosen, its key is typed (never echoed), stored and probed, the
/// strong model is the release's recommendation on Enter and the small one
/// is picked by number, and the plan, once confirmed, becomes the
/// operator's change: generation 4.
#[test]
fn the_wizard_stores_a_key_and_writes_the_routes_chosen() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("w.sock");
    let mut anthropic = provider(true, "claude-mock-b");
    anthropic["suggested"]["small"] = json!("claude-mock-a");
    let log = daemon(
        &socket,
        routes(
            vec![("POST /v2/models/probe", vec![probe_ok()])],
            &anthropic,
            false,
        ),
    );
    let mut terminal = Terminal::start(&socket);
    terminal.expect("first configuration");
    terminal.expect("Step 1 of 4");
    terminal.expect("1) Anthropic");
    terminal.expect("Numbers, several separated by commas: ");
    terminal.type_line("1");
    terminal.expect("Step 2 of 4");
    terminal.expect("(input is not echoed): ");
    terminal.type_line(KEY);
    terminal.expect("Step 3 of 4");
    terminal.expect("anthropic's models");
    terminal.expect("2) claude-mock-b      ← the release's recommendation");
    terminal.expect("(strong tier) [2]: ");
    terminal.type_line("");
    terminal.expect("1) claude-mock-a      ← the release's recommendation");
    terminal.expect("(small tier");
    terminal.type_line("1");
    terminal.expect("A new generation will hold:");
    terminal.expect("chat · plan · execute   anthropic   claude-mock-b");
    terminal.expect("triage · summarize      anthropic   claude-mock-a");
    terminal.expect("Continue? [Y/n]: ");
    terminal.type_line("y");
    terminal.expect("Generation 4 is active");
    terminal.expect("Done. Talk to LISA: andromeda chat ");
    let (code, shown) = terminal.finish();
    assert_eq!(code, Some(0), "{shown}");
    assert!(!shown.contains(KEY), "echoed: {shown}");
    assert!(!shown.contains("gpt-4o"), "{shown}");
    assert_eq!(
        sent(&log, "PUT /v2/secrets/anthropic_api_key"),
        [Some(json!({"value": KEY, "source": "tty"}))]
    );
    let (file, operations) = routes_put(&log);
    assert_eq!(operations, 1, "an enabled provider needs no providers.toml");
    assert!(
        file.contains(r#"chat = { provider = "anthropic", model = "claude-mock-b" }"#),
        "{file}"
    );
    assert!(
        file.contains(r#"triage = { provider = "anthropic", model = "claude-mock-a" }"#),
        "{file}"
    );
}

/// F01 §3.2 step 2: a key whose probe fails is typed again (`r`), kept
/// (`k`: no model list then, so the model is typed), or deleted and the
/// provider skipped (`s`). Ended early, the wizard writes no routes and
/// says which keys stay stored.
#[test]
fn a_failed_probe_offers_retype_keep_or_skip() {
    let dir = tempfile::tempdir().unwrap();

    // r, then the second key passes; the input ends at the strong model.
    let socket = dir.path().join("r.sock");
    let log = daemon(
        &socket,
        routes(
            vec![("POST /v2/models/probe", vec![probe_failed(), probe_ok()])],
            &provider(true, ""),
            false,
        ),
    );
    let mut terminal = Terminal::start(&socket);
    terminal.expect("commas: ");
    terminal.type_line("1");
    terminal.expect("(input is not echoed): ");
    terminal.type_line("sk-wrong-0123456789");
    terminal.expect("r) type it again");
    terminal.expect("Choose [r]: ");
    terminal.type_line("r");
    terminal.expect("(input is not echoed): ");
    terminal.type_line(KEY);
    terminal.expect("(strong tier): ");
    terminal.end_input();
    let (code, shown) = terminal.finish();
    assert_eq!(code, Some(1), "{shown}");
    assert!(shown.contains("anthropic_api_key"), "{shown}");
    assert!(
        !shown.contains("sk-wrong") && !shown.contains(KEY),
        "{shown}"
    );
    assert_eq!(sent(&log, "PUT /v2/secrets/").len(), 2);
    assert_eq!(sent(&log, "POST /v2/changes"), Vec::<Option<Value>>::new());

    // k: kept without a model list, so both models are typed.
    let socket = dir.path().join("k.sock");
    let log = daemon(
        &socket,
        routes(
            vec![("POST /v2/models/probe", vec![probe_failed()])],
            &provider(true, ""),
            false,
        ),
    );
    let mut terminal = Terminal::start(&socket);
    terminal.expect("commas: ");
    terminal.type_line("1");
    terminal.expect("(input is not echoed): ");
    terminal.type_line(KEY);
    terminal.expect("Choose [r]: ");
    terminal.type_line("k");
    terminal.expect("gave no model list");
    terminal.expect("Model id: ");
    terminal.type_line("gpt-4o");
    terminal.expect("LISA cannot route this model to anthropic");
    terminal.expect("Model id: ");
    terminal.type_line("claude-typed");
    terminal.expect("Model id: ");
    terminal.type_line("claude-typed-small");
    terminal.expect("Continue? [Y/n]: ");
    terminal.type_line("");
    terminal.expect("Generation 4 is active");
    let (code, shown) = terminal.finish();
    assert_eq!(code, Some(0), "{shown}");
    let (file, _) = routes_put(&log);
    assert!(file.contains(r#"model = "claude-typed" }"#), "{file}");
    assert!(file.contains(r#"model = "claude-typed-small" }"#), "{file}");

    // s: the key is deleted; with no keyed provider nothing is written.
    let socket = dir.path().join("s.sock");
    let log = daemon(
        &socket,
        routes(
            vec![
                ("POST /v2/models/probe", vec![probe_failed()]),
                (
                    "DELETE /v2/secrets/anthropic_api_key",
                    vec![(200, json!({"deleted": "anthropic_api_key"}))],
                ),
            ],
            &provider(true, ""),
            false,
        ),
    );
    let mut terminal = Terminal::start(&socket);
    terminal.expect("commas: ");
    terminal.type_line("1");
    terminal.expect("(input is not echoed): ");
    terminal.type_line(KEY);
    terminal.expect("Choose [r]: ");
    terminal.type_line("s");
    terminal.expect("No chosen provider has a key");
    let (code, shown) = terminal.finish();
    assert_eq!(code, Some(1), "{shown}");
    assert!(shown.contains("nothing was stored"), "{shown}");
    assert_eq!(sent(&log, "DELETE /v2/secrets/anthropic_api_key").len(), 1);
    assert_eq!(sent(&log, "POST /v2/changes"), Vec::<Option<Value>>::new());
}

/// F01 §3.1: once a machine is configured, the menu. A wrong choice is
/// said; `2` changes the default model, here found by a keyword and then
/// its number, the small tier the same on Enter.
#[test]
fn the_menu_changes_the_default_model() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("m.sock");
    let mut anthropic = provider(true, "");
    anthropic["secret_present"] = json!(true);
    let log = daemon(
        &socket,
        routes(
            vec![("POST /v2/models/probe", vec![probe_ok()])],
            &anthropic,
            true,
        ),
    );
    let mut terminal = Terminal::start(&socket);
    terminal.expect("· configuration");
    terminal.expect("route chat");
    terminal.expect("claude-old");
    terminal.expect("1) add a provider");
    terminal.expect("Choose: ");
    terminal.type_line("x");
    terminal.expect("Not one of the choices");
    terminal.expect("Choose: ");
    terminal.type_line("2");
    terminal.expect("(strong tier): ");
    terminal.type_line("mock-b");
    terminal.expect("anthropic's models (from the provider, 1)");
    terminal.expect("(strong tier): ");
    terminal.type_line("1");
    terminal.expect("(small tier");
    terminal.type_line("");
    terminal.expect("Continue? [Y/n]: ");
    terminal.type_line("yes");
    terminal.expect("Generation 4 is active");
    let (code, shown) = terminal.finish();
    assert_eq!(code, Some(0), "{shown}");
    assert!(sent(&log, "PUT /v2/secrets/").is_empty(), "no key typed");
    let (file, _) = routes_put(&log);
    assert!(
        file.contains(r#"chat = { provider = "anthropic", model = "claude-mock-b" }"#),
        "{file}"
    );
    assert!(
        file.contains(r#"triage = { provider = "anthropic", model = "claude-mock-b" }"#),
        "{file}"
    );
}

fn local(source: &str) -> Value {
    json!({"id": "local", "display_name": "Local", "family": "openai-compatible",
           "enabled": false, "secret": null, "secret_present": null, "models": [],
           "source": source, "overridden": [], "suggested": {"strong": "", "small": ""}})
}

/// The preview of the change, its `models/providers.toml` diff as given.
fn preview(digest: &str, diff: &str) -> (u16, Value) {
    (
        200,
        json!({"change": CHANGE, "digest": digest, "files": [
            {"domain": "andromeda", "path": "models/routes.toml", "op": "put", "is_text": true,
             "diff": "--- a/models/routes.toml\n+++ b/models/routes.toml\n@@ -1 +1,4 @@\n-schema = 1\n+schema = 1\n"},
            {"domain": "andromeda", "path": "models/providers.toml", "op": "put", "is_text": true,
             "diff": diff}]}),
    )
}

/// Enabling only adds to the factory's `schema = 1`.
const ADDS_ONLY: &str = "--- a/models/providers.toml\n+++ b/models/providers.toml\n\
    @@ -1 +1,5 @@\n schema = 1\n+\n+[[provider]]\n+id = \"local\"\n+enabled = true\n";

/// The factory `models/providers.toml` as the image installs it: comments,
/// `schema = 1`, a commented-out example.
const FACTORY: &str = include_str!("../../andromeda-harness/defaults/models/providers.toml");

/// What setup puts to enable `local`.
const ENABLING_LOCAL: &str = "schema = 1\n\n[[provider]]\nid = \"local\"\nenabled = true\n";

/// The diff andromedad's preview shows for `before` → setup's file: T08's
/// `preview.rs` (`file_diff`), `similar`'s unified line diff with the same
/// timeout and headers (#435 re-review: from real bytes, not a fake).
fn preview_diff(before: &str) -> String {
    similar::TextDiff::configure()
        .timeout(std::time::Duration::from_millis(500))
        .diff_lines(before, ENABLING_LOCAL)
        .unified_diff()
        .header("a/models/providers.toml", "b/models/providers.toml")
        .to_string()
}

/// Enabling would take a price table with it.
const REMOVES: &str = "--- a/models/providers.toml\n+++ b/models/providers.toml\n\
    @@ -1,5 +1,5 @@\n schema = 1\n \n-[[price]]\n-provider = \"anthropic\"\n+[[provider]]\n+id = \"local\"\n";

/// The first run choosing `local` on a daemon answering `extra` first: up
/// to step 4's `y` when the models are asked, else until it exits.
fn enable_local(
    dir: &Path,
    name: &str,
    extra: Vec<(&str, Vec<(u16, Value)>)>,
) -> (Option<i32>, String, Log) {
    let socket = dir.join(format!("{name}.sock"));
    let log = daemon(&socket, routes(extra, &local("builtin"), false));
    let mut terminal = Terminal::start(&socket);
    terminal.expect("commas: ");
    terminal.type_line("1");
    terminal.expect("local needs no key.");
    terminal.expect("Step 3 of 4");
    let asks = {
        // Either the model is asked, or the wizard says why it stops.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            while let Ok(chunk) = terminal
                .shown
                .recv_timeout(std::time::Duration::from_millis(50))
            {
                terminal.seen.extend(chunk);
            }
            let after = String::from_utf8_lossy(&terminal.seen[terminal.cursor..]).into_owned();
            if after.contains("Model id: ") {
                break true;
            }
            if terminal.child.try_wait().unwrap().is_some() || std::time::Instant::now() > deadline
            {
                break false;
            }
        }
    };
    if asks {
        terminal.expect("Model id: ");
        terminal.type_line("llama3.1:8b");
        terminal.expect("Model id: ");
        terminal.type_line("llama3.1:8b");
        terminal.expect("models/providers.toml   local enabled (the whole file is replaced");
        terminal.expect("Continue? [Y/n]: ");
        terminal.type_line("y");
    }
    let (code, shown) = terminal.finish();
    (code, shown, log)
}

fn requested(log: &Log) -> Vec<String> {
    log.lock()
        .unwrap()
        .iter()
        .map(|(line, _)| line.clone())
        .collect()
}

/// F01 §3.2: `local` needs no key and is enabled by the same change, which
/// puts the whole of `models/providers.toml` (#435 review). So it is put
/// only when the change's preview shows the file losing no line (a price
/// table would go with it), bound to the change's digest, before the
/// change is applied.
#[test]
fn the_wizard_enables_local_only_over_the_factory_file() {
    let dir = tempfile::tempdir().unwrap();
    let digest = "ab".repeat(32);
    let preview_route = format!("POST /v2/changes/{CHANGE}/preview");
    let withdraw_route = format!("POST /v2/changes/{CHANGE}/withdraw");
    let withdrawn = (200, json!({"change": {"id": CHANGE, "state": "withdrawn"}}));

    // Over the real factory file: its comments and example go, which is
    // no loss.
    let factory = preview_diff(FACTORY);
    assert!(factory.contains("\n-# [[provider]]\n"), "{factory}");
    let (code, shown, log) = enable_local(
        dir.path(),
        "clean",
        vec![(preview_route.as_str(), vec![preview(&digest, &factory)])],
    );
    assert_eq!(code, Some(0), "{shown}");
    assert!(shown.contains("Generation 4 is active"), "{shown}");
    let changes = sent(&log, "POST /v2/changes HTTP");
    let operations = changes[0].as_ref().unwrap()["operations"].clone();
    assert_eq!(operations[1]["path"], "models/providers.toml");
    assert_eq!(
        decoded(operations[1]["content_b64"].as_str().unwrap()),
        "schema = 1\n\n[[provider]]\nid = \"local\"\nenabled = true\n"
    );
    let order = requested(&log);
    let previewed = order.iter().position(|l| l.contains("/preview")).unwrap();
    let applied = order.iter().position(|l| l.contains("/apply")).unwrap();
    assert!(previewed < applied, "{order:?}");

    // Not proven: the change is withdrawn, never applied (exit 1).
    let mut truncated = preview(&digest, ADDS_ONLY);
    truncated.1["files"][1]["truncated"] = json!(true);
    let mut binary = preview(&digest, ADDS_ONLY);
    binary.1["files"][1]["is_text"] = json!(false);
    // An administrator's price table below the factory's text.
    let priced = preview_diff(&format!(
        "{FACTORY}\n[pricing]\nenabled = false\n\n[[price]]\nprovider = \"anthropic\"\n\
         models = [\"claude-*\"]\ninput_usd_micros_per_mtok = 1\noutput_usd_micros_per_mtok = 1\n"
    ));
    for (name, answer, exit) in [
        ("removes", preview(&digest, REMOVES), 1),
        ("price table", preview(&digest, &priced), 1),
        ("other digest", preview(&"cd".repeat(32), ADDS_ONLY), 1),
        ("truncated", truncated, 1),
        ("binary", binary, 1),
        (
            "no preview",
            (404, json!({"error": "not_found", "message": "x"})),
            7,
        ),
        (
            "stopped meanwhile",
            (503, json!({"error": "stopped", "message": "x"})),
            9,
        ),
    ] {
        let (code, shown, log) = enable_local(
            dir.path(),
            &name.replace(' ', "-"),
            vec![
                (preview_route.as_str(), vec![answer]),
                (withdraw_route.as_str(), vec![withdrawn.clone()]),
            ],
        );
        assert_eq!(code, Some(exit), "{name}: {shown}");
        assert!(
            shown.contains("would remove settings from it"),
            "{name}: {shown}"
        );
        assert!(
            shown.contains("`andromeda change propose`"),
            "{name}: {shown}"
        );
        assert!(
            shown.contains("The change was withdrawn"),
            "{name}: {shown}"
        );
        let order = requested(&log);
        assert!(
            order.iter().any(|l| l.contains("/withdraw")),
            "{name}: {order:?}"
        );
        assert!(
            !order.iter().any(|l| l.contains("/apply")),
            "{name}: {order:?}"
        );
    }
}

/// What the providers view shows stops the enabling before any model is
/// chosen, and writes nothing (#435 review): an override, pricing turned
/// on, `pricing_enabled` missing (ADR 0007), or providers read from
/// another generation than the routes the change would be based on.
#[test]
fn the_wizard_refuses_to_enable_what_the_view_shows_in_the_way() {
    let dir = tempfile::tempdir().unwrap();
    let listing = |generation: Value, priced: Value, entry: Value| {
        (
            200,
            json!({"generation": generation, "pricing_enabled": priced, "providers": [entry]}),
        )
    };
    for (name, answer, exit, says) in [
        (
            "override",
            listing(json!(3), json!(false), local("overlay")),
            1,
            "already holds other overrides",
        ),
        (
            "priced",
            listing(json!(3), json!(true), local("builtin")),
            1,
            "turns pricing on",
        ),
        (
            "no pricing field",
            listing(json!(3), Value::Null, local("builtin")),
            1,
            "did not carry pricing_enabled",
        ),
        (
            "other generation",
            listing(json!(2), json!(false), local("builtin")),
            6,
            "come from different generations",
        ),
    ] {
        let (code, shown, log) = enable_local(
            dir.path(),
            &name.replace(' ', "-"),
            vec![("GET /v2/models/providers", vec![answer])],
        );
        assert_eq!(code, Some(exit), "{name}: {shown}");
        assert!(shown.contains(says), "{name}: {shown}");
        assert!(!shown.contains("Model id: "), "{name}: {shown}");
        if exit == 1 && !says.starts_with("did not carry") {
            assert!(
                shown.contains("`andromeda change propose`"),
                "{name}: {shown}"
            );
        }
        assert_eq!(
            sent(&log, "POST /v2/changes"),
            Vec::<Option<Value>>::new(),
            "{name}"
        );
    }
}

/// #435 review: without full principal separation, enabling is a Ring 1
/// loosening T02 asks about. Step 1 says so; the change is left waiting
/// (release item 35) with the approval and the apply to run, exit 6, and
/// the message names the enabling, not a key never stored.
#[test]
fn enabling_without_full_separation_is_said_and_left_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let digest = "ab".repeat(32);
    let preview_route = format!("POST /v2/changes/{CHANGE}/preview");
    let withdraw_route = format!("POST /v2/changes/{CHANGE}/withdraw");
    let run = |name: &str, diff: &str| {
        let awaiting = (
            201,
            json!({"change": {"id": CHANGE, "state": "awaiting_approval",
            "digest": digest, "decision": {"effect": "ask",
            "reasons": [{"code": "ring1_loosen", "message": "x"}], "approval": APPROVAL}}}),
        );
        enable_local(
            dir.path(),
            name,
            vec![
                (
                    "GET /v2/posture",
                    vec![(
                        200,
                        json!({"posture": {"kind": "disposable", "boundary": "container",
                        "principal_separation": "degraded", "egress_control": "enforced"}}),
                    )],
                ),
                (preview_route.as_str(), vec![preview(&digest, diff)]),
                (
                    withdraw_route.as_str(),
                    vec![(200, json!({"change": {"id": CHANGE, "state": "withdrawn"}}))],
                ),
                ("POST /v2/changes HTTP", vec![awaiting]),
            ],
        )
    };

    // Over the factory file: proven, then left waiting (exit 6).
    let (code, shown, log) = run("degraded", &preview_diff(FACTORY));
    assert_eq!(code, Some(6), "{shown}");
    assert!(
        shown.contains("With principal separation degraded, enabling a provider needs an approval"),
        "{shown}"
    );
    assert!(
        shown.contains("Enabling local is a Ring 1 loosening"),
        "{shown}"
    );
    assert!(
        shown.contains(&format!("`andromeda approvals approve {APPROVAL}`")),
        "{shown}"
    );
    assert!(
        shown.contains(&format!("`andromeda change apply {CHANGE}`")),
        "{shown}"
    );
    assert!(!shown.contains("The key is stored"), "{shown}");
    let order = requested(&log);
    assert!(order.iter().any(|l| l.contains("/preview")), "{order:?}");
    assert!(
        !order
            .iter()
            .any(|l| l.contains("/apply") || l.contains("/withdraw") || l.contains("/decide")),
        "{order:?}"
    );

    // #439 review: a waiting change is proven too. Over a price table it
    // is withdrawn (exit 1), and nobody is told to approve it.
    let priced = preview_diff(&format!(
        "{FACTORY}\n[[price]]\nprovider = \"anthropic\"\nmodels = [\"claude-*\"]\n\
         input_usd_micros_per_mtok = 1\noutput_usd_micros_per_mtok = 1\n"
    ));
    let (code, shown, log) = run("degraded-priced", &priced);
    assert_eq!(code, Some(1), "{shown}");
    assert!(shown.contains("would remove settings from it"), "{shown}");
    assert!(!shown.contains("approvals approve"), "{shown}");
    let order = requested(&log);
    assert!(order.iter().any(|l| l.contains("/withdraw")), "{order:?}");
    assert!(
        !order
            .iter()
            .any(|l| l.contains("/apply") || l.contains("/decide")),
        "{order:?}"
    );
}

/// F01-A15 on a terminal too: under the emergency stop the wizard asks
/// nothing (exit 9), and an unreadable health is no "not stopped" (1).
#[test]
fn the_wizard_asks_nothing_under_the_stop() {
    let dir = tempfile::tempdir().unwrap();
    for (name, health, exit) in [
        (
            "stopped",
            json!({"status": "ok", "stopped": {"active": true}}),
            9,
        ),
        ("unknown", json!({"status": "ok"}), 1),
    ] {
        let socket = dir.path().join(format!("{name}.sock"));
        let log = daemon(
            &socket,
            routes(
                vec![("GET /v2/health", vec![(200, health)])],
                &provider(true, ""),
                false,
            ),
        );
        let terminal = Terminal::start(&socket);
        let (code, shown) = terminal.finish();
        assert_eq!(code, Some(exit), "{name}: {shown}");
        assert!(!shown.contains("commas"), "{name}: {shown}");
        let requests: Vec<String> = log.lock().unwrap().iter().map(|(l, _)| l.clone()).collect();
        assert_eq!(requests.len(), 1, "{name}: {requests:?}");
    }
}

/// #435 review: the menu's `1` enables nothing and says so, and asks
/// before replacing a key already stored (T10 §4.6.1: here `n`, so no
/// `PUT`); its `2` reaches a provider that needs no key (`local`) and
/// enables it with the routes.
#[test]
fn the_menu_adds_without_enabling_and_reaches_local() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("menu.sock");
    let mut anthropic = provider(true, "");
    anthropic["secret_present"] = json!(true);
    anthropic["source"] = json!("builtin");
    anthropic["overridden"] = json!([]);
    let preview_route = format!("POST /v2/changes/{CHANGE}/preview");
    let log = daemon(
        &socket,
        routes(
            vec![
                (
                    "GET /v2/models/providers",
                    vec![(
                        200,
                        json!({"generation": 3, "pricing_enabled": false,
                                      "providers": [anthropic, local("builtin")]}),
                    )],
                ),
                // The kept key, then the menu's 2: anthropic, then local.
                (
                    "POST /v2/models/probe",
                    vec![
                        probe_ok(),
                        probe_ok(),
                        (404, json!({"error": "not_found", "message": "x"})),
                    ],
                ),
                (
                    preview_route.as_str(),
                    vec![preview(&"ab".repeat(32), ADDS_ONLY)],
                ),
            ],
            &provider(true, ""),
            true,
        ),
    );
    let mut terminal = Terminal::start(&socket);
    terminal.expect("Choose: ");
    terminal.type_line("1");
    terminal.expect("local   not enabled; storing a key does not enable it");
    terminal.expect("commas: ");
    terminal.type_line("1,2");
    terminal.expect("anthropic_api_key already exists. Replace it? [y/N] ");
    terminal.type_line("n");
    terminal.expect("anthropic_api_key is kept as it is.");
    terminal.expect("local needs no key.");
    terminal.expect("Choose: ");
    terminal.type_line("2");
    terminal.expect("1) anthropic   2) local");
    terminal.expect("Choose [1]: ");
    terminal.type_line("2");
    terminal.expect("Model id: ");
    terminal.type_line("llama3.1:8b");
    terminal.expect("Model id: ");
    terminal.type_line("");
    terminal.expect("Model id: ");
    terminal.type_line("llama3.1:8b");
    terminal.expect("local enabled");
    terminal.expect("Continue? [Y/n]: ");
    terminal.type_line("y");
    terminal.expect("Generation 4 is active");
    let (code, shown) = terminal.finish();
    assert_eq!(code, Some(0), "{shown}");
    assert_eq!(
        sent(&log, "PUT /v2/secrets/"),
        Vec::<Option<Value>>::new(),
        "no key replaced"
    );
    let (file, operations) = routes_put(&log);
    assert_eq!(operations, 2, "local is enabled with the routes");
    assert!(
        file.contains(r#"chat = { provider = "local", model = "llama3.1:8b" }"#),
        "{file}"
    );
}

/// ADR 0007 (#435 review): a provider list setup cannot read is no empty
/// one: no `providers` array, a `secret` that is neither a valid name nor
/// an explicit `null`, no `enabled`, a `secret_present` that is no boolean.
/// Nothing is asked, nothing written (exit 1), on a terminal or not.
#[test]
fn an_unreadable_provider_list_asks_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let with = |field: &str, value: Value| {
        let mut entry = provider(true, "");
        if value.is_null() {
            entry.as_object_mut().unwrap().remove(field);
        } else {
            entry[field] = value;
        }
        json!({"generation": 3, "pricing_enabled": false, "providers": [entry]})
    };
    for (name, listing, says) in [
        (
            "no array",
            json!({"generation": 3, "pricing_enabled": false}),
            "providers",
        ),
        (
            "numeric secret",
            with("secret", json!(5)),
            "providers[].secret",
        ),
        (
            "bad secret name",
            with("secret", json!("../health")),
            "providers[].secret",
        ),
        (
            "no secret",
            with("secret", Value::Null),
            "providers[].secret",
        ),
        (
            "no enabled",
            with("enabled", Value::Null),
            "providers[].enabled",
        ),
        (
            "odd secret_present",
            with("secret_present", json!("yes")),
            "providers[].secret_present",
        ),
    ] {
        let socket = dir.path().join(format!("{}.sock", name.replace(' ', "-")));
        let log = daemon(
            &socket,
            routes(
                vec![("GET /v2/models/providers", vec![(200, listing.clone())])],
                &provider(true, ""),
                false,
            ),
        );
        let (code, shown) = Terminal::start(&socket).finish();
        assert_eq!(code, Some(1), "{name}: {shown}");
        assert!(
            shown.contains(&format!("did not carry {says}:")),
            "{name}: {shown}"
        );
        assert!(!shown.contains("commas"), "{name}: {shown}");
        assert_eq!(
            sent(&log, "PUT /v2/secrets/"),
            Vec::<Option<Value>>::new(),
            "{name}"
        );

        let file = key_file(dir.path(), 0o600);
        let output = andromeda(
            &socket,
            &[
                "setup",
                "--non-interactive",
                "--provider",
                "anthropic",
                "--key-file",
                file.to_str().unwrap(),
                "--model",
                "claude-x",
            ],
            b"",
        );
        assert_eq!(
            output.status.code(),
            Some(1),
            "{name}: {}",
            text(&output.stderr)
        );
        assert_eq!(
            sent(&log, "PUT /v2/secrets/"),
            Vec::<Option<Value>>::new(),
            "{name}"
        );
    }
}

/// #435 review: a probe that could not be made is no "andromedad does not
/// probe": the key is untested and `r`/`k`/`s` are offered; a failed `PUT`
/// ends the wizard with its own exit (T10 §4.4: 403 is 4); a `DELETE` that
/// fails on `s` is said, and the end names the key still stored. Ending
/// says one thing, never "nothing was changed" after a key was stored.
#[test]
fn failures_in_step_2_are_said_as_they_are() {
    let dir = tempfile::tempdir().unwrap();
    let boom = (
        500,
        json!({"error": "internal_error", "message": "probe broke"}),
    );

    let socket = dir.path().join("probe-error.sock");
    let _log = daemon(
        &socket,
        routes(
            vec![("POST /v2/models/probe", vec![boom.clone()])],
            &provider(true, ""),
            false,
        ),
    );
    let mut terminal = Terminal::start(&socket);
    terminal.expect("commas: ");
    terminal.type_line("1");
    terminal.expect("(input is not echoed): ");
    terminal.type_line(KEY);
    terminal.expect("Choose [r]: ");
    terminal.end_input();
    let (code, shown) = terminal.finish();
    assert_eq!(code, Some(1), "{shown}");
    assert!(
        shown.contains("the keys stored stay (anthropic_api_key)"),
        "{shown}"
    );
    assert!(!shown.contains("nothing was changed"), "{shown}");

    let socket = dir.path().join("put-refused.sock");
    let _log = daemon(
        &socket,
        routes(
            vec![(
                "PUT /v2/secrets/",
                vec![(403, json!({"error": "forbidden", "message": "x"}))],
            )],
            &provider(true, ""),
            false,
        ),
    );
    let mut terminal = Terminal::start(&socket);
    terminal.expect("commas: ");
    terminal.type_line("1");
    terminal.expect("(input is not echoed): ");
    terminal.type_line(KEY);
    let (code, shown) = terminal.finish();
    assert_eq!(code, Some(4), "{shown}");
    assert!(shown.contains("Stopped: nothing was stored"), "{shown}");

    let socket = dir.path().join("delete-refused.sock");
    let _log = daemon(
        &socket,
        routes(
            vec![
                ("POST /v2/models/probe", vec![probe_failed()]),
                ("DELETE /v2/secrets/anthropic_api_key", vec![boom]),
            ],
            &provider(true, ""),
            false,
        ),
    );
    let mut terminal = Terminal::start(&socket);
    terminal.expect("commas: ");
    terminal.type_line("1");
    terminal.expect("(input is not echoed): ");
    terminal.type_line(KEY);
    terminal.expect("Choose [r]: ");
    terminal.type_line("s");
    terminal.expect("andromedad did not delete anthropic_api_key: it is still stored.");
    let (code, shown) = terminal.finish();
    assert_eq!(code, Some(1), "{shown}");
    assert!(
        shown.contains("the keys stored stay (anthropic_api_key)"),
        "{shown}"
    );
    assert!(!shown.contains("nothing was changed"), "{shown}");
}

/// #435 re-review: the menu's `2` can enable a provider too, so it says,
/// as step 1 does, that without full principal separation that needs an
/// approval setup cannot give.
#[test]
fn the_menu_says_enabling_needs_an_approval() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("menu-degraded.sock");
    let mut anthropic = provider(true, "");
    anthropic["secret_present"] = json!(true);
    let _log = daemon(
        &socket,
        routes(
            vec![
                (
                    "GET /v2/models/providers",
                    vec![(
                        200,
                        json!({"generation": 3, "pricing_enabled": false,
                                      "providers": [anthropic, local("builtin")]}),
                    )],
                ),
                (
                    "GET /v2/posture",
                    vec![(
                        200,
                        json!({"posture": {"kind": "disposable", "boundary": "container",
                        "principal_separation": "degraded", "egress_control": "enforced"}}),
                    )],
                ),
            ],
            &provider(true, ""),
            true,
        ),
    );
    let mut terminal = Terminal::start(&socket);
    terminal.expect("Choose: ");
    terminal.type_line("2");
    terminal.expect("With principal separation degraded, enabling a provider needs an approval");
    terminal.expect("Choose [1]: ");
    terminal.end_input();
    let (code, shown) = terminal.finish();
    assert_eq!(code, Some(1), "{shown}");
}

/// #439 review: exit 6 is both "left waiting" and "superseded", so
/// `--json` tells them apart by code (`awaiting_approval`,
/// `generation_conflict`).
#[test]
fn a_waiting_change_has_its_own_json_code() {
    let dir = tempfile::tempdir().unwrap();
    let digest = "ab".repeat(32);
    let ask = json!({"change": {"id": CHANGE, "state": "awaiting_approval", "digest": digest,
        "decision": {"effect": "ask", "reasons": [{"code": "adds_egress"}], "approval": APPROVAL}}});
    let stale = json!({"change": {"id": CHANGE, "state": "rejected", "digest": digest,
        "decision": {"effect": "deny", "reasons": [{"code": "generation_conflict"}]},
        "result": {"code": "generation_conflict"}}});
    let run = |name: &str, extra: Vec<(String, Vec<(u16, Value)>)>| {
        let socket = dir.path().join(format!("{name}.sock"));
        let extra: Vec<(&str, Vec<(u16, Value)>)> =
            extra.iter().map(|(p, a)| (p.as_str(), a.clone())).collect();
        let log = daemon(&socket, routes(extra, &provider(true, ""), false));
        let mut args = vec!["--json".to_owned()];
        args.extend(flags("claude-x"));
        let output = andromeda(
            &socket,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            KEY.as_bytes(),
        );
        (output, log)
    };

    let (output, _) = run(
        "coded",
        vec![("POST /v2/changes HTTP".to_owned(), vec![(201, ask.clone())])],
    );
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains(r#""error":"awaiting_approval""#),
        "{}",
        text(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["change"], CHANGE);

    let (output, _) = run(
        "stale",
        vec![("POST /v2/changes HTTP".to_owned(), vec![(201, stale)])],
    );
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains(r#""error":"generation_conflict""#),
        "{}",
        text(&output.stderr)
    );
}

/// A rerun does not pile up waiting changes (#439 review): an equivalent
/// change (the same digest, read back still waiting) is named and this
/// run's copy withdrawn; a change id that is not one is put in no command
/// or request path.
#[test]
fn a_rerun_names_the_change_already_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let digest = "ab".repeat(32);
    let earlier = "5a1c2d3e-4f50-4a6b-9c7d-8e9f0a1b2c3d";
    let approval_earlier = "1e2d3c4b-5a69-4788-9a0b-1c2d3e4f5a6b";
    let ask = json!({"change": {"id": CHANGE, "state": "awaiting_approval", "digest": digest,
        "decision": {"effect": "ask", "reasons": [{"code": "adds_egress"}], "approval": APPROVAL}}});
    let run = |name: &str, extra: Vec<(String, Vec<(u16, Value)>)>| {
        let socket = dir.path().join(format!("{name}.sock"));
        let extra: Vec<(&str, Vec<(u16, Value)>)> =
            extra.iter().map(|(p, a)| (p.as_str(), a.clone())).collect();
        let log = daemon(&socket, routes(extra, &provider(true, ""), false));
        let mut args = vec!["--json".to_owned()];
        args.extend(flags("claude-x"));
        let output = andromeda(
            &socket,
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            KEY.as_bytes(),
        );
        (output, log)
    };

    let (output, log) = run(
        "again",
        vec![
            (
                "GET /v2/changes?state=awaiting_approval".to_owned(),
                vec![(
                    200,
                    json!({"changes": [{"id": CHANGE, "digest": digest},
                    {"id": earlier, "digest": "cd".repeat(32)}, {"id": earlier, "digest": digest}]}),
                )],
            ),
            (
                format!("GET /v2/changes/{earlier}"),
                vec![(
                    200,
                    json!({"change": {"id": earlier, "state": "awaiting_approval",
                    "digest": digest, "decision": {"effect": "ask",
                    "reasons": [{"code": "adds_egress"}], "approval": approval_earlier}}}),
                )],
            ),
            (
                format!("POST /v2/changes/{CHANGE}/withdraw"),
                vec![(200, json!({"change": {"id": CHANGE, "state": "withdrawn"}}))],
            ),
            ("POST /v2/changes HTTP".to_owned(), vec![(201, ask)]),
        ],
    );
    assert_eq!(output.status.code(), Some(6), "{}", text(&output.stderr));
    let err = text(&output.stderr);
    for part in [
        format!("`andromeda approvals approve {approval_earlier}`"),
        format!("`andromeda change apply {earlier}`"),
        "already waiting from an earlier run".to_owned(),
    ] {
        assert!(err.contains(&part), "{part}: {err}");
    }
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["change"], earlier);
    assert_eq!(
        sent(&log, &format!("POST /v2/changes/{CHANGE}/withdraw")).len(),
        1
    );
    assert_eq!(
        sent(&log, &format!("POST /v2/changes/{earlier}/apply")),
        Vec::<Option<Value>>::new()
    );

    // A change id that is not one (a v4 UUID) is put in no command and no
    // request path: unclear, exit 1, nothing more sent.
    let odd = json!({"change": {"id": "../health", "state": "awaiting_approval", "digest": digest,
        "decision": {"effect": "ask", "reasons": [], "approval": APPROVAL}}});
    let (output, log) = run(
        "odd-id",
        vec![("POST /v2/changes HTTP".to_owned(), vec![(201, odd)])],
    );
    assert_eq!(output.status.code(), Some(1), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("change.id"),
        "{}",
        text(&output.stderr)
    );
    let after: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .map(|(line, _)| line.clone())
        .skip_while(|line| !line.starts_with("POST /v2/changes "))
        .skip(1)
        .collect();
    assert_eq!(after, Vec::<String>::new());
}
