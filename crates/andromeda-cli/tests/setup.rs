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
        ("GET /v2/models/providers".to_owned(), vec![(200, json!({"providers": [providers]}))]),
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
/// or anything is stored (F01 §3.4, F01-A15): the wizard not built yet, a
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
            "interactive wizard is not built yet",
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
            json!({"id": "openai", "enabled": true}),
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

    let ask = json!({"change": {"id": CHANGE, "state": "awaiting_approval", "digest": "ab".repeat(32),
        "decision": {"effect": "ask", "reasons": [{"code": "adds_egress"}], "approval": "x"}}});
    let withdraw = format!("POST /v2/changes/{CHANGE}/withdraw");
    let (output, log) = run(
        "ask",
        vec![
            (
                withdraw.as_str(),
                vec![(200, json!({"change": {"id": CHANGE, "state": "withdrawn"}}))],
            ),
            ("POST /v2/changes", vec![(201, ask)]),
        ],
    );
    assert_eq!(output.status.code(), Some(5), "{}", text(&output.stderr));
    assert!(
        text(&output.stderr).contains("it was withdrawn"),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(
        sent(&log, &format!("POST /v2/changes/{CHANGE}/apply")),
        Vec::<Option<Value>>::new()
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
