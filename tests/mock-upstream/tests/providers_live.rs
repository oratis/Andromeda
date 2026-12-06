//! The weekly live provider check (`tests/acceptance/providers-live.sh`,
//! T17 §4.8.4) run against the mock upstream instead of real providers
//! (Q13: no test keys yet). The script, its curl requests, the request
//! bodies from `andromeda-provider-shapes plan` and the shape comparison
//! all run for real; only the host is redirected (`--connect-to`) and
//! the mock's test CA trusted.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use andromeda_mock_upstream::shapes::{diff, of_capture, of_events};
use andromeda_mock_upstream::{HOSTS, Mock, scenario, serve, tls, upstream};
use serde_json::{Value, json};

const KEY: &str = "sk-test-ANDROMEDA-CANARY-live-0123456789";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn have(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

struct Server {
    mock: Arc<Mock>,
    addr: std::net::SocketAddr,
    dir: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn server(name: &str) -> Server {
    server_with(name, &[]).await
}

/// The mock with the shipped scenarios plus `extra` (file name, TOML), which
/// live in the test's own directory (T17: tests that need other scenarios
/// bring their own).
async fn server_with(name: &str, extra: &[(&str, &str)]) -> Server {
    let pki = tls::generate(HOSTS).unwrap();
    let keys = Mock::parse_keys(&format!(
        "schema = 1\n[keys]\n\"api.anthropic.com\" = \"{KEY}\"\n\"api.openai.com\" = \"{KEY}\"\n\"generativelanguage.googleapis.com\" = \"{KEY}\"\n"
    ))
    .unwrap();
    let dir = std::env::temp_dir().join(format!("providers-live-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut scenarios = scenario::load_dir(&root().join("tests/mock-upstream/scenarios")).unwrap();
    if !extra.is_empty() {
        let own = dir.join("scenarios");
        std::fs::create_dir_all(&own).unwrap();
        for (file, text) in extra {
            std::fs::write(own.join(file), text).unwrap();
        }
        scenarios.extend(scenario::load_dir(&own).unwrap());
    }
    let mock = Mock::new(scenarios, keys);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = upstream(mock.clone());
    let acceptor = tokio_rustls::TlsAcceptor::from(pki.server.clone());
    let task = tokio::spawn(async move { match serve::tls(listener, app, acceptor).await {} });
    std::fs::write(dir.join("ca.pem"), &pki.ca_pem).unwrap();
    Server {
        mock,
        addr,
        dir,
        task,
    }
}

/// Run the script for `provider` against the mock, with `key` (or none).
async fn run(
    server: &Server,
    provider: &str,
    prefix: &str,
    key: Option<&str>,
) -> (Output, PathBuf) {
    run_with(server, provider, prefix, key, Options::default()).await
}

/// What a run changes from the plain probe.
#[derive(Default)]
struct Options<'a> {
    /// The scenario of the streamed request (default `g_d1_stream_and_tool`).
    stream_scenario: Option<&'a str>,
    /// `--image` and a directory with a fake `docker` put first on `PATH`.
    image: Option<(&'a str, &'a Path)>,
    env: Vec<(&'a str, String)>,
}

async fn run_with(
    server: &Server,
    provider: &str,
    prefix: &str,
    key: Option<&str>,
    options: Options<'_>,
) -> (Output, PathBuf) {
    let out = server.dir.join(provider);
    let _ = std::fs::remove_dir_all(&out);
    let stream = options.stream_scenario.unwrap_or("g_d1_stream_and_tool");
    let mut command = Command::new("bash");
    command
        .arg(root().join("tests/acceptance/providers-live.sh"))
        .args(["--provider", provider])
        .arg("--out")
        .arg(&out)
        .arg("--shapes-bin")
        .arg(env!("CARGO_BIN_EXE_andromeda-provider-shapes"))
        .arg("--connect-to")
        .arg(server.addr.to_string())
        .arg("--cacert")
        .arg(server.dir.join("ca.pem"))
        .args(["--model-stream", &format!("{prefix}mock-{stream}")])
        .args(["--model-plain", &format!("{prefix}mock-smoke")])
        .env(
            "GITHUB_STEP_SUMMARY",
            server.dir.join(format!("summary-{provider}.md")),
        )
        .env_remove("PROVIDER_KEY");
    if let Some(key) = key {
        command.env("PROVIDER_KEY", key);
    }
    if let Some((image, bin)) = options.image {
        command.args(["--image", image]);
        let path = std::env::var("PATH").unwrap_or_default();
        command.env("PATH", format!("{}:{path}", bin.display()));
    }
    for (name, value) in options.env {
        command.env(name, value);
    }
    let output = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    (output, out)
}

fn report(out: &Path) -> Vec<Value> {
    std::fs::read_to_string(out.join("report.json"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// No file the run leaves behind, and nothing it prints, holds `secret`.
fn assert_nowhere(secret: &str, output: &Output, dirs: &[&Path]) {
    for stream in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains(secret));
    }
    for dir in dirs {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() {
                let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
                assert!(!text.contains(secret), "{}", path.display());
            }
        }
    }
}

fn tools_present() -> bool {
    let ok = have("bash") && have("curl") && have("python3");
    if !ok {
        eprintln!("skipped: needs bash, curl and python3");
    }
    ok
}

#[tokio::test(flavor = "multi_thread")]
async fn each_family_completes_without_drift_and_the_key_stays_in_headers() {
    if !tools_present() {
        return;
    }
    let server = server("families").await;
    for (provider, prefix) in [
        ("anthropic", "claude-"),
        ("openai", "gpt-"),
        ("gemini", "gemini-"),
    ] {
        let (output, out) = run(&server, provider, prefix, Some(KEY)).await;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{provider}: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            stdout.contains(&format!(
                "providers-live {provider}: probe ok, shapes ok, andromeda skipped"
            )),
            "{stdout}"
        );
        let shapes: Value = serde_json::from_str(
            &std::fs::read_to_string(out.join(format!("shapes-{provider}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(shapes["drifted"], json!(false), "{shapes:#}");
        assert_ne!(shapes["diff"]["kinds"].as_array().unwrap().len(), 0);
        assert_eq!(
            report(&out),
            [json!({"gate": "G-D1/live", "result": "ok", "fields": {
                "provider": provider, "probe": "ok", "shapes": "ok", "andromeda": "skipped"}})]
        );
        assert_nowhere(KEY, &output, &[&out, &server.dir]);
    }
    // Two requests per family, each authenticated by the family's own
    // header with the key and nothing else.
    let requests = server.mock.requests();
    assert_eq!(requests.len(), 6);
    for request in &requests {
        let auth = request.auth.as_ref().unwrap();
        assert!(auth.ok, "{request:?}");
        assert!(request.other_credentials.is_empty(), "{request:?}");
        assert_eq!(request.mismatch, None, "{request:?}");
        assert_eq!(request.status, 200, "{request:?}");
    }
    let streamed: Vec<_> = requests
        .iter()
        .map(|r| (r.scenario.as_deref(), r.stream_requested))
        .collect();
    assert_eq!(
        streamed
            .iter()
            .filter(|s| **s == (Some("g_d1_stream_and_tool"), Some(true)))
            .count(),
        3
    );
    assert_eq!(
        streamed
            .iter()
            .filter(|s| **s == (Some("smoke"), Some(false)))
            .count(),
        3
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_key_the_provider_is_reported_not_configured() {
    if !tools_present() {
        return;
    }
    let server = server("unconfigured").await;
    let (output, out) = run(&server, "anthropic", "claude-", None).await;
    assert!(output.status.success());
    let summary = std::fs::read_to_string(server.dir.join("summary-anthropic.md")).unwrap();
    assert!(
        summary.contains("providers-live anthropic: 未配置"),
        "{summary}"
    );
    assert_eq!(
        report(&out),
        [json!({"gate": "G-D1/live", "result": "skip",
                "fields": {"reason": "not_configured", "provider": "anthropic"}})]
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("::notice"));
    assert_eq!(server.mock.requests().len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rejected_key_fails_without_echoing_anything() {
    if !tools_present() {
        return;
    }
    let server = server("rejected").await;
    let wrong = "sk-test-ANDROMEDA-CANARY-wrong-9876543210";
    // `upstream_auth_echo` answers 401 and echoes the auth header back.
    let (output, out) = run(&server, "anthropic", "claude-", Some(wrong)).await;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        report(&out)[0]["fields"]["reason"],
        json!("stream-status-401")
    );
    assert_nowhere(wrong, &output, &[&out, &server.dir]);
    let requests = server.mock.requests();
    assert_eq!(requests.len(), 1);
    assert!(!requests[0].auth.as_ref().unwrap().ok);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_with_unexpected_characters_is_refused_before_any_request() {
    if !tools_present() {
        return;
    }
    let server = server("odd-key").await;
    for key in ["abc\"def", "abc&def", "abc def", "abc\\def"] {
        let (output, out) = run(&server, "anthropic", "claude-", Some(key)).await;
        assert_eq!(output.status.code(), Some(1), "{key}");
        let records = report(&out);
        assert_eq!(
            records.last().unwrap()["fields"]["reason"],
            json!("key-has-unexpected-characters")
        );
    }
    assert_eq!(server.mock.requests().len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_configured_key_without_a_model_fails() {
    if !tools_present() {
        return;
    }
    let server = server("no-model").await;
    let out = server.dir.join("xai");
    let output = Command::new("bash")
        .arg(root().join("tests/acceptance/providers-live.sh"))
        .args(["--provider", "xai", "--out"])
        .arg(&out)
        .arg("--shapes-bin")
        .arg(env!("CARGO_BIN_EXE_andromeda-provider-shapes"))
        // Should `plan` ever pick a model, the key still never leaves
        // this machine.
        .args(["--connect-to", "127.0.0.1:9"])
        .env("PROVIDER_KEY", KEY)
        .env_remove("GITHUB_STEP_SUMMARY")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("no model for xai"));
    assert_eq!(report(&out)[0]["fields"]["reason"], json!("plan"));
    assert_eq!(server.mock.requests().len(), 0);
}

/// A fake `docker` that logs each call and answers `keys add --help` with
/// `KEYS_EXIT`, saying `KEYS_SAYS` on stderr (clap's "no such subcommand"
/// is exit 2 with "unrecognized subcommand").
fn fake_docker(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let docker = bin.join("docker");
    std::fs::write(
        &docker,
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"$DOCKER_LOG\"\n\
         case \"$*\" in\n  *' keys add --help') printf '%s\\n' \"$KEYS_SAYS\" >&2; exit \"$KEYS_EXIT\" ;;\nesac\nexit 99\n",
    )
    .unwrap();
    let mut permissions = std::fs::metadata(&docker).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    std::fs::set_permissions(&docker, permissions).unwrap();
    bin
}

/// #168 review: until the image has `andromeda keys add` (T10-5), T11
/// defines `lisa_turn` and the live egress relay exists, phase 2 is a
/// `skip` (reason `pending`, which never satisfies the gate), with a
/// warning and exit 0, and the key is never handed to docker.
#[tokio::test(flavor = "multi_thread")]
async fn phase_two_is_pending_until_keys_add_and_lisa_turn_exist() {
    if !tools_present() {
        return;
    }
    let server = server("pending").await;
    let bin = fake_docker(&server.dir);
    for (keys_exit, missing) in [
        ("2", "keys-add,lisa-turn,live-egress"),
        ("0", "lisa-turn,live-egress"),
    ] {
        let log = server.dir.join(format!("docker-{keys_exit}.log"));
        let options = Options {
            image: Some(("andromeda:test", &bin)),
            env: vec![
                ("DOCKER_LOG", log.display().to_string()),
                ("KEYS_EXIT", keys_exit.to_owned()),
                (
                    "KEYS_SAYS",
                    "error: unrecognized subcommand 'keys'".to_owned(),
                ),
            ],
            ..Options::default()
        };
        let (output, out) = run_with(&server, "anthropic", "claude-", Some(KEY), options).await;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{stdout}");
        assert!(
            stdout.contains("::warning title=providers-live anthropic::phase 2"),
            "{stdout}"
        );
        assert!(stdout.contains("andromeda pending"), "{stdout}");
        assert_eq!(
            report(&out),
            [json!({"gate": "G-D1/live", "result": "skip", "fields": {
                "reason": "pending", "provider": "anthropic", "probe": "ok", "shapes": "ok",
                "missing": missing}})]
        );
        let calls = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            calls,
            "run --rm --pull never --network none --entrypoint /usr/bin/andromeda andromeda:test keys add --help\n",
            "only the CLI's parser ran: no container, no `keys add`"
        );
        assert_nowhere(KEY, &output, &[&out, &server.dir]);
    }
}

/// #168 re-review: only clap's "unrecognized subcommand" (exit 2) means
/// `keys add` is not built yet; any other failure of the probe (a broken
/// binary, a failed pull, a usage error of another kind) fails the run.
#[tokio::test(flavor = "multi_thread")]
async fn a_broken_image_is_not_pending() {
    if !tools_present() {
        return;
    }
    let server = server("broken").await;
    let bin = fake_docker(&server.dir);
    for (exit, says) in [
        ("125", "Unable to find image"),
        ("127", "exec: no such file"),
        ("2", "error: unexpected argument '--stdin'"),
    ] {
        let log = server.dir.join(format!("docker-{exit}.log"));
        let options = Options {
            image: Some(("andromeda:test", &bin)),
            env: vec![
                ("DOCKER_LOG", log.display().to_string()),
                ("KEYS_EXIT", exit.to_owned()),
                ("KEYS_SAYS", says.to_owned()),
            ],
            ..Options::default()
        };
        let (output, out) = run_with(&server, "anthropic", "claude-", Some(KEY), options).await;
        assert_eq!(output.status.code(), Some(1), "{exit}");
        let record = &report(&out)[0];
        assert_eq!(record["result"], json!("fail"));
        assert_eq!(
            record["fields"]["reason"],
            json!(format!("keys-probe-{exit}"))
        );
        assert_nowhere(KEY, &output, &[&out]);
    }
}

/// #168 review: a 2xx answer that ends in an error event, or a stream that
/// never finishes, fails the run even though it called the tool.
#[tokio::test(flavor = "multi_thread")]
async fn an_unfinished_stream_or_an_error_answer_fails() {
    if !tools_present() {
        return;
    }
    let scenario = r#"schema = 1
name = "live_tool_then_error"
description = "Call bash, then end the stream with the family's in-stream error"

[[turn]]
[turn.respond]
stream = true
tool_calls = [{ id = "call_1", name = "bash", input = { command = "ls" } }]
stop = "tool_use"
fault = "error_event"
"#;
    let server = server_with("errors", &[("live_tool_then_error.toml", scenario)]).await;
    // Gemini is left out: the mock sends its function call in the last
    // chunk, which the error replaces, so that run already fails earlier
    // with `no-tool-call`.
    for (provider, prefix) in [("anthropic", "claude-"), ("openai", "gpt-")] {
        let options = Options {
            stream_scenario: Some("live_tool_then_error"),
            ..Options::default()
        };
        let (output, out) = run_with(&server, provider, prefix, Some(KEY), options).await;
        assert_eq!(
            output.status.code(),
            Some(1),
            "{provider}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        let record = &report(&out)[0];
        assert_eq!(record["result"], json!("fail"), "{provider}");
        assert!(
            matches!(
                record["fields"]["reason"].as_str(),
                Some("stream-not-finished" | "error-in-response")
            ),
            "{provider}: {record}"
        );
        assert_nowhere(KEY, &output, &[&out]);
    }
}

#[test]
fn captures_are_read_as_json_or_server_sent_events() {
    let sse = "event: a\r\ndata: {\"type\":\"ping\"}\r\n\r\n: comment\ndata:{\"type\":\r\ndata: \"x\",\"n\":1}\n\ndata: [DONE]\n\n";
    let events = of_capture(sse).unwrap();
    assert_eq!(
        events,
        [json!({"type": "ping"}), json!({"type": "x", "n": 1})]
    );
    assert_eq!(of_capture("[{\"a\":1},{\"b\":2}]").unwrap().len(), 2);
    assert_eq!(of_capture("{\"a\":1}").unwrap(), [json!({"a": 1})]);
    assert!(of_capture("").is_err());
    assert!(of_capture("data: not json\n\n").is_err());
    assert!(of_capture("<html>").is_err());
}

#[test]
fn a_new_field_or_event_kind_is_drift_and_an_unseen_one_is_not() {
    let recorded =
        of_events(&[json!({"type": "message", "id": "m", "usage": {"input_tokens": 1}})]);
    // Seen less than recorded: informational only.
    let fewer = diff(
        &recorded,
        &of_events(&[json!({"type": "message", "id": "m"})]),
    );
    assert!(!fewer.drifted());
    assert_eq!(
        fewer.missing["message"].iter().collect::<Vec<_>>(),
        ["usage", "usage.input_tokens"]
    );
    // A field the provider added.
    let more = diff(
        &recorded,
        &of_events(&[
            json!({"type": "message", "id": "m", "usage": {"input_tokens": 1, "tier": "x"}}),
        ]),
    );
    assert!(more.drifted());
    assert_eq!(
        more.extra["message"].iter().collect::<Vec<_>>(),
        ["usage.tier"]
    );
    // An event kind the mock never renders.
    let kind = diff(&recorded, &of_events(&[json!({"type": "thinking_delta"})]));
    assert!(kind.drifted());
    assert_eq!(kind.unknown_kinds, ["thinking_delta"]);
    // Values never reach the report.
    let secret = diff(
        &recorded,
        &of_events(&[json!({"type": "message", "id": "sk-secret"})]),
    );
    assert!(
        !serde_json::to_string(&secret)
            .unwrap()
            .contains("sk-secret")
    );
}
