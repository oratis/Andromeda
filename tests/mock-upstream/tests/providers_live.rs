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
    let pki = tls::generate(HOSTS).unwrap();
    let keys = Mock::parse_keys(&format!(
        "schema = 1\n[keys]\n\"api.anthropic.com\" = \"{KEY}\"\n\"api.openai.com\" = \"{KEY}\"\n\"generativelanguage.googleapis.com\" = \"{KEY}\"\n"
    ))
    .unwrap();
    let scenarios = scenario::load_dir(&root().join("tests/mock-upstream/scenarios")).unwrap();
    let mock = Mock::new(scenarios, keys);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = upstream(mock.clone());
    let acceptor = tokio_rustls::TlsAcceptor::from(pki.server.clone());
    let task = tokio::spawn(async move { match serve::tls(listener, app, acceptor).await {} });
    let dir = std::env::temp_dir().join(format!("providers-live-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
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
    let out = server.dir.join(provider);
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
        .args([
            "--model-stream",
            &format!("{prefix}mock-g_d1_stream_and_tool"),
        ])
        .args(["--model-plain", &format!("{prefix}mock-smoke")])
        .env(
            "GITHUB_STEP_SUMMARY",
            server.dir.join(format!("summary-{provider}.md")),
        )
        .env_remove("PROVIDER_KEY");
    if let Some(key) = key {
        command.env("PROVIDER_KEY", key);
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
            [json!({"gate": "PROVIDERS-LIVE", "result": "ok", "fields": {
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
    assert_eq!(report(&out)[0]["fields"]["result"], json!("not_configured"));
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
        .env("PROVIDER_KEY", KEY)
        .env_remove("GITHUB_STEP_SUMMARY")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("no model for xai"));
    assert_eq!(report(&out)[0]["fields"]["reason"], json!("plan"));
    assert_eq!(server.mock.requests().len(), 0);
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
