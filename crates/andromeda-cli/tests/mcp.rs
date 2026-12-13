//! `andromeda mcp serve` as LISA starts it (T10-10): the real binary on
//! real pipes. stdout carries protocol lines only, and the process ends
//! when stdin closes.

use std::io::Write as _;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"lisa","version":"0.34.0"}}}"#;

fn serve(lines: &[&str]) -> std::process::Output {
    serve_with_env(lines, &[("LISA_WEB_TOKEN", "web-token-0123456789abcdef")])
}

fn serve_with_env(lines: &[&str], env: &[(&str, &str)]) -> std::process::Output {
    let dir = tempfile::TempDir::new().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_andromeda"))
        .arg("--socket")
        .arg(dir.path().join("absent.sock"))
        .args(["mcp", "serve"])
        .env_clear()
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for line in lines {
        writeln!(stdin, "{line}").unwrap();
    }
    drop(stdin);
    child.wait_with_output().unwrap()
}

#[test]
fn mcp_serve_speaks_json_rpc_on_stdout_and_ends_with_stdin() {
    let output = serve(&[
        INITIALIZE,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#,
    ]);
    assert_eq!(output.status.code(), Some(0));
    // No state volume here: the one line `mcp serve` must give when the
    // `harness` link is missing (no harness tool offered, ADR 0007, T09-7)
    // is all stderr may hold; anything else is not protocol.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.lines().all(|line| {
            line.starts_with("andromeda mcp serve: warning: a harness tool is not offered: ")
                && line.contains("no generation behind the harness link")
        }),
        "nothing but protocol: {stderr}"
    );
    let lines: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "andromeda");
    assert_eq!(
        lines[0]["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(lines[0]["result"]["protocolVersion"], "2025-06-18");
    // Changes and generations (T09-6), execution (T09-5) and the query
    // tools (T09-4), in T09 §4.5.1's order.
    let names: Vec<&str> = lines[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "andromeda_harness_describe",
            "andromeda_change_propose",
            "andromeda_change_preview",
            "andromeda_change_apply",
            "andromeda_change_status",
            "andromeda_change_retract",
            "andromeda_generation_list",
            "andromeda_generation_diff",
            "andromeda_rollback_request",
            "andromeda_exec",
            "andromeda_exec_wait",
            "andromeda_exec_signal",
            "andromeda_posture",
            "andromeda_usage",
            "andromeda_approval_status",
            "andromeda_models_list",
            "andromeda_models_probe"
        ]
    );
    assert_eq!(lines[2], json!({"jsonrpc":"2.0","id":3,"result":{}}));
}

#[test]
fn mcp_serve_with_no_input_exits_0() {
    let output = serve(&[]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"");
}

/// #154 review: without `LISA_WEB_TOKEN` the server still runs, and says
/// on stderr that the web token cannot be redacted.
#[test]
fn mcp_serve_warns_when_the_web_token_is_missing() {
    let output = serve_with_env(
        &[INITIALIZE],
        &[("LISA_API_KEY", "agw_dddddddddddddddddddddddd")],
    );
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("LISA_WEB_TOKEN is not set"), "{stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "stdout stays protocol only");
    let answer: Value = serde_json::from_str(stdout.trim_end()).unwrap();
    assert_eq!(answer["id"], 1);
}

/// #154 review: SIGTERM, SIGINT and SIGHUP end the server through its
/// cancellation path (exit 128 + n), not the default handler.
#[test]
fn mcp_serve_ends_on_a_signal_after_cancelling() {
    for (name, number) in [("TERM", 15), ("INT", 2), ("HUP", 1)] {
        let dir = tempfile::TempDir::new().unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_andromeda"))
            .arg("--socket")
            .arg(dir.path().join("absent.sock"))
            .args(["mcp", "serve"])
            .env_clear()
            .env("LISA_WEB_TOKEN", "web-token-0123456789abcdef")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "{INITIALIZE}").unwrap();
        // The handlers are in place before the first answer is written.
        let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        std::io::BufRead::read_line(&mut stdout, &mut line).unwrap();
        assert!(line.contains("\"serverInfo\""), "{line}");
        let killed = Command::new("kill")
            .arg(format!("-{name}"))
            .arg(child.id().to_string())
            .status()
            .unwrap();
        assert!(killed.success());
        let started = std::time::Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            assert!(
                started.elapsed() < std::time::Duration::from_secs(10),
                "SIG{name} did not end the server"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        drop(stdin);
        assert_eq!(status.code(), Some(128 + number), "SIG{name}: {status:?}");
    }
}
