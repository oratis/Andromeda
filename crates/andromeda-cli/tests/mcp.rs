//! `andromeda mcp serve` as LISA starts it (T10-10): the real binary on
//! real pipes. stdout carries protocol lines only, and the process ends
//! when stdin closes.

use std::io::Write as _;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

fn serve(lines: &[&str]) -> std::process::Output {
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
    for line in lines {
        writeln!(stdin, "{line}").unwrap();
    }
    drop(stdin);
    child.wait_with_output().unwrap()
}

#[test]
fn mcp_serve_speaks_json_rpc_on_stdout_and_ends_with_stdin() {
    let output = serve(&[
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"lisa","version":"0.34.0"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#,
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "",
        "nothing but protocol"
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
    assert_eq!(
        lines[1],
        json!({"jsonrpc":"2.0","id":2,"result":{"tools":[]}})
    );
    assert_eq!(lines[2], json!({"jsonrpc":"2.0","id":3,"result":{}}));
}

#[test]
fn mcp_serve_with_no_input_exits_0() {
    let output = serve(&[]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"");
}
