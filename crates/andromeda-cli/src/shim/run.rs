//! Running a command through the executor, and the two pass-throughs.

use std::io::Write as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use andromeda_core::{Action, CallId, CallRequest, SessionId};
use serde_json::{Value, json};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use super::{REFUSED, fallback_session, refuse};
use crate::client::{Client, Method};
use crate::gate::{self, translate};

/// What to run.
pub(super) enum Command {
    /// `/bin/bash -lc <command>` from `bwrap`: a simple command becomes argv.
    Shell(String),
    /// A program shim's own argv.
    Argv(Vec<String>),
}

impl Command {
    fn argv(&self) -> Vec<String> {
        match self {
            Self::Shell(command) => translate::simple_argv(command)
                .unwrap_or_else(|| vec!["/bin/bash".to_owned(), "-lc".to_owned(), command.clone()]),
            Self::Argv(argv) => argv.clone(),
        }
    }

    /// The action for this command in the *physical* `cwd` (the translator
    /// resolves paths from it and folds the aliases itself).
    fn action(&self, cwd: &Path) -> Result<Action, String> {
        let input = match self {
            Self::Shell(command) => json!({"command": command}),
            Self::Argv(argv) => json!({"argv": argv}),
        };
        let tool = match self {
            Self::Shell(_) => "bash",
            Self::Argv(_) => "mcp__andromeda__andromeda_exec",
        };
        let mut actions = translate::actions(tool, &input, cwd).map_err(|(_, message)| message)?;
        if let (
            Self::Argv(_),
            Some(Action::Execute {
                cwd: action_cwd,
                network,
                limits,
                ..
            }),
        ) = (self, actions.first_mut())
        {
            // A program shim keeps bash's defaults, not andromeda_exec's.
            *action_cwd = crate::gate::hook::fold(cwd)?;
            *network = andromeda_core::NetworkNeed::Allowlist;
            limits.wall_seconds = 65;
        }
        actions.pop().ok_or_else(|| "no action".to_owned())
    }
}

/// Claims or authorizes `command`, then runs it as `agent` through
/// `POST /v2/exec`, forwarding its output and exit status.
/// Runs `command` through the executor. `physical` is the physical working
/// directory; the claim names the policy path, as the gate's action does.
pub(super) fn through_executor(client: &Client, command: &Command, physical: &Path) -> ! {
    std::panic::set_hook(Box::new(|_| {
        gate::fail(REFUSED, "[andromeda] lisa-shim refused: internal error");
    }));
    let cwd = crate::gate::hook::fold(physical).unwrap_or_else(|reason| refuse(&reason));
    let cwd = cwd.as_path();
    let argv = command.argv();
    let mut claim = json!({"match": {"exec": {"argv": argv, "cwd": cwd}}});
    if let Some(hint) = std::env::var("LISA_SESSION_ID")
        .ok()
        .filter(|id| !id.is_empty())
    {
        claim["lisa_session_hint"] = json!(hint);
    }
    let claimed = match client.send(Method::Post, "/v2/sessions/claim", Some(&claim)) {
        Ok(value) => Some(value),
        Err(error) if error.status() == Some(404) => None,
        Err(error) => gate::fail(REFUSED, &gate::client_failure(&error)),
    };
    let (session, call, action) = match claimed {
        Some(value) if value.get("call").is_some_and(|call| !call.is_null()) => {
            let session = parse::<SessionId>(&value, "session");
            let call = parse::<CallId>(&value, "call");
            // The kernel runs the stored action; send it back unchanged when
            // the claim carries it, else rebuild it the way the gate did.
            let action = match value.get("action") {
                Some(action) => action.clone(),
                None => to_value(&command.action(cwd).unwrap_or_else(|reason| refuse(&reason))),
            };
            (session, call, action)
        }
        Some(value) => {
            // The gate authorized the same argv in another directory.
            let session = parse::<SessionId>(&value, "session");
            self_authorize(client, session, command, cwd, "[unclaimed cwd] ")
        }
        None => {
            let session =
                fallback_session(client).unwrap_or_else(|line| gate::fail(REFUSED, &line));
            self_authorize(client, session, command, cwd, "[unhooked] ")
        }
    };
    run(client, session, call, &action)
}

fn parse<T: std::str::FromStr>(value: &Value, field: &str) -> T {
    value
        .get(field)
        .and_then(Value::as_str)
        .and_then(|text| text.parse().ok())
        .unwrap_or_else(|| refuse(&format!("the claim has no valid {field}")))
}

fn to_value(action: &Action) -> Value {
    serde_json::to_value(action).unwrap_or_else(|error| refuse(&error.to_string()))
}

fn self_authorize(
    client: &Client,
    session: SessionId,
    command: &Command,
    cwd: &Path,
    prefix: &str,
) -> (SessionId, CallId, Value) {
    let action = command.action(cwd).unwrap_or_else(|reason| refuse(&reason));
    let call = CallId::new();
    let text = match command {
        Command::Shell(command) => command.clone(),
        Command::Argv(argv) => argv.join(" "),
    };
    let summary: String = format!("{prefix}bash: {text}")
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect();
    let request = CallRequest {
        call,
        tool: "bash".to_owned(),
        actions: vec![action.clone()],
        summary,
        input_digest: gate::input_digest(&json!({"command": text})),
    };
    let socket = std::path::PathBuf::from(client.target());
    gate::authorize(client, &socket, session, &request, None)
        .unwrap_or_else(|line| gate::fail(REFUSED, &line));
    (session, call, to_value(&action))
}

/// Streams the execution, forwarding output; exits with the command's code.
fn run(client: &Client, session: SessionId, call: CallId, action: &Value) -> ! {
    let body =
        json!({"session": session, "call": call, "action": action, "stdin": "none", "tty": false});
    let exec_id: Arc<Mutex<Option<String>>> = Arc::default();
    forward_signals(client, Arc::clone(&exec_id));
    let stream = client
        .stream(Method::Post, "/v2/exec", Some(&body))
        .unwrap_or_else(|error| gate::fail(REFUSED, &gate::client_failure(&error)));
    let mut stdout = std::io::stdout().lock();
    for event in stream {
        let event = event.unwrap_or_else(|error| {
            gate::fail(
                125,
                &format!("[andromeda] exec stream interrupted: {error}"),
            )
        });
        match event.get("event").and_then(Value::as_str) {
            Some("accepted") => {
                *exec_id.lock().unwrap_or_else(PoisonError::into_inner) =
                    event.get("exec").and_then(Value::as_str).map(str::to_owned);
            }
            Some(kind @ ("stdout" | "stderr")) => {
                let bytes = chunk(&event).unwrap_or_default();
                if kind == "stdout" {
                    let _ = stdout.write_all(&bytes);
                    let _ = stdout.flush();
                } else {
                    let _ = std::io::stderr().write_all(&bytes);
                }
            }
            Some("exit") => {
                let _ = stdout.flush();
                std::process::exit(exit_code(&event));
            }
            _ => {}
        }
    }
    gate::fail(
        125,
        "[andromeda] exec stream ended without an exit event; the outcome is unknown",
    )
}

/// Bytes of a `stdout`/`stderr` event: `data` (UTF-8) or `data_b64`.
fn chunk(event: &Value) -> Option<Vec<u8>> {
    if let Some(text) = event.get("data").and_then(Value::as_str) {
        return Some(text.as_bytes().to_vec());
    }
    base64_decode(event.get("data_b64")?.as_str()?)
}

/// The shell convention: the exit code, or 128 + signal number.
fn exit_code(event: &Value) -> i32 {
    if let Some(code) = event.get("exit_code").and_then(Value::as_i64) {
        return i32::try_from(code).unwrap_or(REFUSED);
    }
    let signal = event.get("signal").and_then(Value::as_str).unwrap_or("");
    let number = match signal.trim_start_matches("SIG") {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ABRT" => 6,
        "KILL" => 9,
        "SEGV" => 11,
        "PIPE" => 13,
        "ALRM" => 14,
        "TERM" => 15,
        "XCPU" => 24,
        _ => return 125,
    };
    128 + number
}

/// SIGTERM/SIGINT/SIGHUP: forward to the running command, give it two
/// seconds, then exit 128 + n (LISA sends SIGKILL two seconds after
/// SIGTERM; the executor kills the process group when we disconnect).
fn forward_signals(client: &Client, exec_id: Arc<Mutex<Option<String>>>) {
    let Ok(mut signals) = Signals::new([SIGTERM, SIGINT, SIGHUP]) else {
        refuse("cannot install signal handlers");
    };
    let client = Client::unix(client.target());
    std::thread::spawn(move || {
        if let Some(signal) = signals.forever().next() {
            let name = match signal {
                SIGINT => "INT",
                SIGHUP => "HUP",
                _ => "TERM",
            };
            let id = exec_id
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(id) = id {
                let _ = client.send(
                    Method::Post,
                    &format!("/v2/exec/{id}/signal"),
                    Some(&json!({"signal": name, "target": "group"})),
                );
                std::thread::sleep(Duration::from_secs(2));
            }
            std::process::exit(128 + signal);
        }
    });
}

/// Runs the real program (found on `PATH` after the shim directory) with the
/// model credentials removed from the environment (T11 §4.8.4, list `S`).
pub(super) fn exec_real(program: &str, args: &[String]) -> ! {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let shim_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    let own = std::env::args_os().next().map(std::path::PathBuf::from);
    let real = std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(program))
        .find(|candidate| {
            is_executable(candidate)
                && own
                    .as_ref()
                    .is_none_or(|own| own.parent() != candidate.parent())
                && shim_dir
                    .as_ref()
                    .is_none_or(|shim| candidate.parent() != Some(shim))
                && !is_shim(candidate)
        })
        .unwrap_or_else(|| refuse(&format!("the real {program} is not installed")));
    let mut command = std::process::Command::new(&real);
    command.args(args).env_clear();
    for (key, value) in std::env::vars_os() {
        if key.to_str().is_some_and(|name| !scrubbed(name)) {
            command.env(key, value);
        }
    }
    let error = command.exec();
    refuse(&format!("cannot run {}: {error}", real.display()))
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// A shim script (`exec … lisa-shim …`) must never be the "real" program.
fn is_shim(path: &Path) -> bool {
    std::fs::read(path).is_ok_and(|bytes| {
        bytes.len() < 4096 && String::from_utf8_lossy(&bytes).contains(" lisa-shim ")
    })
}

/// Variables never passed to a program run outside the executor: the
/// gateway token and its base URLs, LISA's web token, every provider key,
/// proxy settings, and anything named like a credential.
pub(crate) fn scrubbed(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "LISA_",
        "ANTHROPIC_",
        "OPENAI_",
        "GEMINI_",
        "GOOGLE_",
        "ANDROMEDA_",
    ]
    .iter()
    .any(|prefix| upper.starts_with(prefix))
        || [
            "_API_KEY",
            "APIKEY",
            "_AUTH_TOKEN",
            "_TOKEN",
            "SECRET",
            "_BASE_URL",
            "_PROXY",
        ]
        .iter()
        .any(|suffix| upper.ends_with(suffix) || (*suffix == "SECRET" && upper.contains(suffix)))
        || ["TAKO_KEY", "OLLAMA_HOST"].contains(&upper.as_str())
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let value = |byte: u8| -> Option<u32> {
        Some(u32::from(match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        }))
    };
    let bytes = text.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut accumulator = 0u32;
        for (index, byte) in chunk.iter().enumerate() {
            accumulator |= value(*byte)? << (18 - 6 * index);
        }
        let [_, a, b, c] = accumulator.to_be_bytes();
        match chunk.len() {
            4 => out.extend_from_slice(&[a, b, c]),
            3 => out.extend_from_slice(&[a, b]),
            2 => out.push(a),
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_scrubbed_and_ordinary_variables_kept() {
        for name in [
            "LISA_API_KEY",
            "LISA_WEB_TOKEN",
            "LISA_BASE_URL",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_BASE_URL",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "XAI_API_KEY",
            "MOONSHOT_API_KEY",
            "GITHUB_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "TAKO_KEY",
            "OLLAMA_HOST",
            "ANDROMEDA_SESSION",
            "LISA_MODEL",
        ] {
            assert!(scrubbed(name), "{name}");
        }
        for name in [
            "PATH", "HOME", "LANG", "TERM", "TZ", "USER", "GIT_DIR", "NODE_ENV", "TMPDIR",
        ] {
            assert!(!scrubbed(name), "{name}");
        }
    }

    #[test]
    fn exit_status_follows_the_shell_convention() {
        assert_eq!(exit_code(&json!({"exit_code": 0})), 0);
        assert_eq!(exit_code(&json!({"exit_code": 3})), 3);
        assert_eq!(
            exit_code(&json!({"exit_code": null, "signal": "KILL"})),
            137
        );
        assert_eq!(
            exit_code(&json!({"exit_code": null, "signal": "TERM"})),
            143
        );
        assert_eq!(exit_code(&json!({"exit_code": null, "signal": null})), 125);
    }

    #[test]
    fn base64_chunks_decode() {
        assert_eq!(base64_decode("G1szMm0=").unwrap(), b"\x1b[32m");
        assert_eq!(base64_decode("aGk=").unwrap(), b"hi");
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("").unwrap(), b"");
        assert!(base64_decode("a$b=").is_none());
    }

    #[test]
    fn shell_commands_become_argv_like_the_gates() {
        assert_eq!(
            Command::Shell("cargo test".into()).argv(),
            ["cargo", "test"]
        );
        assert_eq!(
            Command::Shell("make && make test".into()).argv(),
            ["/bin/bash", "-lc", "make && make test"]
        );
    }
}
