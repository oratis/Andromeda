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

use super::{REFUSED, andromeda_session, fallback_session, lisa_session_id, refuse};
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
/// `POST /v2/exec`, forwarding its output and exit status. `physical` is the
/// physical working directory; the claim names the policy path, as the
/// gate's action does. Only the `bwrap` path may claim (`claimable`).
pub(super) fn through_executor(
    client: &Client,
    command: &Command,
    physical: &Path,
    claimable: bool,
) -> ! {
    let cwd = crate::gate::hook::fold(physical).unwrap_or_else(|reason| refuse(&reason));
    let cwd = cwd.as_path();
    let claimed = if claimable {
        claim(client, command, cwd)
    } else {
        None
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
            // The gate authorized the same argv in another directory. The
            // session is the claim's: never swapped here.
            let session = parse::<SessionId>(&value, "session");
            self_authorize(client, session, None, command, cwd, "[unclaimed cwd] ")
        }
        None => {
            let session =
                fallback_session(client).unwrap_or_else(|line| gate::fail(REFUSED, &line));
            // A fallback session mapped from a client_ref is renewed once
            // when it expired (T03-8); ANDROMEDA_SESSION is never swapped.
            let renew = || fallback_session(client);
            let renew = andromeda_session()
                .is_none()
                .then_some(&renew as &dyn Fn() -> Result<SessionId, String>);
            self_authorize(client, session, renew, command, cwd, "[unhooked] ")
        }
    };
    run(client, session, call, &action)
}

/// `POST /v2/sessions/claim` for `command` in `cwd`. A claimed call must
/// belong to this conversation: with `ANDROMEDA_SESSION` the claim is
/// scoped to that session (and an answer naming another one is ignored);
/// otherwise its `client_ref` must be `lisa:<LISA_SESSION_ID>`. Anything
/// unverifiable counts as "no claim", so another session's authorization
/// (and its clean taint state) can never be borrowed.
fn claim(client: &Client, command: &Command, cwd: &Path) -> Option<Value> {
    let session = andromeda_session();
    let hint = lisa_session_id();
    // A claim consumes the call on the daemon. With nothing to check the
    // answer against, asking would only take another session's call away
    // from it.
    if session.is_none() && hint.is_none() {
        return None;
    }
    let mut body = json!({"match": {"exec": {"argv": command.argv(), "cwd": cwd}}});
    if let Some(hint) = &hint {
        body["lisa_session_hint"] = json!(hint);
    }
    if let Some(session) = &session {
        body["session"] = json!(session);
    }
    let value = match client.send(Method::Post, "/v2/sessions/claim", Some(&body)) {
        Ok(value) => value,
        Err(error) if error.status() == Some(404) => return None,
        Err(error) => gate::fail(REFUSED, &gate::client_failure(&error)),
    };
    claim_is_ours(&value, session.as_deref(), hint.as_deref()).then_some(value)
}

/// Whether a claim answer belongs to this conversation (see [`claim`]).
///
/// `LISA_SESSION_ID` is a process-wide pointer in `serve --web` (T11 F14):
/// sub-agents and the task engine inherit the Web session's value. So with
/// only the hint, an answer counts only when it names an actual call that
/// matched this exact argv and cwd; a session without a call (the
/// `[unclaimed cwd]` case) is not taken, or a sub-agent would authorize
/// itself in the untainted Web session instead of its own tainted one.
pub(super) fn claim_is_ours(value: &Value, session: Option<&str>, hint: Option<&str>) -> bool {
    match (session, hint) {
        (Some(session), _) => value.get("session").and_then(Value::as_str) == Some(session),
        (None, Some(hint)) => {
            value.get("client_ref").and_then(Value::as_str) == Some(format!("lisa:{hint}").as_str())
                && value.get("call").is_some_and(|call| !call.is_null())
        }
        (None, None) => false,
    }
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
    renew: Option<&dyn Fn() -> Result<SessionId, String>>,
    command: &Command,
    cwd: &Path,
    prefix: &str,
) -> (SessionId, CallId, Value) {
    let action = command.action(cwd).unwrap_or_else(|reason| refuse(&reason));
    // A bash command is described by its text; a program shim by its real
    // program and its argv, quoted as a shell would need it, so the human
    // sees exactly which words run and the digest cannot be shared by two
    // different argvs.
    let (tool, text, input) = match command {
        Command::Shell(command) => (
            "bash".to_owned(),
            command.clone(),
            json!({"command": command}),
        ),
        Command::Argv(argv) => (
            argv.first().cloned().unwrap_or_default(),
            argv.iter()
                .map(|word| shell_quote(word))
                .collect::<Vec<_>>()
                .join(" "),
            json!({"argv": argv}),
        ),
    };
    let summary: String = crate::output::flatten(&format!("{prefix}{tool}: {text}"))
        .chars()
        .take(200)
        .collect();
    let request = CallRequest {
        call: CallId::new(),
        tool,
        actions: vec![action.clone()],
        summary,
        input_digest: gate::input_digest(&input),
    };
    let socket = std::path::PathBuf::from(client.target());
    let (session, request, _) =
        gate::authorize_renewing(client, &socket, session, renew, request, None)
            .unwrap_or_else(|line| gate::fail(REFUSED, &line));
    (session, request.call, to_value(&action))
}

/// Streams the execution, forwarding output; exits with the command's code.
fn run(client: &Client, session: SessionId, call: CallId, action: &Value) -> ! {
    let body =
        json!({"session": session, "call": call, "action": action, "stdin": "none", "tty": false});
    let exec_id: Arc<Mutex<Option<String>>> = Arc::default();
    forward_signals(client, Arc::clone(&exec_id));
    let stream = client
        .stream(Method::Post, "/v2/exec", Some(&body))
        .unwrap_or_else(|error| gate::fail(REFUSED, &exec_refused(&error)));
    let mut stdout = std::io::stdout().lock();
    let mut truncated = false;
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
            Some("truncated") => {
                truncated = true;
                let bytes = event
                    .get("streamed_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let _ = writeln!(
                    std::io::stderr(),
                    "[andromeda] output truncated after {bytes} bytes; the executor kept the rest"
                );
            }
            Some("exit") => {
                let _ = stdout.flush();
                if event.get("reason").and_then(Value::as_str) == Some("spawn_failed") {
                    let error = event.get("error").unwrap_or(&Value::Null);
                    let field = |key: &str| {
                        error
                            .get(key)
                            .and_then(Value::as_str)
                            .map(|text| {
                                text.chars()
                                    .filter(|c| crate::output::shown_plainly(*c))
                                    .collect::<String>()
                            })
                            .unwrap_or_default()
                    };
                    let _ = writeln!(
                        std::io::stderr(),
                        "[andromeda] the command could not be started ({} at {}): {}",
                        field("code"),
                        field("step"),
                        field("message")
                    );
                }
                if !truncated && event.get("truncated").and_then(Value::as_bool) == Some(true) {
                    let _ = writeln!(
                        std::io::stderr(),
                        "[andromeda] output truncated; the executor kept the rest"
                    );
                }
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

/// Why `/v2/exec` did not start: the executor's own code and message when
/// it refused (for example `action_mismatch`), the gate's wording otherwise.
fn exec_refused(error: &crate::client::ClientError) -> String {
    match error {
        crate::client::ClientError::Http(failure) => {
            let clean = |text: &str| -> String {
                text.chars()
                    .filter(|c| crate::output::shown_plainly(*c))
                    .take(300)
                    .collect()
            };
            format!(
                "[andromeda] lisa-shim refused: the executor refused the command ({}): {}. Not \
                 executed.",
                clean(failure.code.as_deref().unwrap_or("error")),
                clean(failure.message.as_deref().unwrap_or("no message"))
            )
        }
        other => gate::client_failure(other),
    }
}

/// Bytes of a `stdout`/`stderr` event: `data` (UTF-8) or `data_b64`.
pub(crate) fn chunk(event: &Value) -> Option<Vec<u8>> {
    if let Some(text) = event.get("data").and_then(Value::as_str) {
        return Some(text.as_bytes().to_vec());
    }
    base64_decode(event.get("data_b64")?.as_str()?)
}

/// The shell convention: the exit code (0–255), or 128 + the signal's
/// number on this host (the executor runs on the same host). Anything else
/// is 125, "outcome unknown".
pub(crate) fn exit_code(event: &Value) -> i32 {
    use signal_hook::consts as sig;
    if let Some(code) = event.get("exit_code").and_then(Value::as_i64) {
        return u8::try_from(code).map_or(125, i32::from);
    }
    let signal = event.get("signal").and_then(Value::as_str).unwrap_or("");
    let number = match signal.trim_start_matches("SIG") {
        "HUP" => sig::SIGHUP,
        "INT" => sig::SIGINT,
        "QUIT" => sig::SIGQUIT,
        "ILL" => sig::SIGILL,
        "TRAP" => sig::SIGTRAP,
        "ABRT" => sig::SIGABRT,
        "BUS" => sig::SIGBUS,
        "FPE" => sig::SIGFPE,
        "KILL" => sig::SIGKILL,
        "USR1" => sig::SIGUSR1,
        "SEGV" => sig::SIGSEGV,
        "USR2" => sig::SIGUSR2,
        "PIPE" => sig::SIGPIPE,
        "ALRM" => sig::SIGALRM,
        "TERM" => sig::SIGTERM,
        "XCPU" => sig::SIGXCPU,
        "XFSZ" => sig::SIGXFSZ,
        "VTALRM" => sig::SIGVTALRM,
        "PROF" => sig::SIGPROF,
        "SYS" => sig::SIGSYS,
        _ => return 125,
    };
    128 + number
}

/// Quotes `word` for a POSIX shell when it needs it.
fn shell_quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"@%+=:,./_-".contains(&byte));
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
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

/// Runs the real program (the first on `PATH` that is not a shim script)
/// with the model credentials removed from the environment (T11 §4.8.4,
/// list `S`), in `cwd` when given.
pub(super) fn exec_real(program: &str, args: &[String], cwd: Option<&Path>) -> ! {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let real = std::env::split_paths(&path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(program))
        .find(|candidate| is_executable(candidate) && !is_shim(candidate))
        .unwrap_or_else(|| refuse(&format!("the real {program} is not installed")));
    let mut command = std::process::Command::new(&real);
    command.args(args).env_clear();
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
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
/// Only small files are read: a shim script is a few dozen bytes, a real
/// program is not read into memory.
fn is_shim(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.len() < 4096)
        && std::fs::read(path)
            .is_ok_and(|bytes| String::from_utf8_lossy(&bytes).contains(" lisa-shim "))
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
            "AUTHTOKEN",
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
            "NGROK_AUTHTOKEN",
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
        for (code, expected) in [(255, 255), (256, 125), (-1, 125), (1000, 125)] {
            assert_eq!(exit_code(&json!({"exit_code": code})), expected, "{code}");
        }
        for (name, number) in [
            ("SYS", signal_hook::consts::SIGSYS),
            ("BUS", signal_hook::consts::SIGBUS),
            ("ILL", signal_hook::consts::SIGILL),
            ("FPE", signal_hook::consts::SIGFPE),
            ("USR1", signal_hook::consts::SIGUSR1),
            ("USR2", signal_hook::consts::SIGUSR2),
        ] {
            assert_eq!(
                exit_code(&json!({"exit_code": null, "signal": name})),
                128 + number,
                "{name}"
            );
        }
    }

    #[test]
    fn argv_is_quoted_like_a_shell_needs_it() {
        assert_eq!(shell_quote("clone"), "clone");
        assert_eq!(shell_quote("https://x.example/a"), "https://x.example/a");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("$(id)"), "'$(id)'");
    }

    /// Adversarial (#134 review): a claim answer that names another
    /// session, or another conversation's `client_ref`, is not ours.
    #[test]
    fn only_this_conversations_claims_are_accepted() {
        let session = "7979a783-3202-4c37-81e0-5504bb5f6049";
        let other = json!({"session": "1f1f1f1f-2222-4333-8444-555555555555", "call": "c", "client_ref": "lisa:s1"});
        let ours = json!({"session": session, "call": "c", "client_ref": "lisa:s1"});
        assert!(
            !claim_is_ours(&other, Some(session), Some("s1")),
            "ANDROMEDA_SESSION decides"
        );
        assert!(claim_is_ours(&ours, Some(session), None));
        assert!(claim_is_ours(&ours, None, Some("s1")));
        // Adversarial (#134 re-review): with only the hint, a session
        // without a call is not borrowed (a sub-agent shares the hint).
        let no_call = json!({"session": session, "call": null, "client_ref": "lisa:s1"});
        assert!(!claim_is_ours(&no_call, None, Some("s1")));
        assert!(claim_is_ours(&no_call, Some(session), Some("s1")));
        assert!(!claim_is_ours(&ours, None, Some("s2")));
        assert!(!claim_is_ours(
            &json!({"session": session, "call": "c"}),
            None,
            Some("s1")
        ));
        assert!(
            !claim_is_ours(&ours, None, None),
            "unverifiable is not ours"
        );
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
