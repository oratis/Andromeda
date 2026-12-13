//! `andromeda exec` (T10 §4.6.7): runs one command as `agent` through the
//! executor (`POST /v2/exec`, T06 §4.12) and passes its output and exit
//! code through.
//!
//! - The request is an operator's: no `session` or `call`, an `execute`
//!   action the kernel does not judge but caps (`[exec].max`, `[ceiling]`),
//!   `stdin: "none"`, `tty: false`. Limits the operator does not give are
//!   asked for at the policy's maximum.
//! - stdout and stderr chunks are written as they arrive, unaltered: the
//!   command's own output, like a command run locally. Everything the CLI
//!   says itself goes to stderr through the catalog, sanitized.
//! - Exit codes (T10 §4.4): the command's own, or 128 + n when signal n
//!   ended it; 125 when the CLI failed (no daemon, the stream broke off),
//!   126 when the daemon refused, 127 when the program does not exist (the
//!   executor's `spawn_failed`); a usage error is 2, as for every command.
//! - Ctrl-C forwards INT (TERM and HUP forward themselves), the next one
//!   KILL; one more disconnects, and the executor kills what is left of a
//!   client that went away. Before the executor accepted the command there
//!   is nothing to signal, and the first one disconnects. Signals are
//!   counted on one thread and sent on another, so the third one ends the
//!   CLI at once even while a forward hangs (#257 review).
//! - On a terminal, input the CLI never read is discarded as it exits:
//!   answers to queries the command's output made (DECRQSS, a title
//!   report) would otherwise reach the operator's shell as keystrokes.
//! - `--env NAME` takes the value from the CLI's own environment, so it is
//!   not in the process list as `--env NAME=VALUE` would be.

use std::io::{ErrorKind, IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use andromeda_core::{Action, EnvPolicy, ExecLimits, NetworkNeed};
use serde_json::{Value, json};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use super::Context;
use crate::client::{Client, ClientError, Method};
use crate::failure::{CliError, local_message};
use crate::messages::{ExecEnd, ExecMsg, Msg};
use crate::output::{Output, sanitize_line};
use crate::shim::run::{chunk, exit_code};

/// `exec`'s own exit codes. The command's exit code, 0–255, is passed
/// through, so these follow the shell's convention (and `env(1)`'s) rather
/// than the table of the other commands.
mod exit {
    /// Usage: the command was not sent (T10 §4.4, as for every command).
    pub(super) const USAGE: u8 = 2;
    /// The CLI failed: no daemon, the stream broke off, a write failed.
    pub(super) const FAILED: u8 = 125;
    /// The daemon refused to run the command.
    pub(super) const REFUSED: u8 = 126;
    /// stdout was closed (a reader such as `head` went away): what a
    /// program killed by SIGPIPE exits with.
    pub(super) const BROKEN_PIPE: i32 = 141;
}

/// `andromeda exec [OPTIONS] -- <PROGRAM> [ARGS]...`
#[derive(Debug, clap::Args)]
pub(crate) struct ExecArgs {
    /// Working directory of the command [default: the current directory].
    #[arg(long, value_name = "DIR")]
    cwd: Option<PathBuf>,
    /// Add K=V to the executor's minimal environment (repeatable; the last
    /// value of a name wins). `--env NAME` takes the value from this
    /// environment: a secret given as K=V is visible in the process list.
    #[arg(long = "env", value_name = "K=V|NAME", value_parser = env_pair)]
    env: Vec<(String, String)>,
    /// Network access of the command; the policy's maximum narrows it.
    #[arg(long, value_enum, default_value = "none")]
    network: Network,
    /// Wall-clock limit in seconds [default: the policy's maximum].
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u32).range(1..))]
    timeout: Option<u32>,
    /// Sandbox profile [default: the policy's `[exec].default_profile`].
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,
    /// The program and its arguments, after `--`.
    #[arg(last = true, required = true, value_name = "PROGRAM")]
    command: Vec<String>,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum Network {
    None,
    #[value(name = "gateway_only")]
    GatewayOnly,
    Allowlist,
    Full,
}

impl From<Network> for NetworkNeed {
    fn from(network: Network) -> Self {
        match network {
            Network::None => Self::None,
            Network::GatewayOnly => Self::GatewayOnly,
            Network::Allowlist => Self::Allowlist,
            Network::Full => Self::Full,
        }
    }
}

fn env_pair(text: &str) -> Result<(String, String), String> {
    match text.split_once('=') {
        Some((name, value)) if !name.is_empty() => Ok((name.to_owned(), value.to_owned())),
        // `docker -e NAME`: the value stays out of argv.
        None if !text.is_empty() => std::env::var(text)
            .map(|value| (text.to_owned(), value))
            .map_err(|_| format!("{text} is not set in this environment")),
        Some(_) | None => Err("expected NAME=VALUE or NAME".to_owned()),
    }
}

/// Discards what the terminal queued as input while the command ran (the
/// CLI never reads it), then exits with `code`.
fn leave(code: i32) -> ! {
    flush_typed_input();
    std::process::exit(code)
}

/// Terminal replies to queries in the command's output would otherwise be
/// read by the operator's shell once the CLI exits (#257 review; the PTY
/// client's rule, T06-18). Only on a terminal, and never from a background
/// job of it (`andromeda exec … &`): there SIGTTOU would stop the CLI
/// instead of letting it exit, and the flush would empty what was typed to
/// the foreground shell (#257 re-review). A terminal that is not the
/// controlling one sends no SIGTTOU (`tcgetpgrp` fails), and is flushed.
/// Best effort: a reply still on its way is not waited for.
fn flush_typed_input() {
    let stdin = std::io::stdin();
    let background =
        rustix::termios::tcgetpgrp(&stdin).is_ok_and(|group| group != rustix::process::getpgrp());
    if stdin.is_terminal() && !background {
        let _ = rustix::termios::tcflush(&stdin, rustix::termios::QueueSelector::IFlush);
    }
}

/// `andromeda exec`. Returns only on a failure; otherwise exits with the
/// command's code.
pub(crate) fn exec(context: &Context, args: &ExecArgs) -> Result<(), CliError> {
    let result = run(context, args);
    flush_typed_input();
    result
}

fn run(context: &Context, args: &ExecArgs) -> Result<(), CliError> {
    let output = context.output;
    let body = request(output, args)?;
    let exec_id: Arc<Mutex<Option<String>>> = Arc::default();
    forward_signals(context, Arc::clone(&exec_id))?;
    let client = context.client();
    let mut stream = client
        .stream(Method::Post, "/v2/exec", Some(&body))
        .map_err(|error| not_run(context, &client, &error))?;
    let mut exec: Option<String> = None;
    let mut truncated = false;
    while let Some(line) = stream.next_line() {
        let (event, mut raw) =
            line.map_err(|error| interrupted(output, exec.as_deref(), &error))?;
        if output.json {
            raw.push(b'\n');
            write_stdout(&raw)?;
        }
        match event.get("event").and_then(Value::as_str) {
            Some("accepted") => {
                exec = event.get("exec").and_then(Value::as_str).map(str::to_owned);
                *exec_id.lock().unwrap_or_else(PoisonError::into_inner) =
                    exec.clone().filter(|id| signalable(id));
            }
            Some("stdout") if !output.json => {
                write_stdout(&decoded(output, exec.as_deref(), &event)?)?;
            }
            Some("stderr") if !output.json => {
                let _ = std::io::stderr().write_all(&decoded(output, exec.as_deref(), &event)?);
            }
            Some("truncated") => {
                truncated = true;
                if !output.json {
                    let spill = |name: &str| text(event.get("spill").and_then(|s| s.get(name)));
                    output.note(&Msg::Exec(ExecMsg::Truncated {
                        streamed_bytes: event.get("streamed_bytes").and_then(Value::as_u64),
                        stdout: spill("stdout"),
                        stderr: spill("stderr"),
                    }));
                }
            }
            Some("exit") => {
                let _ = std::io::stdout().flush();
                if !output.json {
                    report(output, &event, truncated);
                }
                leave(exit_code(&event));
            }
            _ => {}
        }
    }
    Err(CliError {
        exit: exit::FAILED,
        code: None,
        message: output.render(&Msg::Exec(ExecMsg::NoExit {
            exec: exec.as_deref().map(sanitize_line),
        })),
        causes: Vec::new(),
    })
}

/// A chunk's bytes; one that cannot be decoded is a protocol error, never
/// output silently left out (#257 review).
fn decoded(output: Output, exec: Option<&str>, event: &Value) -> Result<Vec<u8>, CliError> {
    chunk(event).ok_or_else(|| CliError {
        exit: exit::FAILED,
        code: None,
        message: output.render(&Msg::Exec(ExecMsg::Undecodable {
            exec: exec.map(sanitize_line),
        })),
        causes: Vec::new(),
    })
}

/// The `/v2/exec` body (T06 §4.12.1, operator column).
fn request(output: Output, args: &ExecArgs) -> Result<Value, CliError> {
    let invalid = |detail: String| CliError {
        exit: exit::USAGE,
        code: Some("usage".to_owned()),
        message: output.render(&Msg::Exec(ExecMsg::Invalid { detail })),
        causes: Vec::new(),
    };
    let cwd = match &args.cwd {
        Some(dir) if dir.is_absolute() => dir.clone(),
        given => {
            let here = std::env::current_dir()
                .map_err(|error| invalid(format!("the current directory: {error}")))?;
            given
                .as_ref()
                .map_or_else(|| here.clone(), |dir| here.join(dir))
        }
    };
    let (program, arguments) = args
        .command
        .split_first()
        .expect("clap requires the program");
    // `./build.sh` means the file in the command's directory, as in a
    // shell; the executor takes a name to look up on PATH or an absolute
    // path. The kernel resolves `..` in it, as it would locally.
    let program = if program.contains('/') && !program.starts_with('/') {
        cwd.join(program)
            .to_str()
            .ok_or_else(|| invalid("the working directory is not UTF-8".to_owned()))?
            .to_owned()
    } else {
        program.clone()
    };
    let action = Action::Execute {
        program,
        args: arguments.to_vec(),
        cwd,
        env: if args.env.is_empty() {
            EnvPolicy::Minimal
        } else {
            EnvPolicy::Explicit {
                vars: args.env.iter().cloned().collect(),
            }
        },
        network: args.network.into(),
        write_roots: Vec::new(),
        // What the operator leaves out is asked for at the most the policy
        // allows: the executor takes the smaller of each and `[exec].max`,
        // `[ceiling]` (T06 §4.12.2 step 5).
        limits: ExecLimits {
            wall_seconds: args.timeout.unwrap_or(u32::MAX),
            cpu_seconds: None,
            memory_bytes: None,
            max_processes: None,
            output_bytes: u64::MAX,
        },
    };
    action
        .validate()
        .map_err(|error| invalid(error.to_string()))?;
    let action = serde_json::to_value(&action).map_err(|error| invalid(error.to_string()))?;
    let mut body = json!({"action": action, "stdin": "none", "tty": false});
    if let Some(profile) = &args.profile {
        body["profile"] = Value::from(profile.as_str());
    }
    Ok(body)
}

/// An exec ID the CLI puts in a path: the executor's are UUIDs, so
/// anything else (`..`, a slash) is never sent back.
fn signalable(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// SIGINT, SIGTERM, SIGHUP: forward the first (Ctrl-C is INT), send KILL
/// on the second, disconnect on the third. Nothing to forward before the
/// executor accepted the command: the first one disconnects.
fn forward_signals(context: &Context, exec: Arc<Mutex<Option<String>>>) -> Result<(), CliError> {
    let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP]).map_err(|error| CliError {
        exit: exit::FAILED,
        ..CliError::runtime(format!("cannot install signal handlers: {error}"))
    })?;
    let client = context.client();
    let output = context.output;
    // Sending can take up to the client's deadline; counting must not
    // wait for it (#257 review).
    let (forward, forwards) = std::sync::mpsc::channel::<(String, &'static str)>();
    std::thread::spawn(move || {
        for (sent, signal) in signals.forever().enumerate() {
            let id = exec.lock().unwrap_or_else(PoisonError::into_inner).clone();
            let Some(id) = id.filter(|_| sent < 2) else {
                // The executor kills the process group of a client that
                // went away (T06 §4.12.6 `client_disconnected`).
                leave(128 + signal);
            };
            let name = match (sent, signal) {
                (1, _) => "KILL",
                (_, SIGINT) => "INT",
                (_, SIGHUP) => "HUP",
                _ => "TERM",
            };
            let _ = forward.send((id, name));
        }
    });
    std::thread::spawn(move || {
        for (id, name) in forwards {
            let result = client.send(
                Method::Post,
                &format!("/v2/exec/{id}/signal"),
                Some(&json!({"signal": name, "target": "group"})),
            );
            if output.json {
                continue;
            }
            match result {
                Ok(_) if name == "KILL" => output.note(&Msg::Exec(ExecMsg::KillSent)),
                Ok(_) => output.note(&Msg::Exec(ExecMsg::Forwarded { signal: name })),
                Err(error) => output.warn(&Msg::Exec(ExecMsg::SignalFailed {
                    signal: name,
                    detail: CliError::from_client(&error, &client, output).message,
                })),
            }
        }
    });
    Ok(())
}

/// How the command ended, when that is not plain exiting; and what became
/// of output past the limits.
fn report(output: Output, event: &Value, truncated: bool) {
    match event.get("reason").and_then(Value::as_str) {
        None | Some("exited") => {}
        Some("spawn_failed") => {
            let field = |name: &str| {
                text(event.get("error").and_then(|error| error.get(name)))
                    .unwrap_or_else(|| "?".to_owned())
            };
            output.warn(&Msg::Exec(ExecMsg::SpawnFailed {
                code: field("code"),
                step: field("step"),
                message: field("message"),
            }));
        }
        Some(reason) => output.warn(&Msg::Exec(ExecMsg::Ended {
            end: ExecEnd::from_wire(reason),
            signal: text(event.get("signal"))
                .map(|signal| signal.trim_start_matches("SIG").to_owned()),
        })),
    }
    if !truncated && event.get("truncated").and_then(Value::as_bool) == Some(true) {
        output.note(&Msg::Exec(ExecMsg::Truncated {
            streamed_bytes: None,
            stdout: None,
            stderr: None,
        }));
    }
    if let Some(bytes) = event
        .get("spill_dropped_bytes")
        .and_then(Value::as_u64)
        .filter(|bytes| *bytes > 0)
    {
        output.note(&Msg::Exec(ExecMsg::SpillDropped { bytes }));
    }
}

/// A daemon string, sanitized for one line.
fn text(value: Option<&Value>) -> Option<String> {
    value.and_then(Value::as_str).map(sanitize_line)
}

/// Writes the command's output (or, with `--json`, an event line). A
/// reader that went away ends the CLI as SIGPIPE would; disconnecting
/// makes the executor kill the command.
fn write_stdout(bytes: &[u8]) -> Result<(), CliError> {
    let mut stdout = std::io::stdout().lock();
    match stdout.write_all(bytes).and_then(|()| stdout.flush()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::BrokenPipe => leave(exit::BROKEN_PIPE),
        Err(error) => Err(CliError {
            exit: exit::FAILED,
            ..CliError::runtime(format!("could not write to stdout: {error}"))
        }),
    }
}

/// `/v2/exec` failed before the executor accepted the command: refused
/// (126) or not reached (125). Either way the command did not run.
fn not_run(context: &Context, client: &Client, error: &ClientError) -> CliError {
    let mut failure = CliError::from_client(error, client, context.output);
    failure.exit = if error.status().is_some() {
        exit::REFUSED
    } else {
        exit::FAILED
    };
    failure.message = format!(
        "{} {}",
        failure.message,
        context.output.render(&Msg::Exec(ExecMsg::NotRun))
    );
    failure
}

/// The stream broke off after the request was accepted: the outcome is
/// unknown (T10 §4.10), so the exec ID is given for the audit log.
fn interrupted(output: Output, exec: Option<&str>, error: &ClientError) -> CliError {
    let detail = match error {
        ClientError::StreamInterrupted { reason, .. } => sanitize_line(reason),
        other => output.render(&local_message(other)),
    };
    CliError {
        exit: exit::FAILED,
        code: None,
        message: output.render(&Msg::Exec(ExecMsg::Interrupted {
            exec: exec.map(sanitize_line),
            detail,
        })),
        causes: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_uuid_shaped_ids_are_sent_back() {
        assert!(signalable("3f0c9a1e-6b0e-4d1a-9a55-2c8f1d7b6e10"));
        for id in [
            "",
            ".",
            "..",
            "../../v2/stop-all",
            "a/b",
            "a%2Fb",
            "a?b",
            "a b",
        ] {
            assert!(!signalable(id), "{id:?}");
        }
        assert!(!signalable(&"a".repeat(65)));
    }

    #[test]
    fn env_pairs_need_a_name_and_an_equals_sign() {
        assert_eq!(env_pair("A=1").unwrap(), ("A".into(), "1".into()));
        assert_eq!(env_pair("A=").unwrap(), ("A".into(), String::new()));
        assert_eq!(env_pair("A=b=c").unwrap(), ("A".into(), "b=c".into()));
        assert!(env_pair("A").is_err());
        assert!(env_pair("=1").is_err());
    }
}
