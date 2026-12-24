//! `andromeda services list|restart`, `stop` and `resume` (T10 §4.6.6):
//! the supervised processes (F06 §3.3, T04 §4.6) and the emergency stop
//! (T04 §4.9, F07 §3.9).
//!
//! - `stop` never asks: one command must take effect at once. A reason the
//!   daemon does not take back (400) is dropped and the stop sent again.
//! - `resume` asks for a 4-character confirmation code on the terminal
//!   (F04 §6.2.3's alphabet, from `/dev/urandom`, typed-ahead input flushed
//!   first); `--yes` skips it, and without a terminal it is required. When
//!   the daemon says nothing is stopped there is nothing to confirm, and
//!   it is asked only for what an earlier resume left undone.
//! - The answer is read, not only its status (#259 review): a stop that
//!   is not on, or a resume that left it on, does not exit 0; a 503 says
//!   from its `details.stopped` (#249) whether the stop is in effect, since
//!   when and by whom, and which steps failed. With `--json` that error
//!   body goes to stdout.

use std::io::{IsTerminal as _, Read as _, Write as _};
use std::os::fd::AsFd as _;

use clap::Subcommand;
use serde_json::{Value, json};

use super::Context;
use crate::client::http::percent_encode;
use crate::client::{Client, ClientError, Method};
use crate::failure::{CliError, exit};
use crate::messages::{Msg, OpsMsg};
use crate::output::{Output, sanitize_line, table, when};

/// `andromeda services …`
#[derive(Debug, Subcommand)]
pub(crate) enum ServicesCommand {
    /// The supervised processes and the internal components.
    List,
    /// Restart one supervised process.
    Restart {
        /// The service, as `services list` names it.
        name: String,
    },
}

pub(crate) fn services(context: &Context, command: &ServicesCommand) -> Result<(), CliError> {
    match command {
        ServicesCommand::List => list(context),
        ServicesCommand::Restart { name } => restart(context, name),
    }
}

/// `andromeda services list` (`GET /v2/services`, F06 §3.3).
fn list(context: &Context) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    if output.json {
        let body = context.request_raw(&client, Method::Get, "/v2/services", None)?;
        return Output::raw(&body);
    }
    let answer = context.request(&client, Method::Get, "/v2/services", None)?;
    let services = answer["services"].as_array().cloned().unwrap_or_default();
    let cell = |value: &Value| match value {
        Value::String(text) => sanitize_line(text),
        Value::Number(number) => number.to_string(),
        _ => "—".to_owned(),
    };
    let mut rows = vec![
        output
            .render(&Msg::Ops(OpsMsg::ServicesHeader))
            .split('\t')
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    ];
    for service in &services {
        rows.push(vec![
            cell(&service["name"]),
            cell(&service["account"]),
            cell(&service["state"]),
            cell(&service["pid"]),
            service["uptime_seconds"]
                .as_u64()
                .map_or_else(|| "—".to_owned(), uptime),
            cell(&service["restarts_in_window"]),
            service["memory_bytes"]
                .as_u64()
                .map_or_else(|| "—".to_owned(), mebibytes),
        ]);
    }
    let components: Vec<String> = answer["components"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|component| format!("{} {}", cell(&component["name"]), cell(&component["state"])))
        .collect();
    let mut text = table(&rows).join("\n");
    text.push('\n');
    text.push_str(&output.render(&Msg::Ops(OpsMsg::ServicesFooter {
        count: services.len(),
        components: if components.is_empty() {
            "—".to_owned()
        } else {
            components.join(" · ")
        },
    })));
    // Every cell from the daemon is sanitized above.
    Output::raw(text.as_bytes())
}

/// `2h13m`, `45s`, `3d4h`.
fn uptime(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds}s"),
        60..3600 => format!("{}m", seconds / 60),
        3600..86_400 => format!("{}h{}m", seconds / 3600, seconds % 3600 / 60),
        _ => format!("{}d{}h", seconds / 86_400, seconds % 86_400 / 3600),
    }
}

/// Whole mebibytes, rounded.
fn mebibytes(bytes: u64) -> String {
    format!("{} MiB", bytes.saturating_add(1 << 19) >> 20)
}

/// `andromeda services restart <NAME>`.
fn restart(context: &Context, name: &str) -> Result<(), CliError> {
    // `.` and `..` would pass percent-encoding as path steps.
    if name.is_empty() || name.chars().all(|c| c == '.') {
        return Err(failed(context.output, exit::USAGE, OpsMsg::BadService));
    }
    let client = context.client();
    let path = format!("/v2/services/{}/restart", percent_encode(name));
    if context.output.json {
        let body = context.request_raw(&client, Method::Post, &path, None)?;
        return Output::raw(&body);
    }
    let answer = context.request(&client, Method::Post, &path, None)?;
    let text = |key: &str, fallback: &str| sanitize_line(answer[key].as_str().unwrap_or(fallback));
    context.output.line(&Msg::Ops(OpsMsg::Restarting {
        service: text("service", name),
        state: text("state", "?"),
    }))
}

/// The longest reason T04 §4.9 takes, in characters.
const REASON_CHARS: usize = 256;

/// `andromeda stop [--reason <TEXT>]` (`POST /v2/stop-all`).
pub(crate) fn stop(context: &Context, reason: Option<&str>) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    // T04 §4.9: an optional reason of at most 256 characters. A longer one
    // is not sent rather than refused: the stop goes through regardless.
    let too_long = reason.is_some_and(|reason| reason.chars().count() > REASON_CHARS);
    let with_reason = reason
        .filter(|_| !too_long)
        .map(|reason| json!({"reason": reason}));
    let mut answer = client.send_raw(Method::Post, "/v2/stop-all", with_reason.as_ref());
    // The stop matters more than its reason: a daemon that does not take
    // it (400) gets the bare stop. Kept for good, not only until T04's
    // body is routed: stop never fails over an optional field.
    let mut refused = false;
    if with_reason.is_some()
        && let Err(error) = &answer
        && error.status() == Some(400)
    {
        refused = true;
        answer = client.send_raw(Method::Post, "/v2/stop-all", None);
    }
    let body = answer.map_err(|error| state_failure(output, &client, &error, false))?;
    if too_long || refused {
        output.note(&Msg::Ops(OpsMsg::ReasonDropped { too_long }));
    }
    let answer: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if output.json {
        Output::raw(&body)?;
    }
    // A 200 that says the stop is not on is no success (#259 review).
    if answer["stopped"] != Value::Bool(true) {
        return Err(failed(
            output,
            exit::RUNTIME,
            OpsMsg::StopNotOn { detail: None },
        ));
    }
    if output.json {
        return Ok(());
    }
    stopped(output, &answer)
}

/// When and by whom, from a stop's state.
fn since_by(state: &Value) -> (Option<String>, Option<String>) {
    (
        when(&state["since"]).or_else(|| state["since"].as_str().map(sanitize_line)),
        state["by"].as_str().map(sanitize_line),
    )
}

/// A stop or resume andromedad answered with an error. Its `details`
/// (#249) say whether the stop is in effect: that is what the message
/// says, whatever the code; with `--json` the error body goes to stdout.
/// Any other failure is explained as usual.
fn state_failure(output: Output, client: &Client, error: &ClientError, resuming: bool) -> CliError {
    let ClientError::Http(failure) = error else {
        return CliError::from_client(error, client, output);
    };
    let Some(details) = failure
        .details
        .as_ref()
        .filter(|details| details["stopped"].is_boolean())
    else {
        return CliError::from_client(error, client, output);
    };
    if output.json {
        let _ = Output::data(&json!({
            "error": failure.code,
            "message": failure.message,
            "details": details,
        }));
    }
    let (since, by) = since_by(details);
    let detail = failure.message.as_deref().map(sanitize_line);
    let (exit, message) = match (resuming, details["stopped"] == Value::Bool(true)) {
        (false, true) => {
            let failures = details["failures"]
                .as_object()
                .map(|failures| {
                    failures
                        .iter()
                        .map(|(step, why)| {
                            format!(
                                "{}: {}",
                                sanitize_line(step),
                                sanitize_line(why.as_str().unwrap_or("failed"))
                            )
                        })
                        .collect()
                })
                .unwrap_or_default();
            (
                exit::RUNTIME,
                OpsMsg::StopIncomplete {
                    since,
                    by,
                    failures,
                    detail,
                },
            )
        }
        (false, false) => (exit::RUNTIME, OpsMsg::StopNotOn { detail }),
        (true, true) => (exit::STOPPED, OpsMsg::StillStopped { since, by, detail }),
        (true, false) => (
            exit::RUNTIME,
            OpsMsg::ResumeIncomplete {
                detail: detail.unwrap_or_default(),
            },
        ),
    };
    CliError {
        exit,
        code: failure.code.clone(),
        message: output.render(&Msg::Ops(message)),
        causes: Vec::new(),
    }
}

/// The stop's state as the daemon reported it.
fn stopped(output: Output, answer: &Value) -> Result<(), CliError> {
    output.line(&Msg::Ops(OpsMsg::StopOn {
        since: when(&answer["since"]).or_else(|| answer["since"].as_str().map(sanitize_line)),
        by: answer["by"].as_str().map(sanitize_line),
    }))?;
    output.note(&Msg::Ops(OpsMsg::StopEffects));
    Ok(())
}

/// `andromeda resume` (`POST /v2/resume`).
pub(crate) fn resume(context: &Context) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    // Nothing stopped (`/v2/health`'s `stopped`), nothing to confirm: ask
    // only for what an earlier resume left. That lifts no stop, so one that
    // came since the answer stays.
    let running = client
        .send(Method::Get, "/v2/health", None)
        .is_ok_and(|health| health["stopped"]["active"] == Value::Bool(false));
    if !running && !context.yes {
        if !std::io::stdin().is_terminal() {
            return Err(failed(output, exit::CONFLICT, OpsMsg::ResumeNeedsYes));
        }
        if !confirmed(output)? {
            return Err(failed(output, exit::RUNTIME, OpsMsg::ResumeCancelled));
        }
    }
    let unfinished_only = json!({"unfinished_only": true});
    let body = client
        .send_raw(
            Method::Post,
            "/v2/resume",
            running.then_some(&unfinished_only),
        )
        .map_err(|error| state_failure(output, &client, &error, true))?;
    let answer: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if output.json {
        Output::raw(&body)?;
    }
    // Still stopped after a 200: not resumed, and not a success.
    if answer["stopped"] == Value::Bool(true) {
        let (since, by) = since_by(&answer);
        return Err(failed(
            output,
            exit::STOPPED,
            OpsMsg::StillStopped {
                since,
                by,
                detail: None,
            },
        ));
    }
    if output.json {
        return Ok(());
    }
    output.line(&Msg::Ops(if running {
        OpsMsg::NotStopped
    } else {
        OpsMsg::Resumed
    }))
}

fn failed(output: Output, exit: u8, message: OpsMsg) -> CliError {
    CliError {
        exit,
        code: None,
        message: output.render(&Msg::Ops(message)),
        causes: Vec::new(),
    }
}

/// F04 §6.2.3's alphabet: no characters that are easy to mix up.
const ALPHABET: &[u8; 26] = b"ACDEFGHJKMNPQRTUVWXY234679";

/// A fresh confirmation code from `/dev/urandom`, without modulo bias.
pub(crate) fn code() -> std::io::Result<String> {
    let mut random = std::fs::File::open("/dev/urandom")?;
    let mut code = String::with_capacity(4);
    let mut byte = [0_u8; 1];
    while code.len() < 4 {
        random.read_exact(&mut byte)?;
        // 234 = 9 × 26: the bytes above would favour the first letters.
        if byte[0] < 234 {
            code.push(char::from(ALPHABET[usize::from(byte[0] % 26)]));
        }
    }
    Ok(code)
}

/// `resume`'s confirmation.
fn confirmed(output: Output) -> Result<bool, CliError> {
    code_confirmed(output, |code| Msg::Ops(OpsMsg::ResumePrompt { code }))
}

/// Asks for a fresh code on the terminal with `prompt(code)`; anything but
/// that code, in any case, cancels. Input typed before the prompt is
/// discarded first, so keys pressed ahead (or bytes a terminal answered
/// with) cannot count (F04 §6.2.1, §6.2.3). Shared by `resume` and
/// `approvals approve`.
pub(super) fn code_confirmed(
    output: Output,
    prompt: impl FnOnce(String) -> Msg,
) -> Result<bool, CliError> {
    let code =
        code().map_err(|error| CliError::runtime(format!("cannot read /dev/urandom: {error}")))?;
    let _ = rustix::termios::tcflush(
        std::io::stdin().as_fd(),
        rustix::termios::QueueSelector::IFlush,
    );
    let mut stderr = std::io::stderr();
    // Even with --quiet: it is what is confirmed.
    let _ = stderr.write_all(output.render(&prompt(code.clone())).as_bytes());
    let _ = stderr.flush();
    let line = super::keys::read_stdin(64, true)
        .map_err(|error| CliError::runtime(format!("cannot read the answer: {error}")))?;
    let answer = String::from_utf8_lossy(&line);
    Ok(answer.trim().eq_ignore_ascii_case(&code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_four_letters_of_the_alphabet() {
        for _ in 0..200 {
            let code = code().unwrap();
            assert_eq!(code.len(), 4);
            assert!(code.bytes().all(|byte| ALPHABET.contains(&byte)), "{code}");
        }
    }

    #[test]
    fn durations_and_sizes_read_like_the_example() {
        assert_eq!(uptime(7978), "2h12m");
        assert_eq!(uptime(45), "45s");
        assert_eq!(uptime(600), "10m");
        assert_eq!(uptime(3 * 86_400 + 4 * 3600 + 5), "3d4h");
        assert_eq!(mebibytes(222_298_112), "212 MiB");
        assert_eq!(mebibytes(0), "0 MiB");
    }
}
