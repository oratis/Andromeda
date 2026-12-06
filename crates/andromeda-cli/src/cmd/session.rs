//! `andromeda session show|close` (T10 §4.6.6, T10-13): one session of T03
//! §4.7 by its whole ID (from the audit log or an approval; there is no
//! list endpoint, T10 §11).
//!
//! - `show ID [--calls N]`: `GET /v2/sessions/{id}?calls=N`: state, who
//!   created it, origin, mode, times, taint sources, use against budget,
//!   the last calls, and how it was closed.
//! - `close ID [--message TEXT]`: `POST /v2/sessions/{id}/close`; open
//!   descendants close with it (T03). Closing twice gives the first close.
//!
//! Everything from andromedad is sanitized for one line.

use clap::Subcommand;
use serde_json::{Value, json};

use super::Context;
use crate::client::Method;
use crate::client::http::{percent_encode, with_query};
use crate::failure::{CliError, exit};
use crate::messages::{Msg, SessionMsg};
use crate::output::{Output, sanitize_line};

/// `andromeda session …`
#[derive(Debug, Subcommand)]
pub(crate) enum SessionCommand {
    /// One session: state, origin, taint, use and its last calls.
    Show {
        #[arg(value_name = "ID")]
        id: String,
        /// How many of its last calls (1-200; the daemon's default is 20).
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u8).range(1..=200))]
        calls: Option<u8>,
    },
    /// Close a session and its open subagent sessions (operator).
    Close {
        #[arg(value_name = "ID")]
        id: String,
        /// Why, for the audit log (at most 200 characters).
        #[arg(long, value_name = "TEXT")]
        message: Option<String>,
    },
}

pub(crate) fn run(context: &Context, command: &SessionCommand) -> Result<(), CliError> {
    match command {
        SessionCommand::Show { id, calls } => show(context, id, *calls),
        SessionCommand::Close { id, message } => close(context, id, message.as_deref()),
    }
}

fn session_path(id: &str) -> String {
    format!("/v2/sessions/{}", percent_encode(id))
}

fn text(value: &Value) -> String {
    value.as_str().map_or_else(|| "—".to_owned(), sanitize_line)
}

/// `used/budget` for one dimension (`—` when unlimited).
fn usage_line(session: &Value) -> String {
    [
        "uses",
        "requests",
        "tokens_in",
        "tokens_out",
        "wall_seconds",
        "egress_bytes",
    ]
    .iter()
    .map(|name| {
        let used = session["usage"][name].as_u64().unwrap_or(0);
        let budget = session["budget"][name]
            .as_u64()
            .map_or_else(|| "—".to_owned(), |budget| budget.to_string());
        format!("{name} {used}/{budget}")
    })
    .collect::<Vec<_>>()
    .join(" · ")
}

fn show_lines(output: Output, session: &Value) -> Vec<String> {
    let render = |message: SessionMsg| output.render(&Msg::Session(message));
    let mut lines = vec![render(SessionMsg::Head {
        id: text(&session["id"]),
        state: text(&session["state"]),
        created_by: session["created_by"].as_str().map(sanitize_line),
        origin: session["origin"]["origin"].as_str().map(sanitize_line),
        mode: session["mode"].as_str().map(sanitize_line),
    })];
    if session["state"] == "corrupt" {
        return lines;
    }
    lines.push(render(SessionMsg::Times {
        created: text(&session["created_at"]),
        expires: session["expires_at"].as_str().map(sanitize_line),
        client_ref: session["client_ref"].as_str().map(sanitize_line),
    }));
    let sources: Vec<String> = session["taint"]["sources"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|source| {
            let kind = text(&source["kind"]);
            match source["reference"].as_str() {
                Some(reference) => format!("{kind} {}", sanitize_line(reference)),
                None => kind,
            }
        })
        .collect();
    lines.push(render(SessionMsg::Taint {
        sources: sources.join(", "),
    }));
    lines.push(render(SessionMsg::Usage {
        line: usage_line(session),
    }));
    let closed = &session["closed"];
    if closed.is_object() {
        lines.push(render(SessionMsg::Closed {
            at: text(&closed["at"]),
            by: text(&closed["by"]),
            reason: text(&closed["reason"]),
            message: closed["message"].as_str().map(sanitize_line),
        }));
    }
    let calls = session["recent_calls"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if !calls.is_empty() {
        lines.push(render(SessionMsg::Calls {
            shown: calls.len(),
            total: session["calls_total"].as_u64(),
        }));
        for call in &calls {
            lines.push(render(SessionMsg::Call {
                at: text(&call["at"]),
                tool: text(&call["tool"]),
                effect: text(&call["effect"]),
                outcome: call["outcome"].as_str().map(sanitize_line),
                call: call["call"].as_str().map_or_else(
                    || "—".to_owned(),
                    |id| sanitize_line(&id.chars().take(8).collect::<String>()),
                ),
            }));
        }
    }
    lines
}

/// `andromeda session show ID [--calls N]`.
fn show(context: &Context, id: &str, calls: Option<u8>) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let calls = calls.map(|calls| calls.to_string());
    let path = with_query(&session_path(id), &[("calls", calls.as_deref())]);
    if output.json {
        let body = context.request_raw(&client, Method::Get, &path, None)?;
        return Output::raw(&body);
    }
    let answer = context.request(&client, Method::Get, &path, None)?;
    let mut text = show_lines(output, &answer["session"]).join("\n");
    text.push('\n');
    Output::raw(text.as_bytes())
}

/// `andromeda session close ID [--message TEXT]`.
fn close(context: &Context, id: &str, message: Option<&str>) -> Result<(), CliError> {
    let output = context.output;
    if message.is_some_and(|message| message.chars().count() > 200) {
        return Err(CliError {
            exit: exit::USAGE,
            code: None,
            message: output.render(&Msg::Session(SessionMsg::MessageTooLong)),
            causes: Vec::new(),
        });
    }
    let client = context.client();
    let body = message.map_or_else(|| json!({}), |message| json!({"message": message}));
    let path = format!("{}/close", session_path(id));
    if output.json {
        let answer = context.request_raw(&client, Method::Post, &path, Some(&body))?;
        return Output::raw(&answer);
    }
    let answer = context.request(&client, Method::Post, &path, Some(&body))?;
    output.line(&Msg::Session(SessionMsg::ClosedNow {
        id: sanitize_line(id),
        cascade: answer["cascade"].as_array().map_or(0, Vec::len),
        again: answer["audit_seq"].is_null(),
    }))
}
