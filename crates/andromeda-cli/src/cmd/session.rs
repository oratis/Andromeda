//! `andromeda session list|show|close` (T10 §4.6.6, T10-13): the open
//! sessions, and one session of T03 §4.7 by its whole ID.
//!
//! - `list`: `GET /v2/sessions` (operator and host, T03 §10 item 4): the
//!   open sessions oldest first, one line each: ID, origin, mode, taint,
//!   parent, the envelope's generation, created and expires. Added for
//!   G-F2 (coordinator, 2026-12-14): every operator endpoint has a command.
//! - `show ID [--calls N]`: `GET /v2/sessions/{id}?calls=N`: state, who
//!   created it, origin, mode, times, client reference, lineage (parent,
//!   children, predecessor, successor: where taint comes from and goes),
//!   whether its envelope is current, taint sources (and how many were
//!   dropped past T03's cap), use against budget in all eight dimensions,
//!   the last calls (with risk and approval), and how it was closed.
//! - `close ID [--message TEXT]`: `POST /v2/sessions/{id}/close`; open
//!   descendants close with it (T03). Closing twice gives the first close:
//!   when, by whom and why.
//!
//! What the answer does not give is `?`: never 0, unlimited (`∞`, a
//! `null` budget) or clean (ADR 0007). Everything from andromedad is
//! sanitized for one line.

use clap::Subcommand;
use serde_json::{Value, json};

use super::Context;
use crate::client::Method;
use crate::client::http::{percent_encode, with_query};
use crate::failure::{CliError, exit};
use crate::messages::{Msg, SessionMsg};
use crate::output::{Output, sanitize_line, table};

/// `andromeda session …`
#[derive(Debug, Subcommand)]
pub(crate) enum SessionCommand {
    /// The open sessions, oldest first (operator).
    List,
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
        SessionCommand::List => list(context),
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

/// T03's budget dimensions, in the wire order (`andromeda_core::Budget`).
const DIMENSIONS: [&str; 8] = [
    "uses",
    "requests",
    "tokens_in",
    "tokens_out",
    "cost_usd_micros",
    "wall_seconds",
    "cpu_seconds",
    "egress_bytes",
];

fn number(value: Option<&Value>) -> String {
    value
        .and_then(Value::as_u64)
        .map_or_else(|| "?".to_owned(), |n| n.to_string())
}

/// `used/budget` for each dimension: a `null` budget is unlimited (`∞`), a
/// missing one or missing use is `?`.
fn usage_line(session: &Value) -> String {
    DIMENSIONS
        .iter()
        .map(|name| {
            let used = number(session["usage"].get(name));
            let budget = match session["budget"].get(name) {
                Some(Value::Null) => "∞".to_owned(),
                other => number(other),
            };
            format!("{name} {used}/{budget}")
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

/// A session reference: `Some("")` for `null` (none), `None` when missing.
fn reference(session: &Value, name: &str) -> Option<String> {
    match session.get(name) {
        None => None,
        Some(Value::Null) => Some(String::new()),
        Some(value) => Some(text(value)),
    }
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
    lines.push(render(SessionMsg::Lineage {
        parent: reference(session, "parent"),
        children: session["children"]
            .as_array()
            .map(|children| children.iter().map(text).collect::<Vec<_>>().join(", ")),
        predecessor: reference(session, "predecessor"),
        successor: reference(session, "successor"),
    }));
    lines.push(render(SessionMsg::Envelope {
        current: session["envelope_current"].as_bool(),
    }));
    let sources = session["taint"]["sources"].as_array().map(|sources| {
        sources
            .iter()
            .map(|source| {
                let kind = text(&source["kind"]);
                match source["reference"].as_str() {
                    Some(reference) => format!("{kind} {}", sanitize_line(reference)),
                    None => kind,
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    });
    lines.push(render(SessionMsg::Taint {
        sources,
        dropped: session["taint"]["dropped"].as_u64(),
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
                risk: call["risk"].as_str().map(sanitize_line),
                approval: call["approval"].as_str().map(sanitize_line),
            }));
        }
    }
    lines
}

/// A cell the answer must give: `?` when it does not (ADR 0007).
fn cell(value: &Value) -> String {
    value.as_str().map_or_else(|| "?".to_owned(), sanitize_line)
}

/// The origin's kind; a channel's with its name.
fn origin_cell(origin: &Value) -> String {
    match origin["origin"].as_str() {
        None => "?".to_owned(),
        Some("channel") => format!("channel:{}", cell(&origin["name"])),
        Some(kind) => sanitize_line(kind),
    }
}

/// One open session as a row of `list`.
fn list_row(output: Output, session: &Value) -> Vec<String> {
    vec![
        cell(&session["id"]),
        origin_cell(&session["origin"]),
        cell(&session["mode"]),
        output.render(&Msg::Session(SessionMsg::TaintCell {
            tainted: session["tainted"].as_bool(),
        })),
        match session.get("parent") {
            Some(Value::Null) => "—".to_owned(),
            Some(parent) => cell(parent),
            None => "?".to_owned(),
        },
        session["generation"]
            .as_u64()
            .map_or_else(|| "?".to_owned(), |n| n.to_string()),
        cell(&session["created_at"]),
        cell(&session["expires_at"]),
    ]
}

/// `andromeda session list`.
fn list(context: &Context) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    if output.json {
        let body = context.request_raw(&client, Method::Get, "/v2/sessions", None)?;
        return Output::raw(&body);
    }
    let answer = context.request(&client, Method::Get, "/v2/sessions", None)?;
    let Some(sessions) = answer["sessions"].as_array() else {
        return Err(CliError {
            exit: exit::RUNTIME,
            code: None,
            message: output.render(&Msg::Session(SessionMsg::NoSessionList)),
            causes: Vec::new(),
        });
    };
    if sessions.is_empty() {
        return output.line(&Msg::Session(SessionMsg::NoneOpen));
    }
    let header = output.render(&Msg::Session(SessionMsg::ListHeader));
    let mut rows = vec![header.split('\t').map(str::to_owned).collect::<Vec<_>>()];
    rows.extend(sessions.iter().map(|session| list_row(output, session)));
    let mut text = table(&rows).join("\n");
    text.push('\n');
    Output::raw(text.as_bytes())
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
    if !answer["session"].is_object() {
        return Err(CliError {
            exit: exit::RUNTIME,
            code: None,
            message: output.render(&Msg::Session(SessionMsg::NoSession)),
            causes: Vec::new(),
        });
    }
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
    // T03's `CloseAck`: `audit_seq` is `null` when the session was closed
    // already; missing, the answer does not say.
    let again = match answer.get("audit_seq") {
        None => None,
        Some(Value::Null) => Some(true),
        Some(_) => Some(false),
    };
    output.line(&Msg::Session(SessionMsg::ClosedNow {
        id: sanitize_line(id),
        cascade: answer["cascade"].as_array().map_or(0, Vec::len),
        again,
        at: answer["closed_at"].as_str().map(sanitize_line),
        by: answer["closed_by"].as_str().map(sanitize_line),
        reason: answer["reason"].as_str().map(sanitize_line),
    }))
}
