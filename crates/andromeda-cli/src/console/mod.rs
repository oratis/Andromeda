//! `andromeda console` (T10 §4.7; T10-15): the operator's terminal view of
//! andromedad. This part has the frame (event loop, polling threads, top
//! bar, tabs) and the pending screen with the call and change details; the
//! other screens and `--viewer` come with T10-16.
//!
//! It starts only for the operator (`GET /v2/whoami`), on a terminal
//! (stdin and stdout, not `TERM=dumb`), and never in the agent's working
//! environment: `ANDROMEDA_SESSION` set, or a process up the parent chain
//! running as the harness or tool account (Linux, `/proc/<pid>/status`).
//! The kernel checks a decision's surface as well (F04 §6.2).
//!
//! The main thread reads keys and draws; two threads poll ([`poll`]).
//! Drawing follows events (data, keys, a resize), and once a second for the
//! countdowns. Decisions go through the same checks as `approvals approve`
//! (the digest recomputed, a code typed, only after the whole item was on
//! screen); there is no batch approval (F04 §3.4).

mod app;
mod poll;
mod ui;

use std::io::IsTerminal as _;
use std::sync::mpsc;
use std::time::Duration;

use chrono::Utc;
use crossterm::event::{self, Event, KeyEventKind};
use crossterm::terminal;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use serde_json::Value;

use crate::client::{Client, ClientError, Method};
use crate::cmd::{Context, approvals};
use crate::failure::{CliError, exit};
use crate::messages::{ConsoleMsg, Msg};
use crate::output::{Output, sanitize_line};
use app::{App, Command};

fn refused(output: Output, exit: u8, message: ConsoleMsg) -> CliError {
    CliError {
        exit,
        code: None,
        message: output.render(&Msg::Console(message)),
        causes: Vec::new(),
    }
}

/// The accounts whose processes are the agent's working environment: the
/// deployment configuration's `[accounts] harness` and `tool` (`lisa` and
/// `agent` by default), with their uids from `/etc/passwd`.
fn agent_accounts() -> Vec<(String, u32)> {
    let config = std::env::var_os("ANDROMEDA_CONFIG").map(std::path::PathBuf::from);
    let table: toml::Table = config
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|text| toml::from_str(&text).ok())
        .unwrap_or_default();
    let name = |key: &str, default: &str| {
        table
            .get("accounts")
            .and_then(|a| a.get(key))
            .and_then(toml::Value::as_str)
            .unwrap_or(default)
            .to_owned()
    };
    let wanted = [name("harness", "lisa"), name("tool", "agent")];
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    passwd
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            let account = (*fields.first()?).to_owned();
            wanted
                .contains(&account)
                .then(|| Some((account, fields.get(2)?.parse().ok()?)))?
        })
        .collect()
}

/// A process up the parent chain running as one of `accounts`: its pid
/// and account. Linux only; at most 64 steps.
fn agent_ancestor(accounts: &[(String, u32)]) -> Option<(u32, String)> {
    let mut pid = std::process::id();
    for _ in 0..64 {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let field = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|v| v.parse::<u32>().ok())
        };
        let uid = field("Uid:")?;
        if let Some((name, _)) = accounts.iter().find(|(_, u)| *u == uid) {
            return Some((pid, name.clone()));
        }
        let parent = field("PPid:")?;
        if parent <= 1 {
            return None;
        }
        pid = parent;
    }
    None
}

/// The checks before the terminal is touched (T10 §4.7 运行条件).
fn preflight(context: &Context) -> Result<String, CliError> {
    let output = context.output;
    if std::env::var_os("ANDROMEDA_SESSION").is_some() {
        return Err(refused(
            output,
            exit::PRINCIPAL,
            ConsoleMsg::AgentEnvironment {
                evidence: "ANDROMEDA_SESSION is set".to_owned(),
            },
        ));
    }
    if let Some((pid, account)) = agent_ancestor(&agent_accounts()) {
        return Err(refused(
            output,
            exit::PRINCIPAL,
            ConsoleMsg::AgentEnvironment {
                evidence: format!("process {pid} runs as {}", sanitize_line(&account)),
            },
        ));
    }
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(refused(output, exit::USAGE, ConsoleMsg::NotTerminal));
    }
    if std::env::var("TERM").is_ok_and(|term| term == "dumb") {
        return Err(refused(output, exit::USAGE, ConsoleMsg::DumbTerminal));
    }
    let client = context.client();
    let whoami = context.request(&client, Method::Get, "/v2/whoami", None)?;
    let principal = whoami["principal"].as_str().unwrap_or("unknown");
    if principal != "operator" {
        return Err(refused(
            output,
            exit::PRINCIPAL,
            ConsoleMsg::NotOperator {
                principal: sanitize_line(principal),
            },
        ));
    }
    Ok(whoami["user"]
        .as_str()
        .or_else(|| whoami["name"].as_str())
        .map_or_else(
            || {
                whoami["uid"]
                    .as_u64()
                    .map_or_else(|| "?".to_owned(), |u| format!("uid {u}"))
            },
            sanitize_line,
        ))
}

/// The terminal back as it was, whatever happens (a panic included).
struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
        let _ = crossterm::execute!(
            std::io::stdout(),
            terminal::LeaveAlternateScreen,
            crossterm::cursor::Show
        );
    }
}

/// `andromeda console`.
pub(crate) fn run(context: &Context) -> Result<(), CliError> {
    let operator = preflight(context)?;
    let output = context.output;
    let io = |e: std::io::Error| CliError::runtime(format!("the terminal: {e}"));
    terminal::enable_raw_mode().map_err(io)?;
    let restore = Restore;
    crossterm::execute!(std::io::stdout(), terminal::EnterAlternateScreen).map_err(io)?;
    let mut screen = Terminal::new(CrosstermBackend::new(std::io::stdout())).map_err(io)?;
    let codes = Box::new(|| crate::cmd::control::code().unwrap_or_else(|_| "ZZZZ".to_owned()));
    let mut app = App::new(output, operator, codes);
    let (tx, rx) = mpsc::channel();
    poll::start(&context.socket, &tx);
    drop(tx);
    let client = context.client();
    loop {
        let now = Utc::now();
        screen
            .draw(|frame| ui::draw(frame, &mut app, now))
            .map_err(io)?;
        if event::poll(Duration::from_secs(1)).map_err(io)?
            && let Event::Key(key) = event::read().map_err(io)?
            && key.kind == KeyEventKind::Press
        {
            let mut outcomes = Vec::new();
            for command in app.on_key(key) {
                match command {
                    Command::Quit => {
                        drop(screen);
                        drop(restore);
                        return Ok(());
                    }
                    Command::Open { id } => {
                        match client.send(Method::Get, &approvals::item_path(&id), None) {
                            Ok(answer) => app.opened(answer["approval"].clone(), Utc::now()),
                            Err(error) => app.failed(failure_text(output, &client, &error)),
                        }
                    }
                    Command::Refresh => app.on_polled(poll::pending_now(&client)),
                    Command::Handled => handled(&client, &mut app),
                    Command::Decide { id, body } => {
                        outcomes.push(decide(&client, output, &id, &body));
                    }
                }
            }
            if !outcomes.is_empty() {
                app.decided(outcomes);
                if app.handled.is_some() {
                    handled(&client, &mut app);
                }
            }
        }
        while let Ok(polled) = rx.try_recv() {
            app.on_polled(polled);
        }
    }
}

/// The handled section's items (`h`).
fn handled(client: &Client, app: &mut App) {
    if let Ok(answer) = client.send(Method::Get, "/v2/approvals?state=all&limit=20", None) {
        app.on_handled(&answer);
    }
}

/// A failed request in one line.
fn failure_text(output: Output, client: &Client, error: &ClientError) -> String {
    sanitize_line(&approvals::decision_failed(output, client, error).message)
}

/// Sends a decision; what to show for it.
fn decide(client: &Client, output: Output, id: &str, body: &Value) -> ConsoleMsg {
    let path = format!("{}/decide", approvals::item_path(id));
    match client.send(Method::Post, &path, Some(body)) {
        Ok(answer) => {
            let item = &answer["approval"];
            let seq = item["audit"]["decided_seq"].as_u64();
            if body["decision"] == "approve" {
                ConsoleMsg::Approved {
                    scope: sanitize_line(item["scope"].as_str().unwrap_or("once")),
                    seq,
                }
            } else {
                ConsoleMsg::Denied { seq }
            }
        }
        Err(error) => ConsoleMsg::Refused {
            reason: failure_text(output, client, &error),
        },
    }
}

#[cfg(test)]
mod tests;
