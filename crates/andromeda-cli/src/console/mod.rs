//! `andromeda console` (T10 §4.7; T10-15, T10-16): the operator's terminal
//! view of andromedad: the frame (event loop, polling threads, top bar,
//! tabs), the pending screen with the call and change details (T10-15),
//! and tasks, audit, budget, generations, services and the emergency stop
//! ([`screens`], T10-16). `--viewer` is v0.3 (T10-16's note in T10 §8).
//!
//! It starts only for the operator (`GET /v2/whoami`), on a terminal
//! (stdin and stdout, not `TERM=dumb`), and never in the agent's working
//! environment: `ANDROMEDA_SESSION` set, or a process up the parent chain
//! running as the harness or tool account (Linux, `/proc/<pid>/status`).
//! The kernel checks a decision's surface as well (F04 §6.2).
//!
//! The main thread reads keys and draws; three threads poll ([`poll`]).
//! Drawing follows events (data, keys, a resize), and once a second for the
//! countdowns. Decisions go through the same checks as `approvals approve`
//! (the digest recomputed, a code typed, only after the whole item was on
//! screen); there is no batch approval (F04 §3.4).

mod app;
mod poll;
mod screens;
mod ui;

use std::io::IsTerminal as _;
use std::os::fd::AsFd as _;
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
    agent_ancestor_from(accounts, std::process::id(), |pid| {
        std::fs::read_to_string(format!("/proc/{pid}/status")).ok()
    })
}

/// [`agent_ancestor`] from `pid` up, reading each `/proc/<pid>/status`
/// through `status_of`. The real uid (the `Uid:` line's first field) is
/// what counts; a status that cannot be read ends the walk (the kernel's
/// check, F04 §6.2.2, is the gate; this one keeps people from approving in
/// the agent's own terminal).
pub(crate) fn agent_ancestor_from(
    accounts: &[(String, u32)],
    mut pid: u32,
    status_of: impl Fn(u32) -> Option<String>,
) -> Option<(u32, String)> {
    for _ in 0..64 {
        let status = status_of(pid)?;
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

/// The terminal's mode before the console took group and other write
/// away (`mesg n`), to give back.
static TTY_MODE: std::sync::Mutex<Option<rustix::fs::RawMode>> = std::sync::Mutex::new(None);

/// The terminal back as it was: raw mode off, the main screen, the cursor,
/// bracketed paste off, its write permission. Safe to call more than once
/// (the panic hook, a signal and the guard may all get here).
fn restore_terminal() {
    let _ = terminal::disable_raw_mode();
    let _ = crossterm::execute!(
        std::io::stdout(),
        event::DisableBracketedPaste,
        terminal::LeaveAlternateScreen,
        crossterm::cursor::Show
    );
    give_back_mode(std::io::stdin().as_fd());
}

/// [`restore_terminal`] whatever happens: on drop, and before a panic's
/// message is printed (so it lands on the main screen) or a SIGTERM,
/// SIGHUP or SIGINT ends the process (#348 review).
struct Restore;

impl Restore {
    fn install() -> Result<Self, CliError> {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal();
            previous(info);
        }));
        let mut signals = signal_hook::iterator::Signals::new([SIGINT, SIGTERM, SIGHUP])
            .map_err(|error| CliError::runtime(format!("cannot handle signals: {error}")))?;
        std::thread::Builder::new()
            .name("console-signals".to_owned())
            .spawn(move || {
                if let Some(signal) = signals.forever().next() {
                    restore_terminal();
                    std::process::exit(128 + signal);
                }
            })
            .map_err(|error| CliError::runtime(format!("cannot handle signals: {error}")))?;
        Ok(Self)
    }
}

impl Drop for Restore {
    fn drop(&mut self) {
        restore_terminal();
    }
}

/// Group and other write taken off the terminal open as `fd`; the mode
/// before, when it changed.
pub(crate) fn mesg_n_on(
    fd: std::os::fd::BorrowedFd<'_>,
) -> std::io::Result<Option<rustix::fs::RawMode>> {
    let mode = rustix::fs::fstat(fd)?.st_mode & 0o7777;
    if mode & 0o022 == 0 {
        return Ok(None);
    }
    rustix::fs::fchmod(fd, rustix::fs::Mode::from_raw_mode(mode & !0o022))?;
    Ok(Some(mode))
}

/// `mesg n` for the console's run (F04 §6.2.1) on the terminal open as
/// `fd`: nobody else may write to it (`write`, `wall`) and make it answer
/// into the input. The mode before is kept for [`give_back_mode`].
pub(crate) fn mesg_n_from(fd: std::os::fd::BorrowedFd<'_>) -> std::io::Result<()> {
    if let Some(mode) = mesg_n_on(fd)?
        && let Ok(mut saved) = TTY_MODE.lock()
    {
        *saved = Some(mode);
    }
    Ok(())
}

/// The mode [`mesg_n_from`] kept, given back to the terminal open as `fd`.
pub(crate) fn give_back_mode(fd: std::os::fd::BorrowedFd<'_>) {
    if let Some(mode) = TTY_MODE.lock().ok().and_then(|mut saved| saved.take()) {
        let _ = rustix::fs::fchmod(fd, rustix::fs::Mode::from_raw_mode(mode));
    }
}

/// What was typed ahead on the terminal open as `fd`, dropped
/// (`tcflush(TCIFLUSH)`).
pub(crate) fn flush_typed_ahead(fd: std::os::fd::BorrowedFd<'_>) -> std::io::Result<()> {
    rustix::termios::tcflush(fd, rustix::termios::QueueSelector::IFlush)?;
    Ok(())
}

/// What was typed ahead goes before a code prompt (F04 §6.2.1): the
/// terminal's queue and crossterm's.
fn drop_typed_ahead() {
    let _ = flush_typed_ahead(std::io::stdin().as_fd());
    while event::poll(Duration::ZERO).unwrap_or(false) {
        let _ = event::read();
    }
}

/// `andromeda console`.
pub(crate) fn run(context: &Context) -> Result<(), CliError> {
    let operator = preflight(context)?;
    let output = context.output;
    let io = |e: std::io::Error| CliError::runtime(format!("the terminal: {e}"));
    let restore = Restore::install()?;
    // After su, the terminal is another user's: say so, and go on (the
    // kernel's surface check, F04 §6.2.2, stays the gate).
    let mesg = mesg_n_from(std::io::stdin().as_fd()).err();
    terminal::enable_raw_mode().map_err(io)?;
    crossterm::execute!(
        std::io::stdout(),
        terminal::EnterAlternateScreen,
        event::EnableBracketedPaste
    )
    .map_err(io)?;
    let mut screen = Terminal::new(CrosstermBackend::new(std::io::stdout())).map_err(io)?;
    // No code, no approval: never a fixed one (#348 review).
    let codes = Box::new(|| crate::cmd::control::code().ok());
    let mut app = App::new(output, operator, codes);
    if let Some(error) = mesg {
        app.status = Some(ConsoleMsg::MesgFailed {
            error: sanitize_line(&error.to_string()),
        });
    }
    let (tx, rx) = mpsc::channel();
    poll::start(&context.socket, &tx, &app.watch);
    drop(tx);
    let client = context.client();
    loop {
        let now = Utc::now();
        screen
            .draw(|frame| ui::draw(frame, &mut app, now))
            .map_err(io)?;
        if event::poll(Duration::from_secs(1)).map_err(io)? {
            match event::read().map_err(io)? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    if run_keys(&client, output, &mut app, key) {
                        drop(screen);
                        drop(restore);
                        return Ok(());
                    }
                }
                Event::Paste(_) => app.on_paste(),
                _ => {}
            }
            if std::mem::take(&mut app.flush_input) {
                drop_typed_ahead();
            }
        }
        while let Ok(polled) = rx.try_recv() {
            app.on_polled(polled);
        }
    }
}

/// A key's commands, run; whether to quit.
fn run_keys(client: &Client, output: Output, app: &mut App, key: event::KeyEvent) -> bool {
    let mut outcomes = Vec::new();
    for command in app.on_key(key) {
        match command {
            Command::Quit => return true,
            Command::Open { id } => {
                match client.send(Method::Get, &approvals::item_path(&id), None) {
                    Ok(answer) => opened(client, output, app, answer["approval"].clone()),
                    Err(error) => app.failed(failure_text(output, client, &error)),
                }
            }
            Command::Refresh => refresh(client, app),
            Command::Fetch { what, path } => match client.send(Method::Get, &path, None) {
                Ok(answer) => app.fetched(&what, &answer),
                Err(error) => app.failed(screen_failure(output, client, &error)),
            },
            Command::Act {
                path,
                body,
                done,
                expect,
            } => {
                match client.send(Method::Post, &path, body.as_ref()) {
                    // A 200 that does not say it was done is no success.
                    Ok(answer) if screens::confirmed(&answer, expect.as_ref()) => {
                        app.status = Some(done);
                    }
                    Ok(_) => app.status = Some(ConsoleMsg::NotConfirmed),
                    Err(error) => app.failed(screen_failure(output, client, &error)),
                }
                // What the action changed shows at once.
                if let Ok(health) = client.send(Method::Get, "/v2/health", None) {
                    app.on_polled(app::Polled::Health(health));
                }
                refresh(client, app);
            }
            Command::Handled => handled(client, app),
            Command::Decide { id, body } => outcomes.push(decide(client, output, &id, &body)),
        }
    }
    if !outcomes.is_empty() {
        app.decided(outcomes);
        if app.handled.is_some() {
            handled(client, app);
        }
    }
    false
}

/// An item opened. A pending change is checked against andromedad's record
/// of it and a fresh preview, as `approvals approve` checks it, and shows
/// that preview; one that does not check out opens deniable only.
fn opened(client: &Client, output: Output, app: &mut App, item: Value) {
    let now = Utc::now();
    if item["digest_kind"] != "change" || item["state"] != "pending" {
        return app.opened(item, now);
    }
    let digest = item["digest"].as_str().unwrap_or_default().to_owned();
    match approvals::live_change(output, client, &item, &digest) {
        Ok(shown) => app.opened(shown, now),
        Err(refused) => app.opened_unverified(item, sanitize_line(&refused.message), now),
    }
}

/// `r`: the shown screen now.
fn refresh(client: &Client, app: &mut App) {
    if app.tab == 1 {
        app.on_polled(poll::pending_now(client));
    } else if let Some(polled) = poll::screen_now(client, app.tab, &app.watch) {
        app.on_polled(polled);
    }
}

/// A screen's failed request in one line, in the CLI's words.
fn screen_failure(output: Output, client: &Client, error: &ClientError) -> String {
    sanitize_line(&CliError::from_client(error, client, output).message)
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
