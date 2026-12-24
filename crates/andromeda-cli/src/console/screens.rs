//! The console's other screens (T10 §4.7; T10-16): tasks, audit, budget,
//! generations, services and the emergency stop. The visible-tab thread
//! feeds them ([`super::poll`]); their keys make commands the loop runs.
//! Every text from andromedad is sanitized where it is drawn.

use std::sync::atomic::Ordering;

use chrono::{DateTime, Utc};
use crossterm::event::{KeyCode, KeyEvent};
use serde_json::{Value, json};

use super::app::{App, Command};
use crate::client::http::percent_encode;
use crate::cmd::approvals;
use crate::messages::ConsoleMsg;
use crate::output::sanitize_line;

/// The tabs, by number (T10 §4.7).
pub(crate) const TASKS: usize = 2;
pub(crate) const AUDIT: usize = 3;
pub(crate) const BUDGET: usize = 4;
pub(crate) const GENERATIONS: usize = 5;
pub(crate) const SERVICES: usize = 6;
pub(crate) const STOP: usize = 7;

/// How many audit records the screen keeps (newest first).
pub(crate) const AUDIT_KEPT: usize = 1000;

/// One screen's latest answer.
#[derive(Debug, Default, Clone)]
pub(crate) struct Feed {
    pub(crate) answer: Option<Value>,
    /// Answered 404: this andromedad does not serve the route.
    pub(crate) not_served: bool,
    /// Answered with another error: its status and code.
    pub(crate) error: Option<(u16, String)>,
    pub(crate) selected: usize,
}

impl Feed {
    pub(crate) fn rows(&self, key: &str) -> Vec<Value> {
        self.answer
            .as_ref()
            .and_then(|answer| answer[key].as_array().cloned())
            .unwrap_or_default()
    }
}

/// The audit screen: the records seen, newest first; following or not.
#[derive(Debug, Clone)]
pub(crate) struct Audit {
    pub(crate) records: Vec<Value>,
    pub(crate) not_served: bool,
    pub(crate) error: Option<(u16, String)>,
    pub(crate) selected: usize,
    pub(crate) follow: bool,
    /// The kind filter andromedad applies (F06 §3.4: `kind=`, patterns
    /// like `call.*`), as typed.
    pub(crate) filter: Option<String>,
}

impl Default for Audit {
    fn default() -> Self {
        Self {
            records: Vec::new(),
            not_served: false,
            error: None,
            selected: 0,
            follow: true,
            filter: None,
        }
    }
}

impl Audit {
    /// An answer of `GET /v2/audit`: new records go on top, each `seq`
    /// once, at most [`AUDIT_KEPT`].
    pub(crate) fn add(&mut self, answer: &Value) {
        let mut fresh: Vec<Value> = answer["records"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|record| {
                record["seq"]
                    .as_u64()
                    .is_some_and(|seq| !self.records.iter().any(|r| r["seq"].as_u64() == Some(seq)))
            })
            .cloned()
            .collect();
        fresh.append(&mut self.records);
        fresh.sort_by_key(|record| std::cmp::Reverse(record["seq"].as_u64().unwrap_or(0)));
        fresh.truncate(AUDIT_KEPT);
        self.records = fresh;
        self.not_served = false;
        self.error = None;
    }

    /// The records shown: andromedad filtered them already.
    pub(crate) fn visible(&self) -> Vec<&Value> {
        self.records.iter().collect()
    }
}

/// The transition `c` asks for: running work goes to `cancelling`, work
/// not started yet straight to `cancelled` (the v1 lifecycle); `None`
/// when the state has no way to cancel.
pub(crate) fn cancel_to(state: &str) -> Option<&'static str> {
    match state {
        "running" | "verifying" => Some("cancelling"),
        "awaiting_approval" | "ready" => Some("cancelled"),
        _ => None,
    }
}

/// The body of `POST /v1/tasks/{id}/transition` for `c`.
pub(crate) fn cancel_body(to: &str, revision: u64) -> Value {
    json!({"to": to, "actor": "operator:console", "expected_revision": revision,
           "external_side_effect_confirmed": false})
}

/// `2h13m`, `45s`, `3d4h`.
pub(crate) fn uptime(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds}s"),
        60..3600 => format!("{}m", seconds / 60),
        3600..86_400 => format!("{}h{}m", seconds / 3600, seconds % 3600 / 60),
        _ => format!("{}d{}h", seconds / 86_400, seconds % 86_400 / 3600),
    }
}

/// Whole mebibytes, rounded.
pub(crate) fn mebibytes(bytes: u64) -> String {
    format!("{} MiB", bytes.saturating_add(1 << 19) >> 20)
}

/// `1.84M`, `96k`, `212`.
pub(crate) fn amount(n: u64) -> String {
    #[allow(clippy::cast_precision_loss, reason = "shown to three digits")]
    let f = n as f64;
    match n {
        0..1000 => n.to_string(),
        1000..1_000_000 => format!("{}k", trim(f / 1e3)),
        _ => format!("{}M", trim(f / 1e6)),
    }
}

fn trim(value: f64) -> String {
    let text = format!("{value:.2}");
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

/// `used/limit ██░░░░░░` (eight cells), or `used` alone without a limit.
pub(crate) fn gauge(used: u64, limit: Option<u64>) -> String {
    match limit {
        Some(limit) if limit > 0 => {
            let filled = usize::try_from((used.min(limit) * 8).div_ceil(limit)).unwrap_or(8);
            format!(
                "{}/{} {}{}",
                amount(used),
                amount(limit),
                "█".repeat(filled),
                "░".repeat(8 - filled)
            )
        }
        _ => amount(used),
    }
}

/// `$3.12/$20.00` against a cost limit, else `$3.12`; `—` without a cost.
pub(crate) fn cost(used: Option<u64>, limit: Option<u64>) -> String {
    match (used, limit) {
        (Some(used), Some(limit)) => format!("{}/{}", dollars(Some(used)), dollars(Some(limit))),
        (used, _) => dollars(used),
    }
}

/// `$3.12`, or `—` when there is no price table.
pub(crate) fn dollars(micros: Option<u64>) -> String {
    micros.map_or_else(
        || "—".to_owned(),
        |m| format!("${}.{:02}", m / 1_000_000, m % 1_000_000 / 10_000),
    )
}

/// `HH:MMZ` of an RFC 3339 time, `-` otherwise.
pub(crate) fn clock(value: &Value) -> String {
    value
        .as_str()
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map_or_else(
            || "-".to_owned(),
            |t| t.with_timezone(&Utc).format("%H:%MZ").to_string(),
        )
}

/// `MM-DD HH:MM` of an RFC 3339 time, `-` otherwise.
pub(crate) fn day_clock(value: &Value) -> String {
    value
        .as_str()
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map_or_else(
            || "-".to_owned(),
            |t| t.with_timezone(&Utc).format("%m-%d %H:%M").to_string(),
        )
}

/// What a fetch for a screen's detail was for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Fetch {
    /// `GET /v1/tasks/{id}?events=50`.
    Task,
    /// `GET /v2/generations/{n}`.
    Generation,
    /// `GET /v2/generations/{current}/diff/{n}`.
    Diff,
}

/// A question a screen is asking at the bottom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TabPrompt {
    /// `c` on a task: Enter sends the transition.
    Cancel {
        id: String,
        to: &'static str,
        revision: u64,
    },
    /// `R` on a generation: type the code.
    Rollback {
        generation: u64,
        code: String,
        typed: String,
    },
    /// `p`: Enter pins or unpins.
    Pin { generation: u64, pin: bool },
    /// `m`: Enter marks it good.
    MarkGood { generation: u64 },
    /// `R` on a service: type the code.
    Restart {
        service: String,
        code: String,
        typed: String,
    },
    /// `S` once: `S` again stops.
    Stop,
    /// `U`: type the code.
    Resume { code: String, typed: String },
    /// `/` on the audit screen.
    AuditFilter { typed: String },
}

/// A scrollable text over a screen: a task's events, a generation, a
/// diff, an audit record. Wrapped like a detail, so nothing is cut off.
#[derive(Debug, Clone, Default)]
pub(crate) struct Overlay {
    pub(crate) lines: Vec<String>,
    /// `lines` wrapped to the body's width.
    pub(crate) rows: Vec<String>,
    pub(crate) top: usize,
    pub(crate) height: usize,
}

impl Overlay {
    pub(crate) fn new(lines: Vec<String>) -> Self {
        Self {
            rows: lines.clone(),
            lines,
            top: 0,
            height: 1,
        }
    }

    pub(crate) fn fit(&mut self, height: usize, width: usize) {
        self.height = height.max(1);
        self.rows = self
            .lines
            .iter()
            .flat_map(|line| super::app::wrap(line, width.max(8)))
            .collect();
        self.top = self.top.min(self.rows.len().saturating_sub(self.height));
    }

    pub(crate) fn scroll(&mut self, by: isize) {
        self.top = self
            .top
            .saturating_add_signed(by)
            .min(self.rows.len().saturating_sub(self.height));
    }
}

/// A JSON value as lines to read, every line sanitized.
pub(crate) fn json_lines(value: &Value) -> Vec<String> {
    serde_json::to_string_pretty(value)
        .unwrap_or_default()
        .lines()
        .map(crate::output::sanitize_line)
        .collect()
}

/// What the visible-tab thread reads: the tab shown, and whether the
/// audit screen follows new records (T10 §4.7's refresh model).
#[derive(Debug)]
pub(crate) struct Watch {
    pub(crate) tab: std::sync::atomic::AtomicUsize,
    pub(crate) follow: std::sync::atomic::AtomicBool,
    /// The audit screen's kind filter, sent to andromedad (F06 §3.4), and
    /// how many times it changed: the thread starts over on a change.
    pub(crate) kind: std::sync::Mutex<Option<String>>,
    pub(crate) kind_changes: std::sync::atomic::AtomicU64,
}

impl Default for Watch {
    fn default() -> Self {
        Self {
            tab: std::sync::atomic::AtomicUsize::new(1),
            follow: std::sync::atomic::AtomicBool::new(true),
            kind: std::sync::Mutex::new(None),
            kind_changes: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

impl Watch {
    /// The audit kind filter as it is now.
    pub(crate) fn kind(&self) -> Option<String> {
        self.kind.lock().ok().and_then(|kind| kind.clone())
    }
}

/// The route a screen reads, for its not-served line and its poll; the
/// audit's depends on where following is.
pub(crate) fn route(tab: usize, after: Option<u64>, kind: Option<&str>) -> Option<String> {
    Some(match tab {
        TASKS => "/v1/tasks".to_owned(),
        AUDIT => {
            // `call.*,approval.*`: one `kind=` each (F06 §3.4).
            let kind = kind
                .into_iter()
                .flat_map(|kind| kind.split(','))
                .map(str::trim)
                .filter(|kind| !kind.is_empty())
                .map(|kind| format!("&kind={}", percent_encode(kind)))
                .collect::<Vec<_>>()
                .concat();
            after.map_or_else(
                || format!("/v2/audit?limit=100{kind}"),
                |seq| format!("/v2/audit?after_seq={seq}&limit=100&wait_seconds=25{kind}"),
            )
        }
        BUDGET => "/v2/usage".to_owned(),
        GENERATIONS => "/v2/generations?limit=50".to_owned(),
        SERVICES => "/v2/services".to_owned(),
        _ => return None,
    })
}

impl App {
    /// Shows `tab`; the visible-tab thread follows it. A tab with no route
    /// of its own (1, 7) has no screen request to fail.
    pub(crate) fn set_tab(&mut self, tab: usize) {
        self.tab = tab;
        self.overlay = None;
        self.tab_prompt = None;
        self.watch.tab.store(tab, Ordering::Relaxed);
        if route(tab, None, None).is_none() {
            self.lost.screen = false;
        }
    }

    /// [`App::set_tab`], and the new screen asked for at once rather than
    /// after the thread's wait (an audit long poll can take 25 s).
    pub(crate) fn switch(&mut self, tab: usize) -> Vec<Command> {
        self.set_tab(tab);
        if route(tab, None, None).is_some() {
            vec![Command::Refresh]
        } else {
            Vec::new()
        }
    }

    /// A screen's answer from the visible-tab thread or a refresh; an
    /// audit page asked with an older filter is dropped.
    pub(crate) fn on_screen(&mut self, tab: usize, answer: Value, changes: u64) {
        self.lost.screen = false;
        let feed = match tab {
            AUDIT => {
                if changes != self.watch.kind_changes.load(Ordering::Relaxed) {
                    return;
                }
                self.audit.add(&answer);
                self.audit.selected = self
                    .audit
                    .selected
                    .min(self.audit.visible().len().saturating_sub(1));
                return;
            }
            TASKS => &mut self.tasks,
            BUDGET => &mut self.budget,
            GENERATIONS => &mut self.generations,
            SERVICES => &mut self.services,
            _ => return,
        };
        feed.not_served = false;
        feed.error = None;
        feed.answer = Some(answer);
        let count = self.count(tab);
        if let Some(feed) = self.feed_mut(tab) {
            feed.selected = feed.selected.min(count.saturating_sub(1));
        }
    }

    /// A screen's route answered with an error: shown on the screen; the
    /// connection is fine.
    pub(crate) fn on_screen_error(&mut self, tab: usize, status: u16, code: &str) {
        self.lost.screen = false;
        let error = Some((status, sanitize_line(code)));
        if tab == AUDIT {
            self.audit.error = error;
        } else if let Some(feed) = self.feed_mut(tab) {
            feed.error = error;
        }
    }

    pub(crate) fn screen_not_served(&mut self, tab: usize) {
        self.lost.screen = false;
        if tab == AUDIT {
            self.audit.not_served = true;
            self.audit.error = None;
        } else if let Some(feed) = self.feed_mut(tab) {
            feed.not_served = true;
            feed.error = None;
            feed.answer = None;
        }
    }

    fn feed_mut(&mut self, tab: usize) -> Option<&mut Feed> {
        match tab {
            TASKS => Some(&mut self.tasks),
            BUDGET => Some(&mut self.budget),
            GENERATIONS => Some(&mut self.generations),
            SERVICES => Some(&mut self.services),
            _ => None,
        }
    }

    /// How many rows the screen `tab` lists.
    pub(crate) fn count(&self, tab: usize) -> usize {
        match tab {
            TASKS => self.tasks.rows("tasks").len(),
            AUDIT => self.audit.visible().len(),
            GENERATIONS => self.generations.rows("generations").len(),
            SERVICES => self.services.rows("services").len(),
            _ => 0,
        }
    }

    fn selected(&self) -> usize {
        match self.tab {
            AUDIT => self.audit.selected,
            tab => match tab {
                TASKS => self.tasks.selected,
                GENERATIONS => self.generations.selected,
                SERVICES => self.services.selected,
                _ => 0,
            },
        }
    }

    fn select(&mut self, to: usize) {
        let to = to.min(self.count(self.tab).saturating_sub(1));
        if self.tab == AUDIT {
            self.audit.selected = to;
        } else if let Some(feed) = self.feed_mut(self.tab) {
            feed.selected = to;
        }
    }

    /// What a fetch asked for, to read over the screen.
    pub(crate) fn fetched(&mut self, what: &Fetch, answer: &Value) {
        let lines = match what {
            Fetch::Task | Fetch::Generation => json_lines(answer),
            Fetch::Diff => {
                let mut lines = Vec::new();
                if !answer["factory"].is_null() {
                    lines.extend(json_lines(&answer["factory"]));
                }
                for file in answer["files"].as_array().into_iter().flatten() {
                    lines.extend(approvals::file_lines(self.output, file));
                }
                if lines.is_empty() {
                    lines.push(self.render(ConsoleMsg::DiffNone));
                }
                lines
            }
        };
        self.status = None;
        self.overlay = Some(Overlay::new(lines));
    }

    /// A key on screens 2–7.
    pub(crate) fn screen_key(&mut self, key: KeyEvent) -> Vec<Command> {
        if let Some(prompt) = self.tab_prompt.take() {
            return self.tab_prompt_key(prompt, key);
        }
        if let Some(overlay) = &mut self.overlay {
            let page = isize::try_from(overlay.height).unwrap_or(1);
            match key.code {
                KeyCode::Esc => self.overlay = None,
                KeyCode::Char('q') => return vec![Command::Quit],
                KeyCode::Char('j') | KeyCode::Down => overlay.scroll(1),
                KeyCode::Char('k') | KeyCode::Up => overlay.scroll(-1),
                KeyCode::PageDown | KeyCode::Char(' ') => overlay.scroll(page),
                KeyCode::PageUp => overlay.scroll(-page),
                KeyCode::Char('g') | KeyCode::Home => overlay.top = 0,
                KeyCode::Char('G') | KeyCode::End => overlay.scroll(isize::MAX / 2),
                _ => {}
            }
            return Vec::new();
        }
        let at = self.selected();
        match key.code {
            KeyCode::Char('q') => return vec![Command::Quit],
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char(c @ '1'..='7') => {
                return self.switch(c.to_digit(10).map_or(1, |d| d as usize));
            }
            KeyCode::Tab => return self.switch(self.tab % 7 + 1),
            KeyCode::BackTab => return self.switch((self.tab + 5) % 7 + 1),
            KeyCode::Char('r') => return vec![Command::Refresh],
            KeyCode::Char('j') | KeyCode::Down => self.select(at + 1),
            KeyCode::Char('k') | KeyCode::Up => self.select(at.saturating_sub(1)),
            KeyCode::PageDown => self.select(at + 10),
            KeyCode::PageUp => self.select(at.saturating_sub(10)),
            KeyCode::Char('g') | KeyCode::Home => self.select(0),
            KeyCode::Char('G') | KeyCode::End => self.select(usize::MAX),
            _ => return self.screen_action(key, at),
        }
        Vec::new()
    }

    /// The keys that act on the screen's selected row.
    fn screen_action(&mut self, key: KeyEvent, at: usize) -> Vec<Command> {
        self.status = None;
        match (self.tab, key.code) {
            (TASKS, code) => self.task_key(code, at),
            (AUDIT, KeyCode::Enter) => {
                if let Some(record) = self.audit.visible().get(at) {
                    self.overlay = Some(Overlay::new(json_lines(record)));
                }
                Vec::new()
            }
            (AUDIT, KeyCode::Char('f')) => {
                self.audit.follow = !self.audit.follow;
                self.watch
                    .follow
                    .store(self.audit.follow, Ordering::Relaxed);
                Vec::new()
            }
            (AUDIT, KeyCode::Char('/')) => {
                self.tab_prompt = Some(TabPrompt::AuditFilter {
                    typed: self.audit.filter.clone().unwrap_or_default(),
                });
                Vec::new()
            }
            (GENERATIONS, code) => self.generation_key(code, at),
            (SERVICES, KeyCode::Char('R')) => {
                if let Some(name) = self
                    .services
                    .rows("services")
                    .get(at)
                    .and_then(|s| s["name"].as_str())
                {
                    // `.` and `..` would pass percent-encoding as path steps.
                    if name.is_empty() || name.chars().all(|c| c == '.') {
                        self.status = Some(ConsoleMsg::Refused {
                            reason: self.output.render(&crate::messages::Msg::Ops(
                                crate::messages::OpsMsg::BadService,
                            )),
                        });
                        return Vec::new();
                    }
                    let service = name.to_owned();
                    self.code_prompt(|code| TabPrompt::Restart {
                        service,
                        code,
                        typed: String::new(),
                    });
                }
                Vec::new()
            }
            (SERVICES, KeyCode::Char('l')) => {
                self.status = Some(ConsoleMsg::LogsLater);
                Vec::new()
            }
            (STOP, KeyCode::Char('S')) => {
                match self.stop_state() {
                    Some(true) => self.status = Some(ConsoleMsg::AlreadyStopped),
                    Some(false) => self.tab_prompt = Some(TabPrompt::Stop),
                    None => self.status = Some(ConsoleMsg::StopUnknown),
                }
                Vec::new()
            }
            (STOP, KeyCode::Char('U')) => {
                match self.stop_state() {
                    Some(true) => self.code_prompt(|code| TabPrompt::Resume {
                        code,
                        typed: String::new(),
                    }),
                    // What an earlier resume left; it lifts no stop, so
                    // there is nothing to confirm.
                    Some(false) => {
                        return vec![Command::Act {
                            path: "/v2/resume".to_owned(),
                            body: Some(json!({"unfinished_only": true})),
                            done: ConsoleMsg::NotStopped,
                            expect: Some(("/stopped", Value::Bool(false))),
                        }];
                    }
                    None => self.status = Some(ConsoleMsg::StopUnknown),
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn task_key(&mut self, code: KeyCode, at: usize) -> Vec<Command> {
        let rows = self.tasks.rows("tasks");
        let Some(task) = rows.get(at) else {
            return Vec::new();
        };
        let Some(id) = task["task_id"].as_str() else {
            return Vec::new();
        };
        match code {
            KeyCode::Enter => vec![Command::Fetch {
                what: Fetch::Task,
                path: format!("/v1/tasks/{}?events=50", percent_encode(id)),
            }],
            KeyCode::Char('c') => {
                let state = task["state"].as_str().unwrap_or("?");
                match (cancel_to(state), task["revision"].as_u64()) {
                    (Some(to), Some(revision)) => {
                        self.tab_prompt = Some(TabPrompt::Cancel {
                            id: id.to_owned(),
                            to,
                            revision,
                        });
                    }
                    _ => {
                        self.status = Some(ConsoleMsg::CannotCancel {
                            state: sanitize_line(state),
                        });
                    }
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn generation_key(&mut self, code: KeyCode, at: usize) -> Vec<Command> {
        let answer = self.generations.answer.clone().unwrap_or(Value::Null);
        let Some(n) = self
            .generations
            .rows("generations")
            .get(at)
            .and_then(|g| g["generation"].as_u64())
        else {
            return Vec::new();
        };
        match code {
            KeyCode::Enter => {
                return vec![Command::Fetch {
                    what: Fetch::Generation,
                    path: format!("/v2/generations/{n}"),
                }];
            }
            KeyCode::Char('=') => {
                if let Some(current) = answer["current"].as_u64() {
                    return vec![Command::Fetch {
                        what: Fetch::Diff,
                        path: format!("/v2/generations/{current}/diff/{n}"),
                    }];
                }
            }
            KeyCode::Char('R') => {
                self.code_prompt(|code| TabPrompt::Rollback {
                    generation: n,
                    code,
                    typed: String::new(),
                });
            }
            KeyCode::Char('p') => {
                let pinned = answer["pinned"]
                    .as_array()
                    .is_some_and(|p| p.iter().any(|v| v.as_u64() == Some(n)));
                self.tab_prompt = Some(TabPrompt::Pin {
                    generation: n,
                    pin: !pinned,
                });
            }
            KeyCode::Char('m') => self.tab_prompt = Some(TabPrompt::MarkGood { generation: n }),
            _ => {}
        }
        Vec::new()
    }

    fn tab_prompt_key(&mut self, prompt: TabPrompt, key: KeyEvent) -> Vec<Command> {
        use TabPrompt as P;
        match prompt {
            P::Stop => {
                if key.code == KeyCode::Char('S') {
                    return vec![act_checked(
                        "/v2/stop-all",
                        ConsoleMsg::StoppedNow,
                        "/stopped",
                        Value::Bool(true),
                    )];
                }
            }
            P::AuditFilter { typed } => return self.filter_key(typed, key.code),
            P::Rollback { .. } | P::Restart { .. } | P::Resume { .. } => {
                return self.typed_code_key(prompt, key.code);
            }
            P::Cancel { .. } | P::Pin { .. } | P::MarkGood { .. } => {
                return self.confirm_key(prompt, key.code);
            }
        }
        Vec::new()
    }

    /// `/` on the audit screen: typing; Enter sends the filter to
    /// andromedad (`kind=`), Esc clears it; either way the screen starts
    /// over from the newest records.
    fn filter_key(&mut self, mut typed: String, code: KeyCode) -> Vec<Command> {
        let filter = match code {
            KeyCode::Esc => None,
            KeyCode::Enter => Some(typed).filter(|t| !t.is_empty()),
            code => {
                edit(&mut typed, code, 64);
                self.tab_prompt = Some(TabPrompt::AuditFilter { typed });
                return Vec::new();
            }
        };
        if let Ok(mut kind) = self.watch.kind.lock() {
            kind.clone_from(&filter);
        }
        self.watch.kind_changes.fetch_add(1, Ordering::Relaxed);
        self.audit.filter = filter;
        self.audit.records.clear();
        self.audit.selected = 0;
        vec![Command::Refresh]
    }

    /// A prompt Enter confirms and Esc cancels.
    fn confirm_key(&mut self, prompt: TabPrompt, code: KeyCode) -> Vec<Command> {
        use TabPrompt as P;
        match (prompt, code) {
            (_, KeyCode::Esc) => {}
            (P::Cancel { id, to, revision }, KeyCode::Enter) => {
                return vec![act(
                    &format!("/v1/tasks/{}/transition", percent_encode(&id)),
                    Some(cancel_body(to, revision)),
                    ConsoleMsg::TaskMoved {
                        id: approvals::short(&json!(id)),
                        to: to.to_owned(),
                    },
                )];
            }
            (P::Pin { generation, pin }, KeyCode::Enter) => {
                let verb = if pin { "pin" } else { "unpin" };
                return vec![act(
                    &format!("/v2/generations/{generation}/{verb}"),
                    None,
                    ConsoleMsg::PinDone { generation, pin },
                )];
            }
            (P::MarkGood { generation }, KeyCode::Enter) => {
                return vec![act(
                    &format!("/v2/generations/{generation}/mark-good"),
                    None,
                    ConsoleMsg::MarkedGood { generation },
                )];
            }
            (prompt, _) => self.tab_prompt = Some(prompt),
        }
        Vec::new()
    }

    /// A prompt whose code is typed: Enter sends when it matches.
    fn typed_code_key(&mut self, prompt: TabPrompt, code: KeyCode) -> Vec<Command> {
        use TabPrompt as P;
        let (expected, typed) = match &prompt {
            P::Rollback { code, typed, .. }
            | P::Restart { code, typed, .. }
            | P::Resume { code, typed } => (code.clone(), typed.clone()),
            _ => return Vec::new(),
        };
        match code {
            KeyCode::Esc => Vec::new(),
            KeyCode::Enter if !typed.eq_ignore_ascii_case(&expected) => {
                self.wrong_code();
                Vec::new()
            }
            KeyCode::Enter => vec![match prompt {
                P::Rollback { generation, .. } => act(
                    "/v2/generations/rollback",
                    Some(json!({"to": generation})),
                    ConsoleMsg::RolledBack { generation },
                ),
                P::Restart { service, .. } => act(
                    &format!("/v2/services/{}/restart", percent_encode(&service)),
                    None,
                    ConsoleMsg::Restarting {
                        service: sanitize_line(&service),
                    },
                ),
                _ => act_checked(
                    "/v2/resume",
                    ConsoleMsg::ResumedNow,
                    "/stopped",
                    Value::Bool(false),
                ),
            }],
            pressed => {
                let mut prompt = prompt;
                if let P::Rollback { typed, .. }
                | P::Restart { typed, .. }
                | P::Resume { typed, .. } = &mut prompt
                {
                    edit(typed, pressed, 8);
                }
                self.tab_prompt = Some(prompt);
                Vec::new()
            }
        }
    }

    /// A prompt that asks for a fresh code: none made, no prompt (fail
    /// closed); what was typed ahead is dropped first (F04 §6.2.1).
    fn code_prompt(&mut self, prompt: impl FnOnce(String) -> TabPrompt) {
        match self.code() {
            Some(code) => {
                self.flush_input = true;
                self.tab_prompt = Some(prompt(code));
            }
            None => self.status = Some(ConsoleMsg::NoCode),
        }
    }

    fn wrong_code(&mut self) {
        self.status = Some(ConsoleMsg::Refused {
            reason: self.output.render(&crate::messages::Msg::Approvals(
                crate::messages::ApprovalsMsg::Cancelled,
            )),
        });
    }
}

/// A POST for a screen's action.
fn act(path: &str, body: Option<Value>, done: ConsoleMsg) -> Command {
    Command::Act {
        path: path.to_owned(),
        body,
        done,
        expect: None,
    }
}

/// A POST whose answer must say it was done: `pointer` holds `value`
/// (the stop's and the resume's `stopped`; #352 review).
fn act_checked(path: &str, done: ConsoleMsg, pointer: &'static str, value: Value) -> Command {
    Command::Act {
        path: path.to_owned(),
        body: None,
        done,
        expect: Some((pointer, value)),
    }
}

/// Whether an action's answer says what `expect` asks.
pub(crate) fn confirmed(answer: &Value, expect: Option<&(&'static str, Value)>) -> bool {
    expect.is_none_or(|(pointer, value)| answer.pointer(pointer) == Some(value))
}

/// A typed prompt's text: Backspace, or a character up to `most`.
fn edit(typed: &mut String, code: KeyCode, most: usize) {
    match code {
        KeyCode::Backspace => {
            typed.pop();
        }
        KeyCode::Char(c) if typed.chars().count() < most => typed.push(c),
        _ => {}
    }
}
