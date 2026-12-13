//! The console's state and what each key does (T10 §4.7), apart from the
//! terminal: the tests drive it with keys and answers alone.

use std::collections::BTreeSet;
use std::sync::Arc;

use andromeda_core::encoding::{canonical_json, hex};
use chrono::{DateTime, Utc};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::screens::{Audit, Feed, Fetch, Overlay, TabPrompt, Watch};
use crate::cmd::approvals;
use crate::failure::CliError;
use crate::messages::{ApprovalsMsg, ConsoleMsg, ConsoleState, Msg};
use crate::output::{Output, sanitize_line};

/// What a polling thread, or a request the loop made, reports.
#[derive(Debug, Clone)]
pub(crate) enum Polled {
    /// `GET /v2/health`'s answer.
    Health(Value),
    /// `GET /v2/approvals?state=pending`'s answer.
    Pending(Value),
    /// `/v2/approvals` answered 404: this andromedad does not serve it.
    NotServed,
    /// The health request failed to reach andromedad; the thread backs off.
    Lost,
    /// The pending list's request failed; only its own answer clears this,
    /// so a good health answer does not make the top bar flicker.
    PendingLost,
    /// The visible screen's request failed.
    ScreenLost { tab: usize },
    /// A screen's answer (tabs 2–6).
    /// A screen's answer; `changes` is the audit filter it was asked with.
    Screen {
        tab: usize,
        answer: Value,
        changes: u64,
    },
    /// A screen's route answered with an error (not 404): andromedad is
    /// there, the screen says what it answered.
    ScreenError {
        tab: usize,
        status: u16,
        code: String,
    },
    /// A screen's route answered 404.
    ScreenNotServed { tab: usize },
}

/// What the event loop must do for a key.
#[derive(Debug, Clone, PartialEq)]
#[allow(
    clippy::large_enum_variant,
    reason = "a command lives for one key press"
)]
pub(crate) enum Command {
    Quit,
    /// `GET /v2/approvals/{id}`: a list item has no subject or details
    /// (F04 §5.4), so a detail is always the full item.
    Open {
        id: String,
    },
    /// The pending list, now (`r`).
    Refresh,
    /// `GET /v2/approvals?state=all`, for the handled section (`h`).
    Handled,
    /// `POST /v2/approvals/{id}/decide` with this body.
    Decide {
        id: String,
        body: Value,
    },
    /// A screen's detail: `GET path`, shown over the screen.
    Fetch {
        what: Fetch,
        path: String,
    },
    /// A screen's action: `POST path`; `done` shows when it went through
    /// and, with `expect`, the answer says so (`pointer` holds `value`).
    Act {
        path: String,
        body: Option<Value>,
        done: ConsoleMsg,
        expect: Option<(&'static str, Value)>,
    },
}

/// A question the console is asking at the bottom of a detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Prompt {
    /// Type `code` to approve with `scope`.
    Approve {
        scope: String,
        code: String,
        typed: String,
    },
    /// Enter denies.
    Deny,
}

/// A question the console is asking at the bottom of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ListPrompt {
    /// `d`: Enter denies this item.
    Deny { id: String },
    /// `D`: Enter denies every marked item.
    DenyMarked,
    /// `/`: the filter being typed.
    Filter { typed: String },
}

/// One item open in full. What it says is rebuilt at every draw (the
/// countdown is live) and wrapped to the body's width, so nothing runs off
/// the edge; approving needs every wrapped row to have been on screen
/// (T10 §4.7; F04 §3.2 rules 1 and 3: every file of a change paged
/// through, not jumped over; #348 review).
#[derive(Debug, Clone)]
pub(crate) struct Detail {
    pub(crate) id: String,
    pub(crate) item: Value,
    output: Output,
    /// The item as a person reads it, one entry per line.
    pub(crate) lines: Vec<String>,
    /// Where each file of a change starts in `lines` (`Tab`).
    pub(crate) files: Vec<usize>,
    /// The raw JSON is shown instead (`x`).
    pub(crate) raw: bool,
    /// What is drawn: `lines`, or the raw JSON, wrapped to `width`.
    pub(crate) rows: Vec<String>,
    /// Where each entry of `lines` starts among its wrapped rows.
    starts: Vec<usize>,
    /// Which wrapped rows of `lines` have been on screen.
    seen: Vec<bool>,
    pub(crate) width: usize,
    /// The first row shown.
    pub(crate) top: usize,
    /// How many rows the body shows (set when drawn).
    pub(crate) height: usize,
    pub(crate) prompt: Option<Prompt>,
}

/// `line` cut into rows of at most `width` columns. Every character but
/// ASCII counts as two: a row may come out narrower than the screen, never
/// wider, so nothing is cut off at the edge (#348 review).
pub(crate) fn wrap(line: &str, width: usize) -> Vec<String> {
    let width = width.max(2);
    let mut rows = Vec::new();
    let mut row = String::new();
    let mut used = 0;
    for c in line.chars() {
        let columns = if c.is_ascii() { 1 } else { 2 };
        if used + columns > width {
            rows.push(std::mem::take(&mut row));
            used = 0;
        }
        row.push(c);
        used += columns;
    }
    rows.push(row);
    rows
}

/// Every line wrapped, and where each starts among the rows.
fn wrap_all(lines: &[String], width: usize) -> (Vec<String>, Vec<usize>) {
    let mut rows = Vec::new();
    let mut starts = Vec::with_capacity(lines.len());
    for line in lines {
        starts.push(rows.len());
        rows.extend(wrap(line, width));
    }
    (rows, starts)
}

/// The item's lines: `approvals show`'s, then for a change what its digest
/// binds and what it would do, then each file (F04 §3.2, §5.1).
fn body(output: Output, item: &Value, now: DateTime<Utc>) -> (Vec<String>, Vec<usize>) {
    let render = |message: ConsoleMsg| output.render(&Msg::Console(message));
    let mut lines = approvals::show_lines(output, item, now);
    let mut files = Vec::new();
    if item["digest_kind"] == "change" {
        let details = &item["details"];
        let json = |value: &Value| sanitize_line(&canonical_json::to_string(value));
        lines.push(render(ConsoleMsg::ChangeBase {
            proposer: json(&details["proposer"]),
            base_generation: json(&details["base_generation"]),
        }));
        lines.push(render(ConsoleMsg::ChangeClassification {
            text: json(&details["classification"]),
        }));
        lines.push(render(ConsoleMsg::ChangeEffects {
            text: json(&details["effects"]),
        }));
        for warning in details["warnings"].as_array().into_iter().flatten() {
            lines.push(render(ConsoleMsg::ChangeWarning {
                text: json(warning),
            }));
        }
        for file in details["files"].as_array().into_iter().flatten() {
            files.push(lines.len());
            lines.extend(file_lines(output, file));
        }
    }
    (lines, files)
}

impl Detail {
    pub(crate) fn new(output: Output, item: Value, now: DateTime<Utc>) -> Self {
        let (lines, files) = body(output, &item, now);
        Self {
            id: item["id"].as_str().unwrap_or_default().to_owned(),
            item,
            output,
            lines,
            files,
            raw: false,
            rows: Vec::new(),
            starts: Vec::new(),
            seen: Vec::new(),
            width: 0,
            top: 0,
            height: 1,
            prompt: None,
        }
    }

    /// Every row of the item has been on screen: only then may it be
    /// approved. The raw JSON does not count.
    pub(crate) fn read_all(&self) -> bool {
        !self.seen.is_empty() && self.seen.iter().all(|seen| *seen)
    }

    /// The rows where the change's files start (`Tab` goes there).
    pub(crate) fn file_rows(&self) -> Vec<usize> {
        self.files
            .iter()
            .filter_map(|&line| self.starts.get(line).copied())
            .collect()
    }

    /// The body is `height` rows by `width` columns at `now`: rebuild,
    /// wrap, and note which rows show. A new width wraps differently, so
    /// what was read before counts no more.
    pub(crate) fn fit(&mut self, height: usize, width: usize, now: DateTime<Utc>) {
        self.height = height.max(1);
        (self.lines, self.files) = body(self.output, &self.item, now);
        let width = width.max(8);
        let (rows, starts) = wrap_all(&self.lines, width);
        // Rows that moved (another width, a line that now wraps
        // differently) are not the rows that were read: read them again.
        if width == self.width && starts == self.starts {
            self.seen.resize(rows.len(), false);
        } else {
            self.seen = vec![false; rows.len()];
            self.width = width;
        }
        self.starts = starts;
        self.rows = if self.raw {
            wrap_all(&self.raw_lines(), width).0
        } else {
            rows
        };
        self.view();
    }

    fn raw_lines(&self) -> Vec<String> {
        serde_json::to_string_pretty(&self.item)
            .unwrap_or_default()
            .lines()
            .map(sanitize_line)
            .collect()
    }

    /// `top` kept in range; the rows on screen noted as read.
    fn view(&mut self) {
        self.top = self.top.min(self.rows.len().saturating_sub(self.height));
        if !self.raw {
            let end = (self.top + self.height).min(self.seen.len());
            for seen in &mut self.seen[self.top.min(end)..end] {
                *seen = true;
            }
        }
    }

    fn scroll(&mut self, by: isize) {
        self.top = self.top.saturating_add_signed(by);
        self.view();
    }

    /// `Tab`: to the next file's first row, round to the first.
    fn next_file(&mut self) {
        let starts = self.file_rows();
        if self.raw || starts.is_empty() {
            return;
        }
        self.top = starts
            .iter()
            .copied()
            .find(|&start| start > self.top)
            .unwrap_or(starts[0]);
        self.view();
    }

    fn toggle_raw(&mut self) {
        self.raw = !self.raw;
        let lines = if self.raw {
            self.raw_lines()
        } else {
            self.lines.clone()
        };
        self.rows = wrap_all(&lines, self.width.max(8)).0;
        self.top = 0;
        self.view();
    }
}

/// One file of a change (T08 §4.11's preview): a heading, then the diff,
/// or a binary's size and digest.
pub(crate) fn file_lines(output: Output, file: &Value) -> Vec<String> {
    let render = |message: ConsoleMsg| output.render(&Msg::Console(message));
    let text = |key: &str| file[key].as_str().map(sanitize_line).unwrap_or_default();
    let mut lines = vec![render(ConsoleMsg::FileHeader {
        name: format!("{}:{}", text("domain"), text("path")),
        op: text("op"),
        mode: text("mode"),
    })];
    if file["is_text"] == true {
        lines.extend(
            file["diff"]
                .as_str()
                .unwrap_or_default()
                .lines()
                .map(sanitize_line),
        );
        if file["truncated"] == true {
            lines.push(render(ConsoleMsg::FileTruncated));
        }
    } else if file["op"] == "put" {
        lines.push(render(ConsoleMsg::FileBinary {
            size: file["size"].as_u64(),
            sha256: text("sha256"),
        }));
    }
    lines
}

/// The digest of a change (T08 §4.5) from the item's details, as the
/// harness computes it (`Proposal::content_digest`): sha256 of the
/// canonical JSON of the base generation, the proposer, the operations
/// (op, domain, path, and a put's mode and sha256) and the
/// classification. `None` when the details lack them.
pub(crate) fn change_digest(details: &Value) -> Option<String> {
    let operations: Vec<Value> = details["operations"]
        .as_array()?
        .iter()
        .map(|op| match op["op"].as_str() {
            Some("put") => json!({"op": "put", "domain": op["domain"], "path": op["path"],
                                  "mode": op["mode"], "sha256": op["sha256"]}),
            _ => json!({"op": op["op"], "domain": op["domain"], "path": op["path"]}),
        })
        .collect();
    for key in ["base_generation", "proposer", "classification"] {
        if details[key].is_null() {
            return None;
        }
    }
    let value = json!({
        "base_generation": details["base_generation"],
        "proposer": details["proposer"],
        "operations": operations,
        "classification": details["classification"],
    });
    Some(hex::encode(&Sha256::digest(
        canonical_json::to_string(&value).as_bytes(),
    )))
}

/// Which polling threads cannot reach andromedad; each clears only its
/// own, so one thread's good answer does not hide another's failures (the
/// top bar would flicker; #348 review).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Lost {
    pub(crate) health: bool,
    pub(crate) pending: bool,
    pub(crate) screen: bool,
}

/// Which screen the body shows.
#[derive(Debug, Clone)]
pub(crate) enum View {
    List,
    Detail(Box<Detail>),
}

/// Everything the console draws.
pub(crate) struct App {
    pub(crate) output: Output,
    pub(crate) operator: String,
    /// 1–7 (T10 §4.7's tabs).
    pub(crate) tab: usize,
    pub(crate) health: Option<Value>,
    /// Which polling threads cannot reach andromedad.
    pub(crate) lost: Lost,
    /// `None` until the first answer; empty when nothing is pending.
    pub(crate) pending: Option<Vec<Value>>,
    pub(crate) served: bool,
    /// An index into [`App::visible`].
    pub(crate) selected: usize,
    /// The ids marked with Space, for `D`.
    pub(crate) marked: BTreeSet<String>,
    /// Shown items contain this (case ignored).
    pub(crate) filter: Option<String>,
    pub(crate) list_prompt: Option<ListPrompt>,
    /// The handled section (`h`): `None` when hidden.
    pub(crate) handled: Option<Vec<Value>>,
    pub(crate) help: bool,
    pub(crate) view: View,
    /// The last outcome or refusal, shown above the keys.
    pub(crate) status: Option<ConsoleMsg>,
    /// Screens 2–6 (T10-16).
    pub(crate) tasks: Feed,
    pub(crate) audit: Audit,
    pub(crate) budget: Feed,
    pub(crate) generations: Feed,
    pub(crate) services: Feed,
    /// A detail read over a screen.
    pub(crate) overlay: Option<Overlay>,
    pub(crate) tab_prompt: Option<TabPrompt>,
    /// What the visible-tab thread polls.
    pub(crate) watch: Arc<Watch>,
    /// How many are pending: the answer's `counts.pending`, else the
    /// list's length.
    pub(crate) pending_count: Option<usize>,
    /// A code prompt just opened: what was typed ahead is to be dropped
    /// (F04 §6.2.1).
    pub(crate) flush_input: bool,
    /// Where confirmation codes come from (random; fixed in tests); `None`
    /// when none can be made, and then nothing is approved (fail closed).
    codes: Box<dyn FnMut() -> Option<String> + Send>,
}

impl App {
    pub(crate) fn new(
        output: Output,
        operator: String,
        codes: Box<dyn FnMut() -> Option<String> + Send>,
    ) -> Self {
        Self {
            output,
            operator,
            tab: 1,
            health: None,
            lost: Lost::default(),
            pending: None,
            served: true,
            selected: 0,
            marked: BTreeSet::new(),
            filter: None,
            list_prompt: None,
            handled: None,
            help: false,
            view: View::List,
            status: None,
            pending_count: None,
            flush_input: false,
            tasks: Feed::default(),
            audit: Audit::default(),
            budget: Feed::default(),
            generations: Feed::default(),
            services: Feed::default(),
            overlay: None,
            tab_prompt: None,
            watch: Arc::new(Watch::default()),
            codes,
        }
    }

    /// A paste (bracketed) cancels any prompt: a code is typed, not pasted
    /// (F04 §6.2.1).
    pub(crate) fn on_paste(&mut self) {
        let mut cancelled = self.list_prompt.take().is_some() | self.tab_prompt.take().is_some();
        if let View::Detail(detail) = &mut self.view {
            cancelled |= detail.prompt.take().is_some();
        }
        if cancelled {
            self.status = Some(ConsoleMsg::PasteCancelled);
        }
    }

    /// A fresh confirmation code; `None` when none can be made (then
    /// nothing is approved or done).
    pub(crate) fn code(&mut self) -> Option<String> {
        (self.codes)()
    }

    pub(crate) fn render(&self, message: ConsoleMsg) -> String {
        self.output.render(&Msg::Console(message))
    }

    /// The top bar's state.
    /// The emergency stop as the last health answer says: `None` before
    /// one, or while health requests fail (the stop screen then says it
    /// does not know, and neither stops nor resumes; #352 review).
    pub(crate) fn stop_state(&self) -> Option<bool> {
        if self.lost.health {
            return None;
        }
        self.health
            .as_ref()
            .and_then(|health| health["stopped"]["active"].as_bool())
    }

    pub(crate) fn state(&self) -> ConsoleState {
        if self.lost.health || self.lost.pending || self.lost.screen {
            ConsoleState::Lost
        } else if self
            .health
            .as_ref()
            .is_some_and(|h| h["stopped"]["active"] == true)
        {
            ConsoleState::Stopped
        } else {
            ConsoleState::Running
        }
    }

    /// The pending items the filter lets through.
    pub(crate) fn visible(&self) -> Vec<&Value> {
        let needle = self.filter.as_deref().map(str::to_lowercase);
        self.pending
            .iter()
            .flatten()
            .filter(|item| {
                needle.as_deref().is_none_or(|needle| {
                    ["id", "kind", "summary", "session", "risk"]
                        .iter()
                        .filter_map(|key| item[*key].as_str())
                        .any(|text| text.to_lowercase().contains(needle))
                })
            })
            .collect()
    }

    pub(crate) fn on_polled(&mut self, polled: Polled) {
        match polled {
            Polled::Health(health) => {
                self.lost.health = false;
                self.health = Some(health);
            }
            Polled::Pending(answer) => {
                self.lost.pending = false;
                self.served = true;
                let items = approvals::items(&answer);
                // Marks only for what is still pending.
                self.marked
                    .retain(|id| items.iter().any(|item| item["id"] == id.as_str()));
                // An open item that is no longer pending stays readable;
                // its state is refreshed so a decision is refused here.
                // Only a complete list says an item is gone (#348 review).
                if let View::Detail(detail) = &mut self.view
                    && answer["complete"] != false
                    && !items.iter().any(|item| item["id"] == detail.item["id"])
                {
                    detail.item["state"] = json!("decided");
                    detail.prompt = None;
                }
                self.pending_count = answer["counts"]["pending"]
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .or(Some(items.len()));
                self.pending = Some(items);
                self.selected = self.selected.min(self.visible().len().saturating_sub(1));
            }
            Polled::NotServed => {
                self.lost.pending = false;
                self.pending_count = Some(0);
                self.served = false;
                self.pending = Some(Vec::new());
            }
            Polled::Lost => self.lost.health = true,
            Polled::PendingLost => self.lost.pending = true,
            // Only the shown screen's: a long poll that ends after the tab
            // changed must not mark a route-less tab lost.
            Polled::ScreenLost { tab } => {
                if tab == self.tab {
                    self.lost.screen = true;
                }
            }
            Polled::Screen {
                tab,
                answer,
                changes,
            } => self.on_screen(tab, answer, changes),
            Polled::ScreenError { tab, status, code } => self.on_screen_error(tab, status, &code),
            Polled::ScreenNotServed { tab } => self.screen_not_served(tab),
        }
    }

    /// The full item for [`Command::Open`].
    pub(crate) fn opened(&mut self, item: Value, now: DateTime<Utc>) {
        self.status = None;
        self.view = View::Detail(Box::new(Detail::new(self.output, item, now)));
    }

    /// `GET /v2/approvals?state=all`'s answer: the latest handled items.
    pub(crate) fn on_handled(&mut self, answer: &Value) {
        if self.handled.is_some() {
            let items = approvals::items(answer);
            self.handled = Some(
                items
                    .into_iter()
                    .filter(|item| item["state"] != "pending")
                    .take(5)
                    .collect(),
            );
        }
    }

    /// What the decisions sent came to: back to the list, the outcome
    /// shown (one, or a count for `D`).
    pub(crate) fn decided(&mut self, outcomes: Vec<ConsoleMsg>) {
        self.view = View::List;
        self.marked.clear();
        self.status = match outcomes.len() {
            0 => None,
            1 => outcomes.into_iter().next(),
            _ => {
                let denied = outcomes
                    .iter()
                    .filter(|o| matches!(o, ConsoleMsg::Denied { .. }))
                    .count();
                Some(ConsoleMsg::BatchDenied {
                    denied,
                    refused: outcomes.len() - denied,
                })
            }
        };
    }

    /// A failed request the loop made for a key.
    pub(crate) fn failed(&mut self, reason: String) {
        self.status = Some(ConsoleMsg::Refused { reason });
    }

    pub(crate) fn on_key(&mut self, key: KeyEvent) -> Vec<Command> {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return vec![Command::Quit];
        }
        if self.help {
            self.help = false;
            return Vec::new();
        }
        if self.tab != 1 {
            return self.screen_key(key);
        }
        match std::mem::replace(&mut self.view, View::List) {
            View::List => self.list_key(key),
            View::Detail(mut detail) => {
                let (commands, keep) = self.detail_key(&mut detail, key);
                if keep {
                    self.view = View::Detail(detail);
                }
                commands
            }
        }
    }

    fn list_key(&mut self, key: KeyEvent) -> Vec<Command> {
        if let Some(prompt) = self.list_prompt.take() {
            return self.list_prompt_key(prompt, key);
        }
        let count = self.visible().len();
        let selected = self
            .visible()
            .get(self.selected)
            .and_then(|item| item["id"].as_str())
            .map(str::to_owned);
        match key.code {
            KeyCode::Char('q') => return vec![Command::Quit],
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char(c @ '1'..='7') => {
                return self.switch(c.to_digit(10).map_or(1, |d| d as usize));
            }
            KeyCode::Tab => return self.switch(self.tab % 7 + 1),
            KeyCode::BackTab => return self.switch((self.tab + 5) % 7 + 1),
            KeyCode::Char('r') => return vec![Command::Refresh],
            KeyCode::Char('j') | KeyCode::Down => {
                self.selected = (self.selected + 1).min(count.saturating_sub(1));
            }
            KeyCode::Char('k') | KeyCode::Up => self.selected = self.selected.saturating_sub(1),
            KeyCode::PageDown => self.selected = (self.selected + 10).min(count.saturating_sub(1)),
            KeyCode::PageUp => self.selected = self.selected.saturating_sub(10),
            KeyCode::Char('g') | KeyCode::Home => self.selected = 0,
            KeyCode::Char('G') | KeyCode::End => self.selected = count.saturating_sub(1),
            KeyCode::Enter => {
                if let Some(id) = selected {
                    return vec![Command::Open { id }];
                }
            }
            KeyCode::Char(' ') => {
                if let Some(id) = selected
                    && !self.marked.remove(&id)
                {
                    self.marked.insert(id);
                }
            }
            KeyCode::Char('d') => {
                if let Some(id) = selected {
                    self.status = None;
                    self.list_prompt = Some(ListPrompt::Deny { id });
                }
            }
            KeyCode::Char('D') => {
                if self.marked.is_empty() {
                    self.status = Some(ConsoleMsg::NothingMarked);
                } else {
                    self.status = None;
                    self.list_prompt = Some(ListPrompt::DenyMarked);
                }
            }
            KeyCode::Char('/') => {
                self.list_prompt = Some(ListPrompt::Filter {
                    typed: self.filter.clone().unwrap_or_default(),
                });
            }
            KeyCode::Char('h') => return self.toggle_handled(),
            _ => {}
        }
        Vec::new()
    }

    /// `h`: the handled section shown (and asked for) or hidden.
    fn toggle_handled(&mut self) -> Vec<Command> {
        if self.handled.take().is_some() {
            return Vec::new();
        }
        self.handled = Some(Vec::new());
        vec![Command::Handled]
    }

    fn list_prompt_key(&mut self, prompt: ListPrompt, key: KeyEvent) -> Vec<Command> {
        match (prompt, key.code) {
            (ListPrompt::Filter { .. }, KeyCode::Esc) => self.filter = None,
            (_, KeyCode::Esc) => {}
            (ListPrompt::Filter { typed }, KeyCode::Enter) => {
                self.filter = Some(typed).filter(|t| !t.is_empty());
                self.selected = 0;
            }
            (ListPrompt::Filter { mut typed }, code) => {
                match code {
                    KeyCode::Backspace => {
                        typed.pop();
                    }
                    KeyCode::Char(c) if typed.chars().count() < 64 => typed.push(c),
                    _ => {}
                }
                self.list_prompt = Some(ListPrompt::Filter { typed });
            }
            (ListPrompt::Deny { id }, KeyCode::Enter) => {
                let item = self
                    .pending
                    .iter()
                    .flatten()
                    .find(|item| item["id"] == id.as_str())
                    .cloned();
                return item.map_or_else(Vec::new, |item| Self::denials(&[item]));
            }
            (ListPrompt::DenyMarked, KeyCode::Enter) => {
                let items: Vec<Value> = self
                    .pending
                    .iter()
                    .flatten()
                    .filter(|item| {
                        item["id"]
                            .as_str()
                            .is_some_and(|id| self.marked.contains(id))
                    })
                    .cloned()
                    .collect();
                return Self::denials(&items);
            }
            (prompt, _) => self.list_prompt = Some(prompt),
        }
        Vec::new()
    }

    /// Denials from the list: each with the digest the list shows (F04
    /// §5.4 keeps it there for this). A denial cannot widen anything, so
    /// the subject is not needed; only approving checks it.
    fn denials(items: &[Value]) -> Vec<Command> {
        items
            .iter()
            .filter(|item| item["state"] == "pending")
            .filter_map(|item| {
                let id = item["id"].as_str()?.to_owned();
                let digest = item["digest"].as_str()?;
                Some(Command::Decide {
                    id,
                    body: json!({"decision": "deny", "digest": digest,
                                 "surface": "console", "note": null}),
                })
            })
            .collect()
    }

    /// A key in a detail: the commands, and whether the detail stays open.
    fn detail_key(&mut self, detail: &mut Detail, key: KeyEvent) -> (Vec<Command>, bool) {
        if let Some(prompt) = detail.prompt.take() {
            return self.prompt_key(detail, prompt, key);
        }
        let page = isize::try_from(detail.height).unwrap_or(1);
        match key.code {
            KeyCode::Esc => return (Vec::new(), false),
            KeyCode::Char('q') => return (vec![Command::Quit], true),
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char('j') | KeyCode::Down => detail.scroll(1),
            KeyCode::Char('k') | KeyCode::Up => detail.scroll(-1),
            KeyCode::PageDown | KeyCode::Char(' ') => detail.scroll(page),
            KeyCode::PageUp => detail.scroll(-page),
            KeyCode::Char('g') | KeyCode::Home => {
                detail.top = 0;
                detail.view();
            }
            KeyCode::Char('G') | KeyCode::End => detail.scroll(isize::MAX / 2),
            KeyCode::Tab => detail.next_file(),
            KeyCode::Char('x') => detail.toggle_raw(),
            KeyCode::Char('a') => self.start_approve(detail, "once"),
            KeyCode::Char('s') => self.start_approve(detail, "session"),
            KeyCode::Char('d') => {
                self.status = None;
                detail.prompt = Some(Prompt::Deny);
            }
            _ => {}
        }
        (Vec::new(), true)
    }

    /// `a` or `s`: only after the whole item has been on screen, and only
    /// for a scope the item offers; then a code to type.
    fn start_approve(&mut self, detail: &mut Detail, scope: &str) {
        if !detail.read_all() {
            self.status = Some(ConsoleMsg::ReadToTheEnd);
            return;
        }
        let offered = detail.item["scopes"]
            .as_array()
            .is_some_and(|scopes| scopes.iter().any(|s| s == scope));
        if !offered {
            self.status = Some(ConsoleMsg::ScopeNotOffered {
                scope: scope.to_owned(),
            });
            return;
        }
        let Some(code) = (self.codes)() else {
            self.status = Some(ConsoleMsg::NoCode);
            return;
        };
        self.status = None;
        self.flush_input = true;
        detail.prompt = Some(Prompt::Approve {
            scope: scope.to_owned(),
            code,
            typed: String::new(),
        });
    }

    fn prompt_key(
        &mut self,
        detail: &mut Detail,
        prompt: Prompt,
        key: KeyEvent,
    ) -> (Vec<Command>, bool) {
        match (prompt, key.code) {
            (_, KeyCode::Esc) => {}
            (Prompt::Deny, KeyCode::Enter) => return (self.decision(detail, None), true),
            (Prompt::Deny, _) => detail.prompt = Some(Prompt::Deny),
            (Prompt::Approve { scope, code, typed }, KeyCode::Enter) => {
                if typed.eq_ignore_ascii_case(&code) {
                    return (self.decision(detail, Some(&scope)), true);
                }
                self.status = Some(ConsoleMsg::Refused {
                    reason: self.output.render(&Msg::Approvals(ApprovalsMsg::Cancelled)),
                });
            }
            (
                Prompt::Approve {
                    scope,
                    code,
                    mut typed,
                },
                pressed,
            ) => {
                match pressed {
                    KeyCode::Backspace => {
                        typed.pop();
                    }
                    KeyCode::Char(c) if typed.chars().count() < 8 => typed.push(c),
                    _ => {}
                }
                detail.prompt = Some(Prompt::Approve { scope, code, typed });
            }
        }
        (Vec::new(), true)
    }

    /// The digest to send for the open item, checked here first as
    /// `approvals approve` checks it (F04 §3.2 rule 5); a change's is
    /// recomputed from its details. The error is the reason, to show.
    fn verified(&self, item: &Value, approving: bool) -> Result<String, String> {
        let reason = |refused: CliError| refused.message;
        if approving && item["digest_kind"] == "change" {
            let digest = approvals::checked(self.output, item, None, false).map_err(reason)?;
            return if change_digest(&item["details"]).as_deref() == Some(digest.as_str()) {
                Ok(digest)
            } else {
                Err(self
                    .output
                    .render(&Msg::Approvals(ApprovalsMsg::DigestDiffers)))
            };
        }
        approvals::checked(self.output, item, None, approving).map_err(reason)
    }

    /// The decision for the open item: approve with `scope`, or deny.
    fn decision(&mut self, detail: &Detail, scope: Option<&str>) -> Vec<Command> {
        match self.verified(&detail.item, scope.is_some()) {
            Ok(digest) => {
                let body = match scope {
                    Some(scope) => json!({"decision": "approve", "digest": digest,
                                          "scope": scope, "surface": "console", "note": null}),
                    None => json!({"decision": "deny", "digest": digest, "surface": "console",
                                   "note": null}),
                };
                vec![Command::Decide {
                    id: detail.id.clone(),
                    body,
                }]
            }
            Err(reason) => {
                self.status = Some(ConsoleMsg::Refused {
                    reason: sanitize_line(&reason),
                });
                Vec::new()
            }
        }
    }
}
