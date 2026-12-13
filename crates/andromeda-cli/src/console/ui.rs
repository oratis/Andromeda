//! Drawing the console (T10 §4.7's screens) with ratatui. Every text
//! comes from the message catalog; daemon text is sanitized here.

use chrono::{DateTime, Utc};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Paragraph, Wrap};
use serde_json::Value;

use super::app::{App, Detail, ListPrompt, Prompt, View};
use crate::cmd::approvals;
use crate::messages::ConsoleMsg;
use crate::output::sanitize_line;

/// The top bar's posture: kind/separation/egress, as T07 names them.
fn posture(health: &Value) -> Option<String> {
    let posture = &health["posture"];
    let field = |key: &str| posture[key].as_str().map(sanitize_line);
    Some(format!(
        "{}/{}/{}",
        field("kind")?,
        field("principal_separation")?,
        field("egress_control")?
    ))
}

pub(crate) fn draw(frame: &mut Frame<'_>, app: &mut App, now: DateTime<Utc>) {
    let [top, tabs, body, status, keys] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    let health = app.health.clone().unwrap_or(Value::Null);
    let bar = app.render(ConsoleMsg::TopBar {
        operator: sanitize_line(&app.operator),
        generation: health["generation"]["current"]
            .as_u64()
            .or_else(|| health["generation"].as_u64()),
        posture: posture(&health),
        state: app.state(),
        time: now.format("%H:%M:%SZ").to_string(),
    });
    frame.render_widget(
        Paragraph::new(bar).style(Style::default().add_modifier(Modifier::REVERSED)),
        top,
    );
    let count = app.pending_count;
    frame.render_widget(
        Paragraph::new(app.render(ConsoleMsg::Tabs {
            pending: count,
            active: app.tab,
        })),
        tabs,
    );
    if app.help {
        frame.render_widget(
            Paragraph::new(app.render(ConsoleMsg::Help)).wrap(Wrap { trim: false }),
            body,
        );
        return;
    }
    let height = usize::from(body.height);
    let (lines, footer) = match (&mut app.view, app.tab) {
        (View::Detail(detail), 1) => {
            // The position line comes out of the body's height.
            detail.fit(height.saturating_sub(1), usize::from(body.width), now);
            let detail = detail.clone();
            (shown(app, &detail), detail_keys(&detail))
        }
        (_, 1) => (list(app, now), ConsoleMsg::ListKeys),
        (_, tab) => (
            vec![app.render(ConsoleMsg::Later { tab })],
            ConsoleMsg::ListKeys,
        ),
    };
    frame.render_widget(
        Paragraph::new(lines.into_iter().map(Line::from).collect::<Vec<_>>()),
        body,
    );
    frame.render_widget(Paragraph::new(status_line(app)), status);
    frame.render_widget(Paragraph::new(app.render(footer)), keys);
}

fn status_line(app: &App) -> String {
    if let View::Detail(detail) = &app.view
        && let Some(prompt) = &detail.prompt
    {
        return app.render(match prompt {
            Prompt::Approve { scope, code, typed } => ConsoleMsg::ApprovePrompt {
                scope: scope.clone(),
                code: code.clone(),
                typed: sanitize_line(typed),
                tainted: approvals::tainted(&detail.item),
            },
            Prompt::Deny => ConsoleMsg::DenyPrompt,
        });
    }
    if let Some(prompt) = &app.list_prompt {
        return app.render(match prompt {
            ListPrompt::Deny { .. } => ConsoleMsg::DenyPrompt,
            ListPrompt::DenyMarked => ConsoleMsg::DenyMarkedPrompt {
                count: app.marked.len(),
            },
            ListPrompt::Filter { typed } => ConsoleMsg::FilterPrompt {
                typed: sanitize_line(typed),
            },
        });
    }
    app.status
        .clone()
        .map(|s| app.render(s))
        .unwrap_or_default()
}

fn text(item: &Value, key: &str) -> String {
    item[key].as_str().map(sanitize_line).unwrap_or_default()
}

fn session(item: &Value) -> String {
    item["session"].as_str().map_or_else(
        || "-".to_owned(),
        |s| sanitize_line(&s.chars().take(8).collect::<String>()),
    )
}

fn list(app: &App, now: DateTime<Utc>) -> Vec<String> {
    let Some(items) = &app.pending else {
        return Vec::new();
    };
    if !app.served {
        return vec![app.render(ConsoleMsg::ListNotServed)];
    }
    let visible = app.visible();
    let mut lines = Vec::new();
    if let Some(filter) = &app.filter {
        lines.push(app.render(ConsoleMsg::ListFilter {
            filter: sanitize_line(filter),
            shown: visible.len(),
            total: items.len(),
        }));
    }
    if items.is_empty() {
        lines.push(app.render(ConsoleMsg::ListEmpty));
    } else {
        lines.push(app.render(ConsoleMsg::ListHeader));
    }
    for (index, item) in visible.iter().enumerate() {
        let marked = item["id"]
            .as_str()
            .is_some_and(|id| app.marked.contains(id));
        let lead = match (index == app.selected, marked) {
            (true, true) => " ▸*",
            (true, false) => " ▸ ",
            (false, true) => "  *",
            (false, false) => "   ",
        };
        let row = app.render(ConsoleMsg::ListRow {
            id: approvals::short(&item["id"]),
            kind: sanitize_line(item["kind"].as_str().unwrap_or("?")),
            risk: approvals::risk(item),
            tainted: approvals::tainted(item),
            left: approvals::left(item, now),
            session: session(item),
            summary: text(item, "summary"),
        });
        lines.push(format!("{lead}{row}"));
    }
    if let Some(handled) = &app.handled {
        lines.push(String::new());
        lines.push(app.render(ConsoleMsg::HandledTitle));
        if handled.is_empty() {
            lines.push(app.render(ConsoleMsg::HandledNone));
        }
        for item in handled {
            lines.push(app.render(ConsoleMsg::HandledRow {
                id: approvals::short(&item["id"]),
                kind: sanitize_line(item["kind"].as_str().unwrap_or("?")),
                risk: approvals::risk(item),
                state: text(item, "state"),
                session: session(item),
                summary: text(item, "summary"),
            }));
        }
    }
    lines
}

/// The visible part of an open item, and where it is.
fn shown(app: &App, detail: &Detail) -> Vec<String> {
    let all = &detail.rows;
    let end = (detail.top + detail.height).min(all.len());
    let mut lines: Vec<String> = all[detail.top.min(end)..end].to_vec();
    lines.push(app.render(if end >= all.len() {
        ConsoleMsg::DetailEnd
    } else {
        ConsoleMsg::DetailMore {
            from: detail.top + 1,
            to: end,
            total: all.len(),
        }
    }));
    lines
}

fn detail_keys(detail: &Detail) -> ConsoleMsg {
    ConsoleMsg::DetailKeys {
        can_approve: detail.read_all(),
        files: !detail.files.is_empty(),
        session: detail.item["scopes"]
            .as_array()
            .is_some_and(|scopes| scopes.iter().any(|s| s == "session")),
    }
}
