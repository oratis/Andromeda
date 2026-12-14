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
use super::screens::{self, Overlay, TabPrompt};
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
        (_, _) => {
            if let Some(overlay) = &mut app.overlay {
                overlay.fit(height.saturating_sub(1), usize::from(body.width));
                let overlay = overlay.clone();
                (overlay_lines(app, &overlay), ConsoleMsg::OverlayKeys)
            } else {
                screen(app, usize::from(body.width))
            }
        }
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
    if let Some(prompt) = &app.tab_prompt {
        return app.render(tab_prompt(prompt));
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

fn tab_prompt(prompt: &TabPrompt) -> ConsoleMsg {
    match prompt {
        TabPrompt::Cancel { id, to, .. } => ConsoleMsg::CancelPrompt {
            id: approvals::short(&Value::String(id.clone())),
            to: (*to).to_owned(),
        },
        TabPrompt::Rollback {
            generation,
            code,
            typed,
        } => ConsoleMsg::RollbackPrompt {
            generation: *generation,
            code: code.clone(),
            typed: sanitize_line(typed),
        },
        TabPrompt::Pin { generation, pin } => ConsoleMsg::PinPrompt {
            generation: *generation,
            pin: *pin,
        },
        TabPrompt::MarkGood { generation } => ConsoleMsg::MarkGoodPrompt {
            generation: *generation,
        },
        TabPrompt::Restart {
            service,
            code,
            typed,
        } => ConsoleMsg::RestartPrompt {
            service: sanitize_line(service),
            code: code.clone(),
            typed: sanitize_line(typed),
        },
        TabPrompt::Stop => ConsoleMsg::StopPrompt,
        TabPrompt::Resume { code, typed } => ConsoleMsg::ResumePrompt {
            code: code.clone(),
            typed: sanitize_line(typed),
        },
        TabPrompt::AuditFilter { typed } => ConsoleMsg::AuditFilterPrompt {
            typed: sanitize_line(typed),
        },
    }
}

/// The visible part of a detail read over a screen, and where it is.
fn overlay_lines(app: &App, overlay: &Overlay) -> Vec<String> {
    let end = (overlay.top + overlay.height).min(overlay.rows.len());
    let mut lines = overlay.rows[overlay.top.min(end)..end].to_vec();
    lines.push(app.render(if end >= overlay.rows.len() {
        ConsoleMsg::DetailEnd
    } else {
        ConsoleMsg::DetailMore {
            from: overlay.top + 1,
            to: end,
            total: overlay.rows.len(),
        }
    }));
    lines
}

/// A screen's lines and its keys line.
fn screen(app: &App, width: usize) -> (Vec<String>, ConsoleMsg) {
    match app.tab {
        screens::TASKS => (tasks(app), ConsoleMsg::TasksKeys),
        screens::AUDIT => (audit(app), ConsoleMsg::AuditKeys),
        screens::BUDGET => (budget(app), ConsoleMsg::RefreshKeys),
        screens::GENERATIONS => (generations(app), ConsoleMsg::GenerationsKeys),
        screens::SERVICES => (services(app), ConsoleMsg::ServicesKeys),
        _ => (
            stop(app, width),
            app.stop_state()
                .map_or(ConsoleMsg::RefreshKeys, |stopped| ConsoleMsg::StopKeys {
                    stopped,
                }),
        ),
    }
}

fn lead(selected: bool) -> &'static str {
    if selected { " ▸ " } else { "   " }
}

fn cell(value: &Value) -> String {
    match value {
        Value::String(text) => sanitize_line(text),
        Value::Number(number) => number.to_string(),
        _ => "-".to_owned(),
    }
}

/// The first eight characters of a session or key, sanitized.
fn eight(value: &Value) -> String {
    value.as_str().map_or_else(
        || "-".to_owned(),
        |s| sanitize_line(&s.chars().take(8).collect::<String>()),
    )
}

/// What a screen shows before its rows: not served, or not answered yet.
fn waiting(app: &App, feed: &screens::Feed, tab: usize) -> Option<Vec<String>> {
    if let Some((status, code)) = &feed.error {
        return Some(vec![app.render(ConsoleMsg::ScreenRefused {
            status: *status,
            code: code.clone(),
        })]);
    }
    if feed.not_served {
        let route = screens::route(tab, None, None).unwrap_or_default();
        let route = route.split('?').next().unwrap_or_default().to_owned();
        return Some(vec![app.render(ConsoleMsg::NotServedRoute { route })]);
    }
    feed.answer
        .is_none()
        .then(|| vec![app.render(ConsoleMsg::Loading)])
}

fn tasks(app: &App) -> Vec<String> {
    if let Some(lines) = waiting(app, &app.tasks, screens::TASKS) {
        return lines;
    }
    let rows = app.tasks.rows("tasks");
    // Records andromedad could not read: "no tasks" would not be true.
    let unreadable = app.tasks.rows("warnings").len();
    let mut lines = Vec::new();
    if unreadable > 0 {
        lines.push(app.render(ConsoleMsg::TasksUnreadable { count: unreadable }));
    }
    if rows.is_empty() {
        if unreadable == 0 {
            lines.push(app.render(ConsoleMsg::TasksEmpty));
        }
        return lines;
    }
    lines.push(app.render(ConsoleMsg::TasksHeader));
    for (i, task) in rows.iter().enumerate() {
        let row = app.render(ConsoleMsg::TaskRow {
            id: approvals::short(&task["task_id"]),
            state: cell(&task["state"]),
            revision: cell(&task["revision"]),
            actions: cell(&task["action_count"]),
            events: cell(&task["event_count"]),
            updated: screens::clock(&task["updated_at"]),
            intent: cell(&task["intent_summary"]),
        });
        lines.push(format!("{}{row}", lead(i == app.tasks.selected)));
    }
    lines
}

fn audit(app: &App) -> Vec<String> {
    let audit = &app.audit;
    if audit.not_served {
        return vec![app.render(ConsoleMsg::NotServedRoute {
            route: "/v2/audit".to_owned(),
        })];
    }
    if let Some((status, code)) = &audit.error {
        return vec![app.render(ConsoleMsg::ScreenRefused {
            status: *status,
            code: code.clone(),
        })];
    }
    let mut lines = vec![app.render(ConsoleMsg::AuditHeader {
        follow: audit.follow,
        filter: audit.filter.as_deref().map(sanitize_line),
    })];
    let visible = audit.visible();
    if visible.is_empty() {
        lines.push(app.render(ConsoleMsg::AuditEmpty));
    }
    for (i, record) in visible.iter().enumerate() {
        let ts = record["ts"]
            .as_str()
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            .map_or_else(
                || "-".to_owned(),
                |t| t.with_timezone(&Utc).format("%H:%M:%SZ").to_string(),
            );
        let summary = record["summary"]
            .as_str()
            .or_else(|| record["message"].as_str())
            .map(sanitize_line)
            .unwrap_or_default();
        let row = app.render(ConsoleMsg::AuditRow {
            seq: cell(&record["seq"]),
            ts,
            principal: cell(&record["principal"]),
            kind: cell(&record["kind"]),
            session: eight(&record["session"]),
            summary,
        });
        lines.push(format!("{}{row}", lead(i == audit.selected)));
    }
    lines
}

fn budget(app: &App) -> Vec<String> {
    if let Some(lines) = waiting(app, &app.budget, screens::BUDGET) {
        return lines;
    }
    let budgets = app.budget.rows("budgets");
    // Without a price table there is no cost to show, not $0.00 (F05-A8).
    let priced = app
        .budget
        .answer
        .as_ref()
        .is_some_and(|answer| answer["pricing_enabled"] != false);
    let mut lines = vec![app.render(ConsoleMsg::BudgetHeader)];
    if budgets.is_empty() {
        lines.push(app.render(ConsoleMsg::BudgetNone));
    }
    for budget in &budgets {
        let used = &budget["used"];
        let limit = &budget["limit"];
        let scope = app.render(ConsoleMsg::BudgetScope {
            scope: cell(&budget["scope"]),
            key: eight(&budget["key"]),
        });
        let gauge =
            |dim: &str| screens::gauge(used[dim].as_u64().unwrap_or(0), limit[dim].as_u64());
        lines.push(app.render(ConsoleMsg::BudgetRow {
            scope,
            requests: gauge("requests"),
            tokens_in: gauge("tokens_in"),
            tokens_out: gauge("tokens_out"),
            cost: if priced {
                screens::cost(
                    used["cost_usd_micros"].as_u64(),
                    limit["cost_usd_micros"].as_u64(),
                )
            } else {
                "—".to_owned()
            },
            exhausted: budget["exhausted"].as_str().map(sanitize_line),
        }));
    }
    let providers: Vec<String> = app
        .budget
        .rows("rows")
        .iter()
        .map(|row| {
            let name = row["key"]
                .as_object()
                .and_then(|key| key.values().next())
                .map_or_else(|| "?".to_owned(), cell);
            match row["failed"].as_u64() {
                Some(failed) if failed > 0 => {
                    format!("{name} {} ({failed} ✗)", cell(&row["requests"]))
                }
                _ => format!("{name} {}", cell(&row["requests"])),
            }
        })
        .collect();
    if !providers.is_empty() {
        lines.push(app.render(ConsoleMsg::BudgetProviders {
            text: providers.join(" · "),
        }));
    }
    lines
}

fn generations(app: &App) -> Vec<String> {
    if let Some(lines) = waiting(app, &app.generations, screens::GENERATIONS) {
        return lines;
    }
    let answer = app.generations.answer.clone().unwrap_or(Value::Null);
    let rows = app.generations.rows("generations");
    if rows.is_empty() {
        return vec![app.render(ConsoleMsg::GenerationsEmpty)];
    }
    let pinned: Vec<u64> = answer["pinned"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_u64)
        .collect();
    let mut lines = vec![app.render(ConsoleMsg::GenerationsHeader)];
    for (i, generation) in rows.iter().enumerate() {
        let n = generation["generation"].as_u64();
        let source = &generation["source"];
        let mut origin = cell(&source["type"]);
        if let Some(change) = source["change"].as_str() {
            origin = format!(
                "{origin} {}",
                approvals::short(&Value::String(change.to_owned()))
            );
        }
        if let Some(proposer) = generation["proposer"].as_str() {
            origin = format!("{origin} ({})", sanitize_line(proposer));
        }
        let row = app.render(ConsoleMsg::GenerationRow {
            generation: cell(&generation["generation"]),
            current: n.is_some() && n == answer["current"].as_u64(),
            good: n.is_some() && n == answer["good"].as_u64(),
            pinned: n.is_some_and(|n| pinned.contains(&n)),
            // T08 §4.9: a tainted generation is marked for review; passing
            // observation keeps the mark, only a person's mark-good clears
            // `tainted`.
            review: generation["tainted"] == true,
            time: screens::day_clock(&generation["created_at"]),
            source: origin,
            title: cell(&generation["title"]),
        });
        lines.push(format!("{}{row}", lead(i == app.generations.selected)));
    }
    lines
}

fn services(app: &App) -> Vec<String> {
    if let Some(lines) = waiting(app, &app.services, screens::SERVICES) {
        return lines;
    }
    let rows = app.services.rows("services");
    let mut lines = Vec::new();
    if rows.is_empty() {
        lines.push(app.render(ConsoleMsg::ServicesEmpty));
    } else {
        lines.push(app.render(ConsoleMsg::ServicesHeader));
    }
    for (i, service) in rows.iter().enumerate() {
        let row = app.render(ConsoleMsg::ServiceRow {
            name: cell(&service["name"]),
            account: cell(&service["account"]),
            state: cell(&service["state"]),
            pid: cell(&service["pid"]),
            uptime: service["uptime_seconds"]
                .as_u64()
                .map_or_else(|| "-".to_owned(), screens::uptime),
            restarts: cell(&service["restarts_in_window"]),
            memory: service["memory_bytes"]
                .as_u64()
                .map_or_else(|| "-".to_owned(), screens::mebibytes),
        });
        lines.push(format!("{}{row}", lead(i == app.services.selected)));
    }
    let internal: Vec<String> = app
        .services
        .rows("components")
        .iter()
        .map(|c| format!("{} {}", cell(&c["name"]), cell(&c["state"])))
        .collect();
    if !internal.is_empty() {
        lines.push(app.render(ConsoleMsg::ServicesInternal {
            text: internal.join(" · "),
        }));
    }
    lines
}

/// The stop screen, its sentences wrapped to the body's width.
fn stop(app: &App, width: usize) -> Vec<String> {
    let stopped = &app.health.as_ref().unwrap_or(&Value::Null)["stopped"];
    // What health says, never the top bar's mix of states (#352 review).
    let state = match app.stop_state() {
        Some(active) => ConsoleMsg::StopState {
            stopped: active,
            since: stopped["since"]
                .as_str()
                .map(|_| screens::clock(&stopped["since"])),
            by: stopped["by"].as_str().map(sanitize_line),
        },
        None => ConsoleMsg::StopUnknown,
    };
    let lines = [
        app.render(state),
        app.render(ConsoleMsg::StopWill),
        app.render(ConsoleMsg::StopWont),
    ];
    lines
        .iter()
        .flat_map(|line| super::app::wrap(line, width))
        .collect()
}
