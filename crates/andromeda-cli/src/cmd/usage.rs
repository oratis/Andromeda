//! `andromeda usage` (T10 §4.6.5, F05 §3.7) over `GET /v2/usage` (T05
//! §4.11.4), and `andromeda harness describe` (T10 §4.6.4) over
//! `GET /v2/harness` (T08 §4.11).
//!
//! - `usage` defaults to `--by provider` and `--since` today 00:00 UTC
//!   (F05 §3.7). It prints a header (window, session attribution,
//!   pricing), the budgets with used/limit and a bar per token limit, the
//!   rows of the chosen grouping with a total, and when each budget
//!   resets. `--json` is the body as received.
//! - `harness describe [--component <NAME>]` prints one line per item;
//!   `--component` keeps one component (it is not a daemon parameter), and
//!   a component the generation does not have is "not found" (7).
//! - The harness writes the summaries and names: every cell is sanitized.

use chrono::Utc;
use serde_json::Value;

use super::Context;
use crate::client::http::with_query;
use crate::client::{Client, ClientError, Method};
use crate::failure::{CliError, exit};
use crate::messages::{Msg, ViewMsg};
use crate::output::{Output, sanitize_line, table, when};

/// `--by`.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub(crate) enum By {
    Provider,
    Model,
    Session,
    Day,
}

impl By {
    fn wire(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Model => "model",
            Self::Session => "session",
            Self::Day => "day",
        }
    }
}

/// `andromeda usage [--by …] [--since <TIME>] [--session <ID>]`.
pub(crate) fn usage(
    context: &Context,
    by: By,
    since: Option<&str>,
    session: Option<&str>,
) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let midnight = Utc::now()
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .unwrap_or_default()
        .and_utc()
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let path = with_query(
        "/v2/usage",
        &[
            ("by", Some(by.wire())),
            ("since", Some(since.unwrap_or(&midnight))),
            ("session", session),
        ],
    );
    let failed = |error: ClientError| failure(&error, &client, output);
    if output.json {
        let body = client.send_raw(Method::Get, &path, None).map_err(failed)?;
        return Output::raw(&body);
    }
    let answer = client.send(Method::Get, &path, None).map_err(failed)?;
    let render = |message: ViewMsg| output.render(&Msg::View(message));
    let mut lines = vec![render(ViewMsg::UsageHeader {
        since: when(&answer["window"]["since"]).unwrap_or_else(|| "—".to_owned()),
        attribution: text(&answer["attribution"]),
        pricing: answer["pricing_enabled"] == Value::Bool(true),
    })];
    let budgets = answer["budgets"].as_array().cloned().unwrap_or_default();
    // With pricing off no cost is recorded: `—`, never `$0.00` (ADR 0007,
    // #263 review), as the rows and totals show it.
    let priced = answer["pricing_enabled"] == Value::Bool(true);
    if !budgets.is_empty() {
        let mut rows = vec![columns(&render(ViewMsg::BudgetsHeader))];
        for budget in &budgets {
            let limit = &budget["limit"];
            let used = &budget["used"];
            let mut row = vec![
                render(label(budget)),
                pair(&used["requests"], &limit["requests"], thousands),
                with_bar(&used["tokens_in"], &limit["tokens_in"]),
                with_bar(&used["tokens_out"], &limit["tokens_out"]),
                if priced {
                    pair(&used["cost_usd_micros"], &limit["cost_usd_micros"], dollars)
                } else {
                    "—".to_owned()
                },
            ];
            if let Some(dimension) = budget["exhausted"].as_str() {
                row.push(render(ViewMsg::Exhausted {
                    dimension: sanitize_line(dimension),
                }));
            }
            rows.push(row);
        }
        lines.extend(table(&rows));
    }
    let by_wire = answer["by"].as_str().unwrap_or(by.wire()).to_owned();
    lines.push(render(ViewMsg::RowsTitle {
        by: sanitize_line(&by_wire),
    }));
    let found = answer["rows"].as_array().cloned().unwrap_or_default();
    let cell = |row: &Value| cost(&render, priced, row);
    if found.is_empty() {
        lines.push(render(ViewMsg::NoRows));
    } else {
        let mut rows = vec![columns(&render(ViewMsg::RowsHeader {
            by: sanitize_line(&by_wire),
        }))];
        for row in &found {
            rows.push(usage_row(key(&by_wire, &row["key"]), row, &cell));
        }
        let totals = &answer["totals"];
        if totals.is_object() {
            rows.push(usage_row(render(ViewMsg::Total), totals, &cell));
        }
        lines.extend(table(&rows));
    }
    let resets: Vec<String> = budgets
        .iter()
        .filter_map(|budget| {
            Some(format!(
                "{} {}",
                render(label(budget)),
                when(&budget["resets_at"])?
            ))
        })
        .collect();
    if !resets.is_empty() {
        lines.push(render(ViewMsg::Resets {
            list: resets.join(" · "),
        }));
    }
    let mut text = lines.join("\n");
    text.push('\n');
    // Every cell from the daemon is sanitized or formatted above.
    Output::raw(text.as_bytes())
}

/// A tab-separated header as cells.
fn columns(header: &str) -> Vec<String> {
    header.split('\t').map(str::to_owned).collect()
}

fn text(value: &Value) -> String {
    value.as_str().map_or_else(|| "—".to_owned(), sanitize_line)
}

/// `usage`'s failure. andromedad keeps no per-session history in v0.2.0:
/// `--by session` and `--session` get its 400
/// `per_session_usage_not_recorded`, said plainly instead of as a bad
/// request (coordinator, 2026-12-14). Exit 1, as for any 400 (T10 §4.4).
fn failure(error: &ClientError, client: &Client, output: Output) -> CliError {
    if per_session_unrecorded(error) {
        CliError {
            exit: exit::RUNTIME,
            code: error.code().map(str::to_owned),
            message: output.render(&Msg::View(ViewMsg::UsagePerSessionUnrecorded)),
            causes: Vec::new(),
        }
    } else {
        CliError::from_client(error, client, output)
    }
}

/// andromedad's answer to a per-session question it cannot answer in this
/// version: 400 with `details.reason` `per_session_usage_not_recorded`.
fn per_session_unrecorded(error: &ClientError) -> bool {
    matches!(error, ClientError::Http(failure)
        if failure.status == 400
            && failure
                .details
                .as_ref()
                .and_then(|details| details["reason"].as_str())
                == Some("per_session_usage_not_recorded"))
}

/// The budget's name: today, this month, a session by 8 characters, ….
fn label(budget: &Value) -> ViewMsg {
    let key = text(&budget["key"]);
    match budget["scope"].as_str() {
        Some("day") => ViewMsg::BudgetToday,
        Some("month") => ViewMsg::BudgetMonth,
        Some("unattributed_day") => ViewMsg::BudgetUnattributedToday,
        Some("origin_day") => ViewMsg::BudgetOriginToday {
            origin: budget["origin"]
                .as_str()
                .map_or_else(|| key.clone(), sanitize_line),
        },
        Some("session") => ViewMsg::BudgetSession {
            id: key.chars().take(8).collect(),
        },
        other => ViewMsg::BudgetOther {
            scope: sanitize_line(other.unwrap_or("?")),
            key,
        },
    }
}

/// A row's group, as `--by` names it.
fn key(by: &str, key: &Value) -> String {
    let field = |name: &str| key[name].as_str().map(sanitize_line);
    let named = match by {
        "provider" => field("provider"),
        "model" => match (field("provider"), field("model")) {
            (Some(provider), Some(model)) => Some(format!("{provider}/{model}")),
            (provider, model) => provider.or(model),
        },
        "session" => field("session").map(|id| id.chars().take(8).collect()),
        "day" => field("day"),
        _ => None,
    };
    named.unwrap_or_else(|| sanitize_line(&key.to_string()))
}

/// A row's or the totals' cost cell (T05 §4.11.4, release item 48): `—`
/// with pricing off; with it on, "cost unknown (N unpriced calls)" when no
/// request was priced, "≥ $X (N unpriced calls)" for a sum that leaves some
/// out (`partial`), and the amount when it covers them all. Never `$0.00`
/// for what no price could count.
fn cost(render: &dyn Fn(ViewMsg) -> String, priced: bool, row: &Value) -> String {
    if !priced {
        return "—".to_owned();
    }
    let unpriced = row["unpriced_requests"].as_u64();
    match row["cost_usd_micros"].as_u64() {
        Some(micros) if row["partial"] == Value::Bool(true) => render(ViewMsg::CostAtLeast {
            cost: dollars(micros),
            unpriced,
        }),
        Some(micros) => dollars(micros),
        None => match unpriced {
            Some(n) if n > 0 => render(ViewMsg::CostUnknown { unpriced: n }),
            _ => "—".to_owned(),
        },
    }
}

fn usage_row(name: String, row: &Value, cost: &dyn Fn(&Value) -> String) -> Vec<String> {
    let count = |value: &Value| value.as_u64().map_or_else(|| "—".to_owned(), thousands);
    let tokens = |value: &Value| value.as_u64().map_or_else(|| "—".to_owned(), compact);
    vec![
        name,
        count(&row["requests"]),
        count(&row["failed"]),
        tokens(&row["tokens_in"]),
        tokens(&row["cache_read_tokens"]),
        tokens(&row["tokens_out"]),
        count(&row["estimated_requests"]),
        cost(row),
    ]
}

/// `used/limit`, or `used` alone without a limit.
fn pair(used: &Value, limit: &Value, format: fn(u64) -> String) -> String {
    match (used.as_u64(), limit.as_u64()) {
        (Some(used), Some(limit)) => format!("{}/{}", format(used), format(limit)),
        (Some(used), None) => format(used),
        (None, _) => "—".to_owned(),
    }
}

/// Tokens as `used/limit` with an 8-cell bar when there is a limit.
fn with_bar(used: &Value, limit: &Value) -> String {
    let cells = pair(used, limit, compact);
    match (used.as_u64(), limit.as_u64()) {
        (Some(used), Some(limit)) if limit > 0 => {
            // In u128: `* 8` must not overflow a limit near u64::MAX.
            let filled = (u128::from(used.min(limit)) * 8).div_ceil(u128::from(limit));
            let filled = usize::try_from(filled.min(8)).unwrap_or(8);
            format!("{cells} {}{}", "█".repeat(filled), "░".repeat(8 - filled))
        }
        _ => cells,
    }
}

/// `3,410`.
fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// `950`, `96k`, `1.84M`, `31.2M`, `200M`: three significant digits.
fn compact(n: u64) -> String {
    #[allow(clippy::cast_precision_loss)] // Three significant digits are shown.
    let scaled = |divisor: u64| n as f64 / divisor as f64;
    let short = |value: f64, unit: &str| {
        let text = if value >= 100.0 {
            format!("{value:.0}")
        } else if value >= 10.0 {
            format!("{value:.1}")
        } else {
            format!("{value:.2}")
        };
        let text = if text.contains('.') {
            text.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            text
        };
        format!("{text}{unit}")
    };
    match n {
        0..1000 => n.to_string(),
        1000..1_000_000 => short(scaled(1000), "k"),
        _ => short(scaled(1_000_000), "M"),
    }
}

/// Micro-dollars as `$3.12`.
fn dollars(micros: u64) -> String {
    let cents = micros.saturating_add(5000) / 10_000;
    format!("${}.{:02}", cents / 100, cents % 100)
}

/// `andromeda harness describe [--component <NAME>]` (`GET /v2/harness`).
pub(crate) fn describe(context: &Context, component: Option<&str>) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    // `--component` applies with `--json` too (#263 review): the answer
    // as is without it, that component's entry with it.
    if output.json && component.is_none() {
        let body = context.request_raw(&client, Method::Get, "/v2/harness", None)?;
        return Output::raw(&body);
    }
    let answer = context.request(&client, Method::Get, "/v2/harness", None)?;
    let components = answer["components"].as_array().cloned().unwrap_or_default();
    if let Some(wanted) = component
        && !components
            .iter()
            .any(|entry| entry["component"].as_str() == Some(wanted))
    {
        let known: Vec<String> = components
            .iter()
            .map(|entry| text(&entry["component"]))
            .collect();
        return Err(CliError {
            exit: exit::NOT_FOUND,
            code: None,
            message: output.render(&Msg::View(ViewMsg::NoComponent {
                name: sanitize_line(wanted),
                known: known.join(", "),
            })),
            causes: Vec::new(),
        });
    }
    if output.json {
        let entry = components
            .iter()
            .find(|entry| entry["component"].as_str() == component);
        return Output::data(&entry.cloned().unwrap_or(Value::Null));
    }
    let mut rows = vec![columns(&output.render(&Msg::View(ViewMsg::HarnessHeader)))];
    for entry in components
        .iter()
        .filter(|entry| component.is_none_or(|wanted| entry["component"].as_str() == Some(wanted)))
    {
        for item in entry["items"].as_array().into_iter().flatten() {
            rows.push(vec![
                text(&entry["component"]),
                text(&item["name"]),
                text(&item["ring"]),
                text(&item["domain"]),
                item["since_generation"]
                    .as_u64()
                    .map_or_else(|| "—".to_owned(), |n| n.to_string()),
                text(&item["source"]),
                text(&item["summary"]),
            ]);
        }
    }
    let mut lines = table(&rows).join("\n");
    lines.push('\n');
    Output::raw(lines.as_bytes())?;
    if let Some(generation) = answer["generation"].as_u64() {
        output.note(&Msg::View(ViewMsg::Generation { generation }));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_read_like_f05() {
        assert_eq!(thousands(3410), "3,410");
        assert_eq!(thousands(212), "212");
        assert_eq!(thousands(1_204_000), "1,204,000");
        assert_eq!(compact(950), "950");
        assert_eq!(compact(96_000), "96k");
        assert_eq!(compact(402_000), "402k");
        assert_eq!(compact(1_840_000), "1.84M");
        assert_eq!(compact(31_200_000), "31.2M");
        assert_eq!(compact(10_000_000), "10M");
        assert_eq!(compact(200_000_000), "200M");
        assert_eq!(dollars(3_120_000), "$3.12");
        assert_eq!(dollars(0), "$0.00");
        assert_eq!(dollars(5_000), "$0.01");
    }

    #[test]
    fn bars_fill_by_the_share_used() {
        let bar = |used: u64, limit: u64| with_bar(&Value::from(used), &Value::from(limit));
        assert_eq!(bar(1_840_000, 10_000_000), "1.84M/10M ██░░░░░░");
        assert_eq!(bar(0, 4_000_000), "0/4M ░░░░░░░░");
        assert_eq!(bar(5, 4), "5/4 ████████");
        assert_eq!(with_bar(&Value::from(7), &Value::Null), "7");
    }

    /// A limit near `u64::MAX` neither overflows nor wraps (#263 review).
    #[test]
    fn bars_take_any_limit() {
        let max = Value::from(u64::MAX);
        assert!(with_bar(&max, &max).ends_with("████████"));
        assert!(with_bar(&Value::from(1), &max).ends_with("█░░░░░░░"));
        assert!(with_bar(&Value::from(0), &max).ends_with("░░░░░░░░"));
    }
}
