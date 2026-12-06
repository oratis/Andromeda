//! `andromeda audit tail|query` (T10 §4.6.5): `GET /v2/audit` with F06
//! §3.4's parameters. `verify` and `export` are T10-14 (M2).
//!
//! - `tail -n N`: the newest N (descending, `limit = N`), printed oldest
//!   first. `-f` then long-polls `after_seq = n` (25 s) forever, starting
//!   from the answer's `tail_seq`; a daemon restart (unreachable, or the
//!   connection closed without an answer) is "no change", retried after
//!   1, 2, 5, then every 10 seconds with the same `after_seq`, so nothing
//!   is missed (F06 §3.4, T10 §4.10).
//! - `query`: newest first (`--before-seq N` goes on below N) unless
//!   `--after-seq N` (ascending from N) or `--reverse` (ascending from the
//!   oldest). One page; when more may match, a note says how to go on with
//!   the cursor `next` gives (#226: `before_seq` newest first, `after_seq`
//!   oldest first, shown only for a full page or a scan cut short).
//! - IDs are matched exactly (F06 §3.4): `--session`, `--call` and
//!   `--change` take the whole UUID, not the 8 characters lists show.
//! - `--since`/`--until` take RFC 3339 or `30s`, `15m`, `2h`, `3d` before
//!   now, sent as RFC 3339 UTC.
//! - Records are the harness's and the model's words as much as the
//!   kernel's: every field is sanitized for one line.

use std::time::Duration;

use chrono::{DateTime, Utc};
use clap::Subcommand;
use serde_json::Value;

use super::Context;
use crate::client::Method;
use crate::client::http::with_query;
use crate::failure::CliError;
use crate::messages::{AuditMsg, Msg};
use crate::output::{Output, sanitize_line, table};

/// `andromeda audit …`
#[derive(Debug, Subcommand)]
pub(crate) enum AuditCommand {
    /// The newest records; `-f` keeps printing new ones.
    Tail {
        /// How many of the newest records (1–1000).
        #[arg(short = 'n', default_value_t = 20, value_parser = clap::value_parser!(u16).range(1..=1000))]
        count: u16,
        /// Keep printing records as they are written.
        #[arg(short = 'f', long)]
        follow: bool,
    },
    /// Records matching every filter given (F06 §3.4).
    Query(Box<QueryArgs>),
}

#[derive(Debug, clap::Args)]
pub(crate) struct QueryArgs {
    /// From this time on: RFC 3339, or `15m`, `2h`, `3d` ago.
    #[arg(long, value_name = "TIME", value_parser = time)]
    since: Option<String>,
    /// Before this time: RFC 3339, or `15m`, `2h`, `3d` ago.
    #[arg(long, value_name = "TIME", value_parser = time)]
    until: Option<String>,
    /// An event name, or a prefix ending in `.*` (`call.*`); repeatable,
    /// any of them matches.
    #[arg(long = "kind", value_name = "GLOB")]
    kinds: Vec<String>,
    /// Only this principal's records (operator, harness, kernel, host, …).
    #[arg(long, value_name = "P")]
    principal: Option<String>,
    /// The whole session ID (matched exactly).
    #[arg(long, value_name = "ID", value_parser = whole_id)]
    session: Option<String>,
    /// The whole call ID (matched exactly).
    #[arg(long, value_name = "ID", value_parser = whole_id)]
    call: Option<String>,
    /// The whole change ID (matched exactly).
    #[arg(long, value_name = "ID", value_parser = whole_id)]
    change: Option<String>,
    #[arg(long, value_name = "N")]
    generation: Option<u64>,
    /// Records after this sequence number, oldest first.
    #[arg(long, value_name = "N", conflicts_with = "reverse")]
    after_seq: Option<u64>,
    /// Records before this sequence number, newest first (the next page).
    #[arg(long, value_name = "N", conflicts_with_all = ["reverse", "after_seq"])]
    before_seq: Option<u64>,
    /// At most this many records (1–1000; the daemon's default is 100).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=1000))]
    limit: Option<u16>,
    /// Oldest first, from the beginning of the log.
    #[arg(long)]
    reverse: bool,
}

pub(crate) fn run(context: &Context, command: &AuditCommand) -> Result<(), CliError> {
    match command {
        AuditCommand::Tail { count, follow } => tail(context, *count, *follow),
        AuditCommand::Query(args) => query(context, args),
    }
}

/// A whole ID (`8-4-4-4-12` hex): F06 §3.4 matches IDs exactly, so the 8
/// characters a list shows would match nothing (#261 review).
fn whole_id(text: &str) -> Result<String, String> {
    let shaped = text.len() == 36
        && text.char_indices().all(|(index, c)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
    if shaped {
        Ok(text.to_ascii_lowercase())
    } else {
        Err(
            "IDs are matched exactly: give the whole 36-character ID (lists show its first \
             8; `--json` shows all of it)"
                .to_owned(),
        )
    }
}

/// `30s`, `15m`, `2h`, `3d` ago, or an RFC 3339 time; as RFC 3339 UTC.
pub(crate) fn time(text: &str) -> Result<String, String> {
    time_at(text, Utc::now())
}

fn time_at(text: &str, now: DateTime<Utc>) -> Result<String, String> {
    let invalid = || "expected RFC 3339 (2026-12-03T15:00:00Z) or 30s, 15m, 2h, 3d".to_owned();
    if let Ok(at) = DateTime::parse_from_rfc3339(text) {
        // Fractions kept: `until` is exclusive, and a dropped half second
        // would leave its records out (#261 review).
        return Ok(at
            .with_timezone(&Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true));
    }
    // By character: `15分` must be a usage error, not a panic (#261 review).
    let (split, _) = text.char_indices().last().ok_or_else(invalid)?;
    let (number, unit) = text.split_at(split);
    let amount: i64 = number
        .parse()
        .ok()
        .filter(|amount| *amount >= 0 && !number.starts_with('+'))
        .ok_or_else(invalid)?;
    let seconds = match unit {
        "s" => Some(amount),
        "m" => amount.checked_mul(60),
        "h" => amount.checked_mul(3600),
        "d" => amount.checked_mul(86_400),
        _ => None,
    }
    .ok_or_else(invalid)?;
    let at = chrono::TimeDelta::try_seconds(seconds)
        .and_then(|delta| now.checked_sub_signed(delta))
        .ok_or_else(invalid)?;
    Ok(at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

/// The least time between two polls of `tail -f` that found nothing.
const MIN_POLL: Duration = Duration::from_secs(1);

/// The daemon's page size when `--limit` is not given (F06 §3.4).
const DEFAULT_LIMIT: usize = 100;

/// `andromeda audit tail [-n N] [-f]`.
fn tail(context: &Context, count: u16, follow: bool) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let count = count.to_string();
    let path = with_query("/v2/audit", &[("limit", Some(count.as_str()))]);
    if output.json && !follow {
        let body = context.request_raw(&client, Method::Get, &path, None)?;
        return Output::raw(&body);
    }
    let answer = context.request(&client, Method::Get, &path, None)?;
    let mut newest = records(&answer);
    newest.reverse();
    print(output, &newest)?;
    if !follow {
        return Ok(());
    }
    let mut after = answer["tail_seq"]
        .as_u64()
        .or_else(|| {
            newest
                .iter()
                .filter_map(|record| record["seq"].as_u64())
                .max()
        })
        .unwrap_or(0);
    let mut failures = 0_usize;
    loop {
        let after_text = after.to_string();
        let path = with_query("/v2/audit", &[("after_seq", Some(after_text.as_str()))]);
        let asked = std::time::Instant::now();
        match client.long_poll(&path, Duration::from_secs(25)) {
            Ok(answer) => {
                failures = 0;
                let new = records(&answer);
                print(output, &new)?;
                // A daemon that answers an empty poll at once must not be
                // asked again in a tight loop (#261 review).
                if new.is_empty() {
                    std::thread::sleep(MIN_POLL.saturating_sub(asked.elapsed()));
                }
                after = answer["next"]["after_seq"]
                    .as_u64()
                    .or_else(|| new.iter().filter_map(|record| record["seq"].as_u64()).max())
                    .map_or(after, |next| next.max(after));
            }
            Err(error) if error.may_be_restart() => {
                let seconds = [1, 2, 5, 10][failures.min(3)];
                failures += 1;
                output.note(&Msg::Audit(AuditMsg::Reconnecting { seconds }));
                std::thread::sleep(Duration::from_secs(seconds));
            }
            Err(error) => return Err(CliError::from_client(&error, &client, output)),
        }
    }
}

/// `andromeda audit query …`.
fn query(context: &Context, args: &QueryArgs) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let generation = args.generation.map(|n| n.to_string());
    let after = if args.reverse {
        Some("0".to_owned())
    } else {
        args.after_seq.map(|n| n.to_string())
    };
    let before = args.before_seq.map(|n| n.to_string());
    let limit = args.limit.map(|n| n.to_string());
    let mut pairs: Vec<(&str, Option<&str>)> = vec![
        ("since", args.since.as_deref()),
        ("until", args.until.as_deref()),
    ];
    pairs.extend(args.kinds.iter().map(|kind| ("kind", Some(kind.as_str()))));
    pairs.extend([
        ("principal", args.principal.as_deref()),
        ("session", args.session.as_deref()),
        ("call", args.call.as_deref()),
        ("change", args.change.as_deref()),
        ("generation", generation.as_deref()),
        ("after_seq", after.as_deref()),
        ("before_seq", before.as_deref()),
        ("limit", limit.as_deref()),
    ]);
    let path = with_query("/v2/audit", &pairs);
    if output.json {
        let body = context.request_raw(&client, Method::Get, &path, None)?;
        return Output::raw(&body);
    }
    let answer = context.request(&client, Method::Get, &path, None)?;
    let found = records(&answer);
    if found.is_empty() {
        output.note(&Msg::Audit(AuditMsg::NoRecords));
    }
    print(output, &found)?;
    if answer["scanned_limit_hit"] == Value::Bool(true) {
        output.note(&Msg::Audit(AuditMsg::ScanLimitHit));
    }
    // #226: oldest first, `next.after_seq` is the last record read, even
    // when nothing more matches, so it is offered only for a full page or
    // a scan cut short; newest first, `next.before_seq` is there only when
    // more may follow.
    let next = &answer["next"];
    let full = found.len() >= args.limit.map_or(DEFAULT_LIMIT, usize::from);
    let cut = answer["scanned_limit_hit"] == Value::Bool(true);
    let more = match (next["after_seq"].as_u64(), next["before_seq"].as_u64()) {
        (Some(after_seq), _) if full || cut => Some(AuditMsg::More {
            after_seq: Some(after_seq),
            before_seq: None,
        }),
        (None, Some(before_seq)) => Some(AuditMsg::More {
            after_seq: None,
            before_seq: Some(before_seq),
        }),
        _ => None,
    };
    if let Some(more) = more {
        output.note(&Msg::Audit(more));
    }
    Ok(())
}

fn records(answer: &Value) -> Vec<Value> {
    answer["records"].as_array().cloned().unwrap_or_default()
}

/// One line per record: sequence, time, principal, kind, the call (or
/// session, or change) by its first 8 characters, and the summary with
/// the decision when there is one.
fn print(output: Output, records: &[Value]) -> Result<(), CliError> {
    if records.is_empty() {
        return Ok(());
    }
    if output.json {
        let mut lines = String::new();
        for record in records {
            lines.push_str(&record.to_string());
            lines.push('\n');
        }
        return Output::raw(lines.as_bytes());
    }
    let text = |value: &Value| value.as_str().map_or_else(|| "—".to_owned(), sanitize_line);
    let rows: Vec<Vec<String>> = records
        .iter()
        .map(|record| {
            let id = ["call", "session", "change"]
                .iter()
                .find_map(|key| record[*key].as_str())
                .map_or_else(
                    || "—".to_owned(),
                    |id| sanitize_line(&id.chars().take(8).collect::<String>()),
                );
            let mut summary = text(&record["summary"]);
            if let Some(effect) = record["data"]["effect"].as_str() {
                summary = format!("{summary} → {}", sanitize_line(effect));
            }
            vec![
                record["seq"]
                    .as_u64()
                    .map_or_else(|| "?".to_owned(), |seq| seq.to_string()),
                record["ts"]
                    .as_str()
                    .and_then(|ts| ts.parse::<DateTime<Utc>>().ok())
                    .map_or_else(
                        || text(&record["ts"]),
                        |at| at.format("%Y-%m-%d %H:%M:%SZ").to_string(),
                    ),
                text(&record["principal"]),
                text(&record["kind"]),
                id,
                summary,
            ]
        })
        .collect();
    let mut lines = table(&rows).join("\n");
    lines.push('\n');
    // Every cell is sanitized above.
    Output::raw(lines.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_rfc_3339_or_an_amount_ago() {
        let now: DateTime<Utc> = "2026-12-03T15:21:44Z".parse().unwrap();
        for (text, expected) in [
            ("15m", "2026-12-03T15:06:44Z"),
            ("2h", "2026-12-03T13:21:44Z"),
            ("3d", "2026-11-30T15:21:44Z"),
            ("30s", "2026-12-03T15:21:14Z"),
            ("0m", "2026-12-03T15:21:44Z"),
            ("2026-12-03T16:00:00+01:00", "2026-12-03T15:00:00Z"),
            ("2026-12-03T15:00:00.5Z", "2026-12-03T15:00:00.500Z"),
        ] {
            assert_eq!(time_at(text, now).as_deref(), Ok(expected), "{text}");
        }
        for text in [
            "",
            "m",
            "15",
            "15w",
            "-5m",
            "+5m",
            "1.5h",
            "2026-12-03",
            "15 m",
            "99999999999999d",
            "15分",
            "5é",
            "時",
        ] {
            assert!(time_at(text, now).is_err(), "{text}");
        }
    }
}
