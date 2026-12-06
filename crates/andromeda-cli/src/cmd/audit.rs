//! `andromeda audit tail|query|verify|export` (T10 §4.6.5): `GET
//! /v2/audit` with F06 §3.4's parameters, and the export of F06 §3.6.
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
//! - `verify` (T10-14, F06 §3.5): online, it streams `POST
//!   /v2/audit/export` as NDJSON without `kinds` and checks it line by line
//!   ([`super::chain`]), then compares its end with andromedad's: the next
//!   record must chain to it, or, with none, `GET /v2/health`'s audit tail
//!   must be it. `--from-seq N` exports from `N - 1`, whose hash starts the
//!   chain. `--file` checks an export on disk, without the tail. Problems
//!   exit 8; an export that breaks off is an error, not a verdict.
//! - `export` (T10-14, F06 §3.6): to `-` (stdout) or a new file (created
//!   0600, never over an existing one), as it arrives, never onto a
//!   terminal (the records hold the harness's and the model's words
//!   unescaped). An NDJSON export must
//!   end with its end line, which must match what came; a CSV export must
//!   end its framing. A file left by a failed export is removed, so a file
//!   that exists is whole.

use std::fs::OpenOptions;
use std::io::{BufRead as _, BufReader, BufWriter, IsTerminal as _, Read as _, Write};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use clap::Subcommand;
use serde_json::{Value, json};

use super::Context;
use super::chain::{Problem, Report, Verifier};
use crate::client::http::with_query;
use crate::client::stream::CopyError;
use crate::client::{Client, Method};
use crate::failure::{CliError, exit};
use crate::messages::{AuditMsg, ChainProblem, Msg};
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
    /// Check the hash chain (F06 §3.5): andromedad's log, or an export.
    Verify(VerifyArgs),
    /// Write the log, or a selection of it, to a new file or stdout.
    Export(ExportArgs),
}

#[derive(Debug, clap::Args)]
pub(crate) struct VerifyArgs {
    /// From this sequence number on (the record before it starts the
    /// chain).
    #[arg(long, value_name = "N", conflicts_with = "file",
          value_parser = clap::value_parser!(u64).range(1..))]
    from_seq: Option<u64>,
    /// Up to this sequence number.
    #[arg(long, value_name = "N", conflicts_with = "file",
          value_parser = clap::value_parser!(u64).range(1..))]
    to_seq: Option<u64>,
    /// Check this NDJSON export instead of andromedad's log.
    #[arg(long, value_name = "PATH")]
    file: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
pub(crate) struct ExportArgs {
    /// A new file to write, or `-` for stdout.
    #[arg(value_name = "PATH|-")]
    path: PathBuf,
    #[arg(long, value_enum, default_value_t = Format::Ndjson)]
    format: Format,
    /// From this time on: RFC 3339, or `15m`, `2h`, `3d` ago.
    #[arg(long, value_name = "TIME", value_parser = time)]
    since: Option<String>,
    /// Before this time: RFC 3339, or `15m`, `2h`, `3d` ago.
    #[arg(long, value_name = "TIME", value_parser = time)]
    until: Option<String>,
    /// Only these events (a name, or a prefix like `call.*`); repeatable.
    /// The result is a selection, whose chain cannot be verified.
    #[arg(long = "kind", value_name = "GLOB")]
    kinds: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Format {
    Ndjson,
    Csv,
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
        AuditCommand::Verify(args) => verify(context, args),
        AuditCommand::Export(args) => export(context, args),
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
fn time(text: &str) -> Result<String, String> {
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

fn failed(output: Output, exit: u8, message: AuditMsg) -> CliError {
    CliError {
        exit,
        code: None,
        message: output.render(&Msg::Audit(message)),
        causes: Vec::new(),
    }
}

/// `andromeda audit verify [--from-seq N] [--to-seq M] [--file PATH]`.
fn verify(context: &Context, args: &VerifyArgs) -> Result<(), CliError> {
    let output = context.output;
    if let (Some(from), Some(to)) = (args.from_seq, args.to_seq)
        && from > to
    {
        return Err(failed(output, exit::USAGE, AuditMsg::FromAfterTo));
    }
    let report = match &args.file {
        Some(path) => verify_file(output, path)?,
        None => verify_online(context, args)?,
    };
    present(output, &report)?;
    if report.ok {
        return Ok(());
    }
    let problems = report.problems.len() as u64 + report.more_problems;
    Err(failed(
        output,
        exit::CHECK_FAILED,
        AuditMsg::VerifyFailed { problems },
    ))
}

/// The online check: the export, then the tail.
fn verify_online(context: &Context, args: &VerifyArgs) -> Result<Report, CliError> {
    let output = context.output;
    let client = context.client();
    let start = args.from_seq.filter(|from| *from > 1);
    let mut body = json!({"format": "ndjson"});
    if let Some(from) = start {
        body["from_seq"] = json!(from - 1);
    }
    if let Some(to) = args.to_seq {
        body["to_seq"] = json!(to);
    }
    let fail = |error| CliError::from_client(&error, &client, output);
    let mut stream = client
        .stream_raw(Method::Post, "/v2/audit/export", Some(&body))
        .map_err(fail)?;
    let mut verifier = Verifier::new(start);
    while let Some(line) = stream.next_line() {
        verifier.line(&line.map_err(fail)?);
    }
    let mut report = verifier.finish();
    // Only a whole export has an end to compare.
    let whole = !report
        .problems
        .iter()
        .any(|problem| problem.code.of_export());
    if let (true, Some(seq), Some(hash)) = (whole, report.last_seq, report.last_hash.clone()) {
        match tail_check(context, &client, seq, &hash)? {
            Tail::Unknown => {}
            Tail::Matches => report.checks.tail_matches_daemon = Some(true),
            Tail::Mismatch(problem) => {
                report.checks.tail_matches_daemon = Some(false);
                report.add(problem);
            }
        }
    }
    Ok(report)
}

/// How the chain read ends against andromedad's log.
enum Tail {
    /// andromedad does not say where its log ends.
    Unknown,
    Matches,
    Mismatch(Problem),
}

impl Tail {
    fn of(mismatch: Option<Problem>) -> Self {
        mismatch.map_or(Self::Matches, Self::Mismatch)
    }
}

/// Whether the chain read ends where andromedad's does (F06 §3.5).
fn tail_check(
    context: &Context,
    client: &Client,
    last_seq: u64,
    last_hash: &str,
) -> Result<Tail, CliError> {
    let mismatch = |seq, expected: &str, actual: Option<&str>| Problem {
        code: ChainProblem::TailMismatch,
        seq: Some(seq),
        line: None,
        expected: Some(expected.to_owned()),
        actual: Some(actual.unwrap_or("—").to_owned()),
    };
    let after = last_seq.to_string();
    let next = with_query(
        "/v2/audit",
        &[("after_seq", Some(after.as_str())), ("limit", Some("1"))],
    );
    // Records written meanwhile move the daemon's tail on: look again.
    for _ in 0..3 {
        let answer = context.request(client, Method::Get, &next, None)?;
        if let Some(record) = answer["records"].get(0) {
            let prev = record["prev"].as_str();
            let seq = record["seq"].as_u64().unwrap_or(last_seq + 1);
            return Ok(Tail::of(
                (seq != last_seq + 1 || prev != Some(last_hash))
                    .then(|| mismatch(seq, last_hash, prev)),
            ));
        }
        let health = context.request(client, Method::Get, "/v2/health", None)?;
        let audit = &health["audit"];
        let Some(tail_seq) = audit["tail_seq"].as_u64() else {
            context.output.note(&Msg::Audit(AuditMsg::TailUnknown));
            return Ok(Tail::Unknown);
        };
        if tail_seq > last_seq {
            continue;
        }
        let tail_hash = audit["tail_hash"].as_str();
        return Ok(Tail::of(
            (tail_seq != last_seq || tail_hash != Some(last_hash))
                .then(|| mismatch(tail_seq, last_hash, tail_hash)),
        ));
    }
    Ok(Tail::Mismatch(mismatch(last_seq + 1, last_hash, None)))
}

/// `--file`: an export on disk, read line by line.
fn verify_file(output: Output, path: &Path) -> Result<Report, CliError> {
    let unreadable = |error: std::io::Error| {
        failed(
            output,
            exit::RUNTIME,
            AuditMsg::FileUnreadable {
                error: sanitize_line(&error.to_string()),
            },
        )
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
        .open(path)
        .map_err(unreadable)?;
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err(unreadable(std::io::Error::other("not a regular file")));
    }
    let mut reader = BufReader::new(file);
    let mut verifier = Verifier::new(None);
    let limit = crate::client::stream::MAX_LINE_BYTES as u64 + 1;
    loop {
        let mut line = Vec::new();
        let read = (&mut reader)
            .take(limit)
            .read_until(b'\n', &mut line)
            .map_err(unreadable)?;
        if read == 0 {
            break;
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        } else if line.len() as u64 >= limit {
            return Err(unreadable(std::io::Error::other(
                "a line is longer than 8 MiB",
            )));
        }
        verifier.line(&line);
    }
    Ok(verifier.finish())
}

/// A hash or other long value, shortened for a terminal.
fn short(value: &str) -> String {
    if value.chars().count() > 20 {
        format!("{}…", value.chars().take(16).collect::<String>())
    } else {
        value.to_owned()
    }
}

fn present(output: Output, report: &Report) -> Result<(), CliError> {
    if output.json {
        return Output::data(report);
    }
    let line = |message| output.line(&Msg::Audit(message));
    line(AuditMsg::VerifyRecords {
        records: report.records,
        first_seq: report.first_seq,
        last_seq: report.last_seq,
        anchored: report.anchored,
    })?;
    line(AuditMsg::VerifyChecks {
        seq_continuous: report.checks.seq_continuous,
        chain_intact: report.checks.chain_intact,
        tail: report.checks.tail_matches_daemon,
    })?;
    for problem in &report.problems {
        line(AuditMsg::VerifyProblem {
            problem: problem.code,
            seq: problem.seq,
            line: problem.line,
            expected: problem
                .expected
                .as_deref()
                .map(sanitize_line)
                .map(|text| short(&text)),
            actual: problem
                .actual
                .as_deref()
                .map(sanitize_line)
                .map(|text| short(&text)),
        })?;
    }
    if report.more_problems > 0 {
        line(AuditMsg::VerifyMore {
            count: report.more_problems,
        })?;
    }
    for warning in &report.warnings {
        line(match warning.code {
            "ts_regression" => AuditMsg::TimeWentBack {
                count: warning.count,
            },
            _ => AuditMsg::UnknownKinds {
                count: warning.count,
            },
        })?;
    }
    if let (Some(seq), Some(hash)) = (report.last_seq, &report.last_hash) {
        line(AuditMsg::VerifyTail {
            seq,
            hash: hash.clone(),
        })?;
    }
    if report.ok {
        line(AuditMsg::VerifyPassed)?;
    }
    Ok(())
}

/// `andromeda audit export <PATH|-> [--format …] [--since …] [--until …]
/// [--kind …]…`.
fn export(context: &Context, args: &ExportArgs) -> Result<(), CliError> {
    let output = context.output;
    let to_stdout = args.path.as_os_str() == "-";
    // Records carry the harness's and the model's words, written as they
    // are: JSON escapes C0 controls but not C1 or bidi ones, and CSV
    // escapes none. Never onto a terminal.
    if to_stdout && std::io::stdout().is_terminal() {
        return Err(failed(output, exit::USAGE, AuditMsg::ExportToTerminal));
    }
    let shown = sanitize_line(&args.path.display().to_string());
    // The file first: a path that cannot be written costs no audit record.
    let file = if to_stdout {
        None
    } else {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&args.path)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    failed(
                        output,
                        exit::USAGE,
                        AuditMsg::ExportExists {
                            path: shown.clone(),
                        },
                    )
                } else {
                    failed(
                        output,
                        exit::RUNTIME,
                        AuditMsg::ExportWriteFailed {
                            error: sanitize_line(&error.to_string()),
                        },
                    )
                }
            })?;
        Some(file)
    };
    let written = match &file {
        Some(file) => write_export(context, args, &mut BufWriter::new(file), Some(file)),
        None => write_export(
            context,
            args,
            &mut BufWriter::new(std::io::stdout().lock()),
            None,
        ),
    };
    let summary = match written {
        Ok(summary) => summary,
        Err(mut error) => {
            if file.is_some() && std::fs::remove_file(&args.path).is_ok() {
                error.message = format!(
                    "{} {}",
                    error.message,
                    output.render(&Msg::Audit(AuditMsg::PartialRemoved))
                );
            }
            return Err(error);
        }
    };
    if !args.kinds.is_empty() {
        output.note(&Msg::Audit(AuditMsg::ExportSelection));
    }
    if to_stdout {
        return Ok(());
    }
    if output.json {
        let mut data = json!({"path": args.path, "format": args.format, "bytes": summary.bytes});
        if let Some(report) = &summary.report {
            data["records"] = json!(report.records);
            data["first_seq"] = json!(report.first_seq);
            data["last_seq"] = json!(report.last_seq);
            data["last_hash"] = json!(report.last_hash);
        }
        return Output::data(&data);
    }
    output.line(&Msg::Audit(match &summary.report {
        Some(report) => AuditMsg::ExportedRecords {
            records: report.records,
            first_seq: report.first_seq,
            last_seq: report.last_seq,
            path: shown,
        },
        None => AuditMsg::ExportedBytes {
            bytes: summary.bytes,
            path: shown,
        },
    }))
}

impl serde::Serialize for Format {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match self {
            Self::Ndjson => "ndjson",
            Self::Csv => "csv",
        })
    }
}

/// What an export wrote: its bytes, and for NDJSON what the records were.
struct Written {
    bytes: u64,
    report: Option<Report>,
}

/// Streams the export into `out`; `file`, when it is one, is synced.
fn write_export(
    context: &Context,
    args: &ExportArgs,
    out: &mut dyn Write,
    file: Option<&std::fs::File>,
) -> Result<Written, CliError> {
    let output = context.output;
    let client = context.client();
    let mut body = json!({"format": args.format, "kinds": args.kinds});
    if let Some(since) = &args.since {
        body["since"] = json!(since);
    }
    if let Some(until) = &args.until {
        body["until"] = json!(until);
    }
    let write_failed = |error: std::io::Error| {
        failed(
            output,
            exit::RUNTIME,
            AuditMsg::ExportWriteFailed {
                error: sanitize_line(&error.to_string()),
            },
        )
    };
    let fail = |error| CliError::from_client(&error, &client, output);
    let mut stream = client
        .stream_raw(Method::Post, "/v2/audit/export", Some(&body))
        .map_err(fail)?;
    let written = match args.format {
        Format::Csv => {
            let bytes = stream.copy_to(out).map_err(|error| match error {
                CopyError::Write(error) => write_failed(error),
                CopyError::Stream(error) => fail(error),
            })?;
            Written {
                bytes,
                report: None,
            }
        }
        Format::Ndjson => {
            let mut verifier = Verifier::new(None);
            let mut bytes = 0;
            while let Some(line) = stream.next_line() {
                let line = line.map_err(fail)?;
                out.write_all(&line).map_err(write_failed)?;
                out.write_all(b"\n").map_err(write_failed)?;
                bytes += line.len() as u64 + 1;
                verifier.line(&line);
            }
            let report = verifier.exported().map_err(|problem| {
                failed(
                    output,
                    exit::RUNTIME,
                    AuditMsg::ExportIncomplete {
                        problem: problem.code,
                    },
                )
            })?;
            Written {
                bytes,
                report: Some(report),
            }
        }
    };
    out.flush().map_err(write_failed)?;
    if let Some(file) = file {
        file.sync_all().map_err(write_failed)?;
    }
    Ok(written)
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
