//! `andromeda gen list|show|diff|rollback|pin|unpin|mark-good` (T10 §4.6.4,
//! T10-13): the generations of T08 §4.10–§4.11.
//!
//! - `list`: `GET /v2/generations?limit=N`, newest first. `*` marks the
//!   current generation. The source is the change (its first 8
//!   characters, with the proposer), the rolled-back-to generation, the
//!   factory, a drift adoption or a factory update. The marks say "pending
//!   review" (`tainted`), "pinned" and "good".
//! - `show N`: `GET /v2/generations/{n}`: its meta and its manifest entries.
//! - `diff A B`: `GET /v2/generations/{a}/diff/{b}`, the preview's `files`
//!   (T08 §4.11): unified diffs for text, size and digest for binaries.
//! - `rollback (N | --previous | --last-good)`: says what changes (the diff
//!   from the current generation to the target), asks unless `--yes` (no
//!   terminal and no `--yes` is refused), then `POST
//!   /v2/generations/rollback {"to": N}`. A new generation is made; numbers
//!   never go back (T08 §4.10). `--previous` is the current generation's
//!   parent; `--last-good` is the `good` pointer.
//! - `pin`, `unpin`, `mark-good [N]` (the current one by default): `POST
//!   /v2/generations/{n}/…`.
//!
//! Every text that came from andromedad is sanitized: titles and file
//! names for one line, diffs line by line.

use std::io::{BufRead as _, IsTerminal as _, Read as _, Write as _};

use chrono::{DateTime, Utc};
use clap::Subcommand;
use serde_json::{Value, json};

use super::Context;
use crate::client::Method;
use crate::client::http::with_query;
use crate::failure::{CliError, exit};
use crate::messages::{GenMsg, GenSource, Msg};
use crate::output::{Output, sanitize, sanitize_line, table};

/// `andromeda gen …`
#[derive(Debug, Subcommand)]
pub(crate) enum GenCommand {
    /// The generations, newest first.
    List {
        /// At most this many (the daemon's default otherwise).
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=1000))]
        limit: Option<u16>,
    },
    /// One generation: where it came from, its checks and its files.
    Show {
        #[arg(value_name = "N")]
        generation: u64,
    },
    /// What changes from generation A to generation B.
    Diff {
        #[arg(value_name = "A")]
        from: u64,
        #[arg(value_name = "B")]
        to: u64,
    },
    /// Make a new generation with an earlier one's content (operator).
    Rollback {
        /// The generation whose content to restore.
        #[arg(value_name = "N", required_unless_present_any = ["previous", "last_good"],
              conflicts_with_all = ["previous", "last_good"])]
        generation: Option<u64>,
        /// The current generation's parent.
        #[arg(long, conflicts_with = "last_good")]
        previous: bool,
        /// The generation last marked good.
        #[arg(long)]
        last_good: bool,
    },
    /// Keep a generation from being cleaned up (operator).
    Pin {
        #[arg(value_name = "N")]
        generation: u64,
    },
    /// Let a pinned generation be cleaned up again (operator).
    Unpin {
        #[arg(value_name = "N")]
        generation: u64,
    },
    /// Mark a generation good, the current one by default; clears "pending
    /// review" (operator).
    MarkGood {
        #[arg(value_name = "N")]
        generation: Option<u64>,
    },
}

pub(crate) fn run(context: &Context, command: &GenCommand) -> Result<(), CliError> {
    match command {
        GenCommand::List { limit } => list(context, *limit),
        GenCommand::Show { generation } => show(context, *generation),
        GenCommand::Diff { from, to } => diff(context, *from, *to),
        GenCommand::Rollback {
            generation,
            previous,
            last_good,
        } => rollback(context, *generation, *previous, *last_good),
        GenCommand::Pin { generation } => mark(context, *generation, "pin"),
        GenCommand::Unpin { generation } => mark(context, *generation, "unpin"),
        GenCommand::MarkGood { generation } => {
            let generation = if let Some(generation) = generation {
                *generation
            } else {
                let client = context.client();
                let answer = context.request(&client, Method::Get, &list_path(Some(1)), None)?;
                pointer(&answer, "current")
                    .ok_or_else(|| failed(context.output, exit::NOT_FOUND, GenMsg::NoCurrent))?
            };
            mark(context, generation, "mark-good")
        }
    }
}

fn failed(output: Output, exit: u8, message: GenMsg) -> CliError {
    CliError {
        exit,
        code: None,
        message: output.render(&Msg::Gen(message)),
        causes: Vec::new(),
    }
}

fn list_path(limit: Option<u16>) -> String {
    let limit = limit.map(|limit| limit.to_string());
    with_query("/v2/generations", &[("limit", limit.as_deref())])
}

fn pointer(answer: &Value, name: &str) -> Option<u64> {
    answer[name].as_u64()
}

/// `2026-12-03 15:20 UTC`, or the text itself (sanitized) when it is not a
/// time.
fn time(value: &Value) -> String {
    value
        .as_str()
        .and_then(|text| text.parse::<DateTime<Utc>>().ok())
        .map_or_else(
            || value.as_str().map_or_else(|| "—".to_owned(), sanitize_line),
            |at| at.format("%Y-%m-%d %H:%M UTC").to_string(),
        )
}

fn source(meta: &Value) -> GenSource {
    let source = &meta["source"];
    match source["type"].as_str() {
        Some("change") => GenSource::Change {
            change: source["change"]
                .as_str()
                .map(|id| sanitize_line(&id.chars().take(8).collect::<String>()))
                .unwrap_or_default(),
            proposer: meta["proposer"].as_str().map(sanitize_line),
        },
        Some("rollback") => GenSource::Rollback {
            to: source["to"].as_u64(),
        },
        Some("factory") => GenSource::Factory,
        Some("drift") => GenSource::Drift,
        Some("factory_update") => GenSource::FactoryUpdate,
        other => GenSource::Other {
            kind: other.map(sanitize_line),
        },
    }
}

/// `andromeda gen list [--limit N]`.
fn list(context: &Context, limit: Option<u16>) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let path = list_path(limit);
    if output.json {
        let body = context.request_raw(&client, Method::Get, &path, None)?;
        return Output::raw(&body);
    }
    let answer = context.request(&client, Method::Get, &path, None)?;
    let current = pointer(&answer, "current");
    let good = pointer(&answer, "good");
    let pinned: Vec<u64> = answer["pinned"]
        .as_array()
        .map(|list| list.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default();
    let render = |message: GenMsg| output.render(&Msg::Gen(message));
    let mut rows = vec![
        render(GenMsg::ListColumns)
            .split('\t')
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    ];
    let generations = answer["generations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for meta in &generations {
        let number = meta["generation"].as_u64();
        rows.push(vec![
            if number.is_some() && number == current {
                "*".to_owned()
            } else {
                String::new()
            },
            number.map_or_else(|| "?".to_owned(), |n| n.to_string()),
            time(&meta["created_at"]),
            render(GenMsg::Source(source(meta))),
            render(GenMsg::Verified {
                ok: meta["verify"]["ok"].as_bool(),
            }),
            render(GenMsg::Marks {
                tainted: meta["tainted"] == true,
                pinned: number.is_some_and(|n| pinned.contains(&n)),
                good: number.is_some() && number == good,
            }),
        ]);
    }
    if generations.is_empty() {
        output.note(&Msg::Gen(GenMsg::NoGenerations));
        return Ok(());
    }
    let mut text = table(&rows).join("\n");
    text.push('\n');
    Output::raw(text.as_bytes())
}

/// `andromeda gen show N`.
fn show(context: &Context, generation: u64) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let path = format!("/v2/generations/{generation}");
    if output.json {
        let body = context.request_raw(&client, Method::Get, &path, None)?;
        return Output::raw(&body);
    }
    let answer = context.request(&client, Method::Get, &path, None)?;
    // `meta.json` plus the manifest entries (T08 §4.11); a bare meta too.
    let meta = if answer["meta"].is_object() {
        &answer["meta"]
    } else {
        &answer
    };
    let render = |message: GenMsg| output.render(&Msg::Gen(message));
    let mut lines = vec![
        render(GenMsg::ShowTitle {
            generation,
            title: meta["title"].as_str().map(sanitize_line),
        }),
        render(GenMsg::ShowFacts {
            parent: meta["parent"].as_u64(),
            created: time(&meta["created_at"]),
            source: render(GenMsg::Source(source(meta))),
            tainted: meta["tainted"] == true,
            good_since: meta["marked_good_at"]
                .as_str()
                .map(|_| time(&meta["marked_good_at"])),
        }),
    ];
    if let Some(checks) = meta["verify"]["checks"].as_array() {
        for check in checks {
            lines.push(render(GenMsg::Check {
                name: check["name"]
                    .as_str()
                    .map_or_else(|| "?".to_owned(), sanitize_line),
                ok: check["ok"] == true,
                ms: check["ms"].as_u64(),
            }));
        }
    } else {
        lines.push(render(GenMsg::Verified { ok: None }));
    }
    let entries = answer["entries"].as_array().cloned().unwrap_or_default();
    if !entries.is_empty() {
        let mut rows = vec![
            render(GenMsg::EntryColumns)
                .split('\t')
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        ];
        let text = |value: &Value| value.as_str().map_or_else(|| "—".to_owned(), sanitize_line);
        for entry in &entries {
            rows.push(vec![
                text(&entry["domain"]),
                text(&entry["path"]),
                text(&entry["mode"]),
                entry["sha256"].as_str().map_or_else(
                    || "—".to_owned(),
                    |sha| sanitize_line(&sha.chars().take(12).collect::<String>()),
                ),
            ]);
        }
        lines.push(String::new());
        lines.extend(table(&rows));
    }
    let mut text = lines.join("\n");
    text.push('\n');
    Output::raw(text.as_bytes())
}

/// The lines of a `files` list (T08 §4.11): a header per file, then its
/// diff (each line sanitized) or its size and digest.
pub(crate) fn file_lines(output: Output, files: &[Value]) -> Vec<String> {
    let render = |message: GenMsg| output.render(&Msg::Gen(message));
    let text = |value: &Value| value.as_str().map_or_else(|| "?".to_owned(), sanitize_line);
    let mut lines = Vec::new();
    for file in files {
        lines.push(render(GenMsg::File {
            domain: text(&file["domain"]),
            path: text(&file["path"]),
            op: text(&file["op"]),
        }));
        if file["is_text"] == true {
            if let Some(diff) = file["diff"].as_str() {
                lines.extend(diff.lines().map(|line| sanitize(line).replace('\n', " ")));
            }
            if file["truncated"] == true {
                lines.push(render(GenMsg::DiffCut));
            }
        } else {
            lines.push(render(GenMsg::Binary {
                size: file["size"].as_u64(),
                sha256: file["sha256"]
                    .as_str()
                    .map(|sha| sanitize_line(&sha.chars().take(12).collect::<String>())),
            }));
        }
    }
    lines
}

/// `andromeda gen diff A B`.
fn diff(context: &Context, from: u64, to: u64) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let path = format!("/v2/generations/{from}/diff/{to}");
    if output.json {
        let body = context.request_raw(&client, Method::Get, &path, None)?;
        return Output::raw(&body);
    }
    let answer = context.request(&client, Method::Get, &path, None)?;
    let files = answer["files"].as_array().cloned().unwrap_or_default();
    if files.is_empty() {
        output.note(&Msg::Gen(GenMsg::NoDifference { from, to }));
        return Ok(());
    }
    let mut text = file_lines(output, &files).join("\n");
    text.push('\n');
    Output::raw(text.as_bytes())
}

/// Reads one answer line from the terminal; `y` or `yes` is yes.
fn confirm(output: Output, prompt: GenMsg) -> Result<bool, CliError> {
    let mut stderr = std::io::stderr();
    let _ = stderr.write_all(output.render(&Msg::Gen(prompt)).as_bytes());
    let _ = stderr.flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .take(64)
        .read_line(&mut line)
        .map_err(|error| CliError::runtime(format!("cannot read the answer: {error}")))?;
    let answer = line.trim();
    Ok(answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"))
}

/// `andromeda gen rollback (N | --previous | --last-good)`.
fn rollback(
    context: &Context,
    generation: Option<u64>,
    previous: bool,
    last_good: bool,
) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let pointers = context.request(&client, Method::Get, &list_path(Some(1)), None)?;
    let current = pointer(&pointers, "current")
        .ok_or_else(|| failed(output, exit::NOT_FOUND, GenMsg::NoCurrent))?;
    let target = match (generation, previous, last_good) {
        (Some(n), ..) => n,
        (None, true, _) => {
            let meta = context.request(
                &client,
                Method::Get,
                &format!("/v2/generations/{current}"),
                None,
            )?;
            let meta = if meta["meta"].is_object() {
                &meta["meta"]
            } else {
                &meta
            };
            meta["parent"]
                .as_u64()
                .ok_or_else(|| failed(output, exit::NOT_FOUND, GenMsg::NoPrevious))?
        }
        (None, false, _) => pointer(&pointers, "good")
            .ok_or_else(|| failed(output, exit::NOT_FOUND, GenMsg::NoGood))?,
    };
    if target == current {
        return Err(failed(
            output,
            exit::USAGE,
            GenMsg::AlreadyCurrent { generation: target },
        ));
    }
    let diff = context.request(
        &client,
        Method::Get,
        &format!("/v2/generations/{current}/diff/{target}"),
        None,
    )?;
    let changed = diff["files"].as_array().map_or(0, Vec::len);
    // What is confirmed is shown even with --quiet, on stderr.
    let plan = output.render(&Msg::Gen(GenMsg::RollbackPlan {
        next: current + 1,
        to: target,
        files: changed,
    }));
    let _ = writeln!(std::io::stderr(), "{plan}");
    if !context.yes {
        if !std::io::stdin().is_terminal() {
            return Err(failed(output, exit::CONFLICT, GenMsg::RollbackNeedsYes));
        }
        if !confirm(output, GenMsg::RollbackPrompt)? {
            return Err(failed(output, exit::RUNTIME, GenMsg::Cancelled));
        }
    }
    let body = json!({"to": target});
    if output.json {
        let answer = context.request_raw(
            &client,
            Method::Post,
            "/v2/generations/rollback",
            Some(&body),
        )?;
        return Output::raw(&answer);
    }
    let answer = context.request(
        &client,
        Method::Post,
        "/v2/generations/rollback",
        Some(&body),
    )?;
    let made = answer["generation"]
        .as_u64()
        .or_else(|| answer["meta"]["generation"].as_u64())
        .or_else(|| answer["current"].as_u64());
    let verified = answer["verify"]["ok"]
        .as_bool()
        .or_else(|| answer["meta"]["verify"]["ok"].as_bool());
    output.line(&Msg::Gen(GenMsg::RolledBack {
        generation: made,
        to: target,
        verified,
    }))
}

/// `pin`, `unpin`, `mark-good`.
fn mark(context: &Context, generation: u64, action: &str) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let path = format!("/v2/generations/{generation}/{action}");
    if output.json {
        let body = context.request_raw(&client, Method::Post, &path, None)?;
        return Output::raw(&body);
    }
    context.request(&client, Method::Post, &path, None)?;
    output.line(&Msg::Gen(match action {
        "pin" => GenMsg::Pinned { generation },
        "unpin" => GenMsg::Unpinned { generation },
        _ => GenMsg::MarkedGood { generation },
    }))
}
