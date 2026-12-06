//! `andromeda gen list|show|diff|rollback|pin|unpin|mark-good` (T10 §4.6.4,
//! T10-13): the generations of T08 §4.10–§4.11.
//!
//! - `list`: `GET /v2/generations?limit=N`, newest first. `*` marks the
//!   current generation. The source is the change (its first 8
//!   characters, with the proposer), the rolled-back-to generation, the
//!   factory, a drift adoption or a factory update. The marks say "pending
//!   review" (`tainted`; `?` when the answer does not say), "pinned" and
//!   "good".
//! - `show N`: `GET /v2/generations/{n}`: its meta (classification and
//!   factory conflicts included) and its manifest entries, each with its
//!   `op` (`put` or `whiteout`).
//! - `diff A B`: `GET /v2/generations/{a}/diff/{b}`, the preview's `files`
//!   (T08 §4.11): unified diffs for text, indented so no diff line can pass
//!   for a file header; size and digest for binaries.
//! - `rollback (N | --previous | --last-good)`: shows on stderr what the
//!   operator confirms (each file that changes from the current generation
//!   to the target, whether `packages.toml` is among them, the target's
//!   review mark, which the new generation inherits, and its
//!   verification), says that it does not judge whether the policy gets
//!   looser and points to `gen diff`. Then it asks unless `--yes` (no
//!   terminal and no `--yes` is refused), checks that the current
//!   generation is still the one the plan was made from, and sends `POST
//!   /v2/generations/rollback {"to": N}`. A new generation is made; numbers
//!   never go back (T08 §4.10). `--previous` is the current generation's
//!   parent; `--last-good` is the `good` pointer.
//! - `pin`, `unpin`, `mark-good [N]`: `POST /v2/generations/{n}/…`.
//!   Without N, `mark-good` names the current generation and its review
//!   mark first, and asks (or needs `--yes`) unless the answer says it is
//!   not pending review: marking good clears that mark.
//!
//! An answer without the list a command reads (`generations`, `entries`,
//! `files`) is a failure, never an empty list (ADR 0007). Every text that
//! came from andromedad is sanitized: titles and file names for one line,
//! diffs line by line.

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
        GenCommand::MarkGood {
            generation: Some(generation),
        } => mark(context, *generation, "mark-good"),
        GenCommand::MarkGood { generation: None } => mark_current_good(context),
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

/// The list `key` of an answer. Missing, or not a list, it is a failure:
/// read as empty it would say "no generations" or "the same content"
/// (ADR 0007).
pub(crate) fn list_of<'a>(
    output: Output,
    answer: &'a Value,
    key: &'static str,
) -> Result<&'a [Value], CliError> {
    answer[key]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| failed(output, exit::RUNTIME, GenMsg::Unreadable { key }))
}

/// The `files` of a generation diff or a preview (T08 §4.11): the bare
/// list T08-12's `generation_diff` makes, or an object's `files`.
pub(crate) fn files_of(output: Output, answer: &Value) -> Result<&[Value], CliError> {
    match answer.as_array() {
        Some(files) => Ok(files),
        None => list_of(output, answer, "files"),
    }
}

/// The meta of a `GET /v2/generations/{n}` answer: `{"meta": …,
/// "entries": …}`, or the meta's fields beside `entries`.
fn meta_of(answer: &Value) -> &Value {
    if answer["meta"].is_object() {
        &answer["meta"]
    } else {
        answer
    }
}

fn list_path(limit: Option<u16>) -> String {
    let limit = limit.map(|limit| limit.to_string());
    with_query("/v2/generations", &[("limit", limit.as_deref())])
}

fn pointer(answer: &Value, name: &str) -> Option<u64> {
    answer[name].as_u64()
}

fn text(value: &Value) -> String {
    value.as_str().map_or_else(|| "?".to_owned(), sanitize_line)
}

/// A list of names, one line, comma-separated.
fn names(value: &Value) -> String {
    value
        .as_array()
        .map(|list| {
            list.iter()
                .map(|item| {
                    item.as_str()
                        .map_or_else(|| item.to_string(), sanitize_line)
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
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
    let generations = list_of(output, &answer, "generations")?;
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
    for meta in generations {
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
                tainted: meta["tainted"].as_bool(),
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
    // `meta.json` plus the manifest entries (T08 §4.11).
    let meta = meta_of(&answer);
    let entries = list_of(output, &answer, "entries")?;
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
            tainted: meta["tainted"].as_bool(),
            good_since: meta["marked_good_at"]
                .as_str()
                .map(|_| time(&meta["marked_good_at"])),
        }),
    ];
    let class = &meta["classification"];
    if class.is_object() {
        lines.push(render(GenMsg::Classification {
            ring: text(&class["ring"]),
            kinds: names(&class["kinds"]),
            executable: class["executable"] == true,
            egress: names(&class["adds_egress"]),
        }));
    }
    let conflicts = names(&meta["factory_conflicts"]);
    if !conflicts.is_empty() {
        lines.push(render(GenMsg::FactoryConflicts { paths: conflicts }));
    }
    if let Some(checks) = meta["verify"]["checks"].as_array() {
        for check in checks {
            lines.push(render(GenMsg::Check {
                name: text(&check["name"]),
                ok: check["ok"] == true,
                ms: check["ms"].as_u64(),
            }));
        }
    } else {
        lines.push(render(GenMsg::Verified { ok: None }));
    }
    if !entries.is_empty() {
        let mut rows = vec![
            render(GenMsg::EntryColumns)
                .split('\t')
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        ];
        let field = |value: &Value| value.as_str().map_or_else(|| "—".to_owned(), sanitize_line);
        for entry in entries {
            rows.push(vec![
                field(&entry["domain"]),
                field(&entry["path"]),
                text(&entry["op"]),
                field(&entry["mode"]),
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

/// The file header of one entry of a `files` list.
fn file_header(file: &Value) -> GenMsg {
    GenMsg::File {
        domain: text(&file["domain"]),
        path: text(&file["path"]),
        op: text(&file["op"]),
    }
}

/// The lines of a `files` list (T08 §4.11): a header per file, then its
/// diff or its size and digest. Diff lines are split at `\n` only (a
/// `\r` stays visible, as `\x0d`), sanitized, and indented: no text from
/// the daemon starts a line, so none can pass for a `===` header.
pub(crate) fn file_lines(output: Output, files: &[Value]) -> Vec<String> {
    let render = |message: GenMsg| output.render(&Msg::Gen(message));
    let mut lines = Vec::new();
    for file in files {
        lines.push(render(file_header(file)));
        if file["is_text"] == true {
            if let Some(diff) = file["diff"].as_str() {
                let diff = diff.strip_suffix('\n').unwrap_or(diff);
                lines.extend(diff.split('\n').map(|line| format!("  {}", sanitize(line))));
            }
            // From the answer's flag: the daemon's own marker is a line of
            // the diff, which a file could also hold.
            if file["truncated"] == true {
                lines.push(render(GenMsg::DiffCut));
            }
        } else if file["op"] == "delete" {
            lines.push(render(GenMsg::BinaryDeleted));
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
    let files = files_of(output, &answer)?;
    if files.is_empty() {
        output.note(&Msg::Gen(GenMsg::NoDifference { from, to }));
        return Ok(());
    }
    let mut text = file_lines(output, files).join("\n");
    text.push('\n');
    Output::raw(text.as_bytes())
}

/// Writes what is about to be confirmed on stderr: shown even with
/// `--quiet` and `--json`.
pub(crate) fn tell(lines: &[String]) {
    let mut text = lines.join("\n");
    text.push('\n');
    let _ = std::io::stderr().write_all(text.as_bytes());
}

/// Asks on the terminal unless `--yes`: no terminal and no `--yes` is
/// refused with `refusal`, an answer other than yes cancels.
pub(crate) fn agree(context: &Context, refusal: &Msg) -> Result<(), CliError> {
    let output = context.output;
    if context.yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err(CliError {
            exit: exit::CONFLICT,
            code: None,
            message: output.render(refusal),
            causes: Vec::new(),
        });
    }
    let mut stderr = std::io::stderr();
    let _ = stderr.write_all(output.render(&Msg::Gen(GenMsg::Prompt)).as_bytes());
    let _ = stderr.flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .take(64)
        .read_line(&mut line)
        .map_err(|error| CliError::runtime(format!("cannot read the answer: {error}")))?;
    let answer = line.trim();
    if answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err(failed(output, exit::RUNTIME, GenMsg::Cancelled))
    }
}

/// The current generation, from the pointers of `gen list`.
fn read_pointers(
    context: &Context,
    client: &crate::client::Client,
) -> Result<(Value, u64), CliError> {
    let pointers = context.request(client, Method::Get, &list_path(Some(1)), None)?;
    let current = pointer(&pointers, "current")
        .ok_or_else(|| failed(context.output, exit::NOT_FOUND, GenMsg::NoCurrent))?;
    Ok((pointers, current))
}

/// What a rollback from `current` to `target` confirms (T08 §4.10): the
/// files that change, the package step, the target's review mark, which
/// the new generation inherits (T08-11), and its verification, and what is
/// not judged.
fn plan(
    output: Output,
    current: u64,
    target: u64,
    target_meta: &Value,
    files: &[Value],
) -> Vec<String> {
    let render = |message: GenMsg| output.render(&Msg::Gen(message));
    let mut plan = vec![render(GenMsg::RollbackPlan {
        from: current,
        to: target,
        files: files.len(),
    })];
    for file in files {
        plan.push(render(GenMsg::PlanFile {
            domain: text(&file["domain"]),
            path: text(&file["path"]),
            op: text(&file["op"]),
        }));
    }
    // T08-11 runs the package step of the target's packages.toml.
    if files
        .iter()
        .any(|file| file["domain"] == "andromeda" && file["path"] == "packages.toml")
    {
        plan.push(render(GenMsg::RollbackPackages));
    }
    plan.push(render(GenMsg::RollbackTarget {
        generation: target,
        tainted: target_meta["tainted"].as_bool(),
        verified: target_meta["verify"]["ok"].as_bool(),
    }));
    plan.push(render(GenMsg::RollbackUnassessed {
        from: current,
        to: target,
    }));
    plan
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
    let (pointers, current) = read_pointers(context, &client)?;
    let target = match (generation, previous, last_good) {
        (Some(n), ..) => n,
        (None, true, _) => {
            let answer = context.request(
                &client,
                Method::Get,
                &format!("/v2/generations/{current}"),
                None,
            )?;
            meta_of(&answer)["parent"]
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
    let answer = context.request(
        &client,
        Method::Get,
        &format!("/v2/generations/{target}"),
        None,
    )?;
    let target_meta = meta_of(&answer);
    let diff = context.request(
        &client,
        Method::Get,
        &format!("/v2/generations/{current}/diff/{target}"),
        None,
    )?;
    let files = files_of(output, &diff)?;
    tell(&plan(output, current, target, target_meta, files));
    agree(context, &Msg::Gen(GenMsg::RollbackNeedsYes))?;
    // The plan is the step from `current`; the rollback request cannot name
    // it (T08 §4.10 has no expected current generation), so check it here.
    // What changes between this check and the POST is not covered.
    let (_, now) = read_pointers(context, &client)?;
    if now != current {
        return Err(failed(
            output,
            exit::CONFLICT,
            GenMsg::CurrentMoved { was: current, now },
        ));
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

/// `andromeda gen mark-good` without a number: the current generation,
/// named first. Marking good clears "pending review" (T08 §4.9), so a
/// generation that is pending review, or whose answer does not say, is
/// marked only on a yes.
fn mark_current_good(context: &Context) -> Result<(), CliError> {
    let client = context.client();
    let (_, generation) = read_pointers(context, &client)?;
    let answer = context.request(
        &client,
        Method::Get,
        &format!("/v2/generations/{generation}"),
        None,
    )?;
    let tainted = meta_of(&answer)["tainted"].as_bool();
    tell(&[context.output.render(&Msg::Gen(GenMsg::MarkGoodTarget {
        generation,
        tainted,
    }))]);
    if tainted != Some(false) {
        agree(context, &Msg::Gen(GenMsg::MarkGoodNeedsYes))?;
    }
    mark(context, generation, "mark-good")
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
    let answer = context.request(&client, Method::Post, &path, None)?;
    output.line(&Msg::Gen(match action {
        "pin" => GenMsg::Pinned { generation },
        "unpin" => GenMsg::Unpinned { generation },
        // T08-11 moves `good` forward only: an older generation marked
        // good leaves it where it is.
        _ => GenMsg::MarkedGood {
            generation,
            good: pointer(&answer, "good").filter(|good| *good != generation),
        },
    }))
}
