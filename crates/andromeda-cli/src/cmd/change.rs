//! `andromeda change list|show|withdraw|propose|preview|apply` (T10 §4.6.4,
//! T10-13): the changes of T08 §4.5–§4.11.
//!
//! - `list [--state S]`: `GET /v2/changes`, one row per change.
//! - `show ID [--diff]`: `GET /v2/changes/{id}`: state, classification,
//!   validation findings, the policy decision and the operations;
//!   `--diff` adds the preview's files. Both the wire `change` object (T08
//!   §4.5) and the stored record (`proposal` inside, T08-7) are read.
//! - `withdraw ID`, `preview ID`: their `POST`s; the preview shows what
//!   changes and its effects (restarts, new egress, new secret references,
//!   packages) and whether a person must confirm.
//! - `apply ID`: reads the change's `digest` and sends it as
//!   `expected_digest`, so what is applied is what was shown (T10 §4.6.4).
//! - `propose --from DIR --title T`: `DIR/andromeda/…` and `DIR/lisa/…` are
//!   the desired content of those domains (the scaffold's layout). Against
//!   the current generation's entries, a new or different file is a `put`
//!   (mode `0755` when executable, else `0644`), and an entry of a domain
//!   given in `DIR` but missing there is a `delete`. A domain not given is
//!   left alone. Only regular files are read (symlinks and the rest are
//!   refused). T08 §4.5's limits (1–256 operations, 2 MiB a file, 8 MiB
//!   in all, 512-byte paths) are checked before anything is sent.
//!
//! Every text that came from andromedad or from file names is sanitized.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::Context;
use super::generation::file_lines;
use crate::client::Method;
use crate::client::http::{percent_encode, with_query};
use crate::failure::{CliError, exit};
use crate::messages::{ChangeMsg, Msg};
use crate::output::{Output, sanitize_line, table};

/// T08 §4.5's limits.
const MAX_OPERATIONS: usize = 256;
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 8 * 1024 * 1024;
const MAX_PATH_BYTES: usize = 512;
const DOMAINS: [&str; 2] = ["andromeda", "lisa"];

/// `andromeda change …`
#[derive(Debug, Subcommand)]
pub(crate) enum ChangeCommand {
    /// The changes, newest first.
    List {
        /// Only changes in this state (`awaiting_approval`, `applied`, …).
        #[arg(long, value_name = "STATE")]
        state: Option<String>,
    },
    /// One change: its classification, checks, decision and operations.
    Show {
        #[arg(value_name = "ID")]
        id: String,
        /// Also show what each file changes.
        #[arg(long)]
        diff: bool,
    },
    /// Withdraw a change that is not applied yet.
    Withdraw {
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Propose the content of DIR as a change (operator).
    Propose {
        /// A directory with `andromeda/` and/or `lisa/`, as the scaffold.
        #[arg(long, value_name = "DIR")]
        from: PathBuf,
        /// What the change does (1-120 characters).
        #[arg(long, value_name = "TEXT")]
        title: String,
    },
    /// What a change would do, file by file.
    Preview {
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Apply an approved change.
    Apply {
        #[arg(value_name = "ID")]
        id: String,
    },
}

pub(crate) fn run(context: &Context, command: &ChangeCommand) -> Result<(), CliError> {
    match command {
        ChangeCommand::List { state } => list(context, state.as_deref()),
        ChangeCommand::Show { id, diff } => show(context, id, *diff),
        ChangeCommand::Withdraw { id } => withdraw(context, id),
        ChangeCommand::Propose { from, title } => propose(context, from, title),
        ChangeCommand::Preview { id } => preview(context, id),
        ChangeCommand::Apply { id } => apply(context, id),
    }
}

fn failed(output: Output, exit: u8, message: ChangeMsg) -> CliError {
    CliError {
        exit,
        code: None,
        message: output.render(&Msg::Change(message)),
        causes: Vec::new(),
    }
}

fn change_path(id: &str) -> String {
    format!("/v2/changes/{}", percent_encode(id))
}

fn text(value: &Value) -> String {
    value.as_str().map_or_else(|| "—".to_owned(), sanitize_line)
}

/// A field of the wire `change` (T08 §4.5) or, failing that, of the
/// stored record's `proposal` (T08-7).
fn field<'a>(change: &'a Value, name: &str) -> &'a Value {
    if change[name].is_null() {
        &change["proposal"][name]
    } else {
        &change[name]
    }
}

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

fn reasons(value: &Value) -> String {
    value
        .as_array()
        .map(|list| {
            list.iter()
                .map(|reason| {
                    let code = text(&reason["code"]);
                    match reason["message"].as_str() {
                        Some(message) => format!("{code}: {}", sanitize_line(message)),
                        None => code,
                    }
                })
                .collect::<Vec<_>>()
                .join("; ")
        })
        .unwrap_or_default()
}

/// `andromeda change list [--state S]`.
fn list(context: &Context, state: Option<&str>) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let path = with_query("/v2/changes", &[("state", state)]);
    if output.json {
        let body = context.request_raw(&client, Method::Get, &path, None)?;
        return Output::raw(&body);
    }
    let answer = context.request(&client, Method::Get, &path, None)?;
    let changes = answer["changes"]
        .as_array()
        .or_else(|| answer.as_array())
        .cloned()
        .unwrap_or_default();
    if changes.is_empty() {
        output.note(&Msg::Change(ChangeMsg::NoChanges));
        return Ok(());
    }
    let mut rows = vec![
        output
            .render(&Msg::Change(ChangeMsg::ListColumns))
            .split('\t')
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    ];
    for change in &changes {
        rows.push(vec![
            change["id"].as_str().map_or_else(
                || "?".to_owned(),
                |id| sanitize_line(&id.chars().take(8).collect::<String>()),
            ),
            text(&change["state"]),
            field(change, "base_generation")
                .as_u64()
                .map_or_else(|| "—".to_owned(), |n| n.to_string()),
            text(field(change, "proposer")),
            text(field(change, "title")),
        ]);
    }
    let mut out = table(&rows).join("\n");
    out.push('\n');
    Output::raw(out.as_bytes())
}

/// The lines describing a change (T08 §4.5).
fn change_lines(output: Output, change: &Value) -> Vec<String> {
    let render = |message: ChangeMsg| output.render(&Msg::Change(message));
    let mut lines = vec![
        render(ChangeMsg::Head {
            id: text(&change["id"]),
            state: text(&change["state"]),
            title: field(change, "title").as_str().map(sanitize_line),
        }),
        render(ChangeMsg::Facts {
            base: field(change, "base_generation").as_u64(),
            proposer: field(change, "proposer").as_str().map(sanitize_line),
            tainted: change["tainted"] == true,
        }),
    ];
    let class = field(change, "classification");
    if class.is_object() {
        lines.push(render(ChangeMsg::Classification {
            ring: text(&class["ring"]),
            kinds: names(&class["kinds"]),
            executable: class["executable"] == true,
            egress: names(&class["adds_egress"]),
        }));
    }
    for finding in change["validation"]["findings"]
        .as_array()
        .into_iter()
        .flatten()
    {
        lines.push(render(ChangeMsg::Finding {
            severity: text(&finding["severity"]),
            code: text(&finding["code"]),
            path: finding["path"].as_str().map(sanitize_line),
            message: finding["message"].as_str().map(sanitize_line),
        }));
    }
    let decision = &change["decision"];
    if decision.is_object() {
        lines.push(render(ChangeMsg::Decision {
            effect: text(&decision["effect"]),
            reasons: reasons(&decision["reasons"]),
        }));
    }
    for operation in field(change, "operations").as_array().into_iter().flatten() {
        lines.push(render(ChangeMsg::Operation {
            op: text(&operation["op"]),
            domain: text(&operation["domain"]),
            path: text(&operation["path"]),
            mode: operation["mode"].as_str().map(sanitize_line),
        }));
    }
    if let Some(digest) = field(change, "digest").as_str() {
        lines.push(render(ChangeMsg::Digest {
            digest: sanitize_line(digest),
        }));
    }
    lines
}

fn print(lines: &[String]) -> Result<(), CliError> {
    let mut out = lines.join("\n");
    out.push('\n');
    Output::raw(out.as_bytes())
}

/// The `change` object of an answer (`{"change": …}` or the object).
fn unwrap(answer: &Value) -> &Value {
    if answer["change"].is_object() {
        &answer["change"]
    } else {
        answer
    }
}

/// `andromeda change show ID [--diff]`.
fn show(context: &Context, id: &str, diff: bool) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    if output.json && !diff {
        let body = context.request_raw(&client, Method::Get, &change_path(id), None)?;
        return Output::raw(&body);
    }
    let answer = context.request(&client, Method::Get, &change_path(id), None)?;
    let preview = if diff {
        Some(context.request(
            &client,
            Method::Post,
            &format!("{}/preview", change_path(id)),
            None,
        )?)
    } else {
        None
    };
    if output.json {
        return Output::data(&json!({"change": unwrap(&answer), "preview": preview}));
    }
    let mut lines = change_lines(output, unwrap(&answer));
    if let Some(preview) = preview {
        lines.push(String::new());
        lines.extend(file_lines(
            output,
            preview["files"].as_array().map_or(&[], Vec::as_slice),
        ));
    }
    print(&lines)
}

/// `andromeda change withdraw ID`.
fn withdraw(context: &Context, id: &str) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let path = format!("{}/withdraw", change_path(id));
    if output.json {
        let body = context.request_raw(&client, Method::Post, &path, None)?;
        return Output::raw(&body);
    }
    context.request(&client, Method::Post, &path, None)?;
    output.line(&Msg::Change(ChangeMsg::Withdrawn {
        id: sanitize_line(id),
    }))
}

/// `andromeda change preview ID`.
fn preview(context: &Context, id: &str) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let path = format!("{}/preview", change_path(id));
    if output.json {
        let body = context.request_raw(&client, Method::Post, &path, None)?;
        return Output::raw(&body);
    }
    let answer = context.request(&client, Method::Post, &path, None)?;
    let render = |message: ChangeMsg| output.render(&Msg::Change(message));
    let effects = &answer["effects"];
    let mut lines = file_lines(
        output,
        answer["files"].as_array().map_or(&[], Vec::as_slice),
    );
    lines.push(render(ChangeMsg::Effects {
        restarts: names(&effects["restarts"]),
        egress: names(&effects["new_egress"]),
        secrets: names(&effects["new_secret_refs"]),
        install: names(&effects["packages"]["install"]),
        remove: names(&effects["packages"]["remove"]),
    }));
    lines.push(render(ChangeMsg::Confirmation {
        needed: answer["requires_confirmation"] == true,
        why: reasons(&answer["why"]),
    }));
    print(&lines)
}

/// `andromeda change apply ID`: the digest shown is the digest applied.
fn apply(context: &Context, id: &str) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let answer = context.request(&client, Method::Get, &change_path(id), None)?;
    let digest = field(unwrap(&answer), "digest")
        .as_str()
        .ok_or_else(|| failed(output, exit::RUNTIME, ChangeMsg::NoDigest))?
        .to_owned();
    let body = json!({"expected_digest": digest});
    let path = format!("{}/apply", change_path(id));
    if output.json {
        let answer = context.request_raw(&client, Method::Post, &path, Some(&body))?;
        return Output::raw(&answer);
    }
    let answer = context.request(&client, Method::Post, &path, Some(&body))?;
    let change = unwrap(&answer);
    output.line(&Msg::Change(ChangeMsg::Applied {
        id: sanitize_line(id),
        state: change["state"].as_str().map(sanitize_line),
        generation: change["result"]["generation"]
            .as_u64()
            .or_else(|| answer["generation"].as_u64()),
    }))
}

/// Standard base64 with padding (RFC 4648 §4), for `content_b64`.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (index, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if index <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// One file under a domain directory.
struct Local {
    bytes: Vec<u8>,
    executable: bool,
}

/// The regular files under `root`, by `/`-separated relative path. Anything
/// else (a symlink, a FIFO) is refused rather than followed.
fn walk(output: Output, root: &Path) -> Result<BTreeMap<String, Local>, CliError> {
    let mut files = BTreeMap::new();
    let mut stack = vec![root.to_owned()];
    let unreadable = |path: &Path, error: std::io::Error| {
        failed(
            output,
            exit::RUNTIME,
            ChangeMsg::Unreadable {
                path: sanitize_line(&path.display().to_string()),
                error: sanitize_line(&error.to_string()),
            },
        )
    };
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|error| unreadable(&dir, error))?;
        for entry in entries {
            let entry = entry.map_err(|error| unreadable(&dir, error))?;
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|error| unreadable(&path, error))?;
            if kind.is_dir() {
                stack.push(path);
                continue;
            }
            let shown = sanitize_line(&path.display().to_string());
            if !kind.is_file() {
                return Err(failed(
                    output,
                    exit::USAGE,
                    ChangeMsg::NotAFile { path: shown },
                ));
            }
            let relative = path
                .strip_prefix(root)
                .ok()
                .and_then(Path::to_str)
                .map(|text| text.replace(std::path::MAIN_SEPARATOR, "/"))
                .ok_or_else(|| {
                    failed(
                        output,
                        exit::USAGE,
                        ChangeMsg::BadPath {
                            path: shown.clone(),
                        },
                    )
                })?;
            if relative.len() > MAX_PATH_BYTES {
                return Err(failed(
                    output,
                    exit::USAGE,
                    ChangeMsg::BadPath { path: shown },
                ));
            }
            let meta = entry.metadata().map_err(|error| unreadable(&path, error))?;
            if meta.len() > MAX_FILE_BYTES {
                return Err(failed(
                    output,
                    exit::USAGE,
                    ChangeMsg::FileTooLarge { path: shown },
                ));
            }
            let bytes = std::fs::read(&path).map_err(|error| unreadable(&path, error))?;
            files.insert(
                relative,
                Local {
                    bytes,
                    executable: meta.permissions().mode() & 0o111 != 0,
                },
            );
        }
    }
    Ok(files)
}

/// The operations that turn the current generation's `entries` into the
/// content of `dir`'s domains.
fn operations(output: Output, dir: &Path, entries: &[Value]) -> Result<Vec<Value>, CliError> {
    let mut operations = Vec::new();
    let mut total = 0u64;
    let mut any = false;
    for domain in DOMAINS {
        let root = dir.join(domain);
        if !root.is_dir() {
            continue;
        }
        any = true;
        let local = walk(output, &root)?;
        let current: BTreeMap<&str, &Value> = entries
            .iter()
            .filter(|entry| entry["domain"] == domain)
            .filter_map(|entry| entry["path"].as_str().map(|path| (path, entry)))
            .collect();
        for (path, file) in &local {
            let sha = andromeda_core::encoding::hex::encode(&Sha256::digest(&file.bytes));
            let mode = if file.executable { "0755" } else { "0644" };
            let same = current
                .get(path.as_str())
                .is_some_and(|entry| entry["sha256"] == sha.as_str() && entry["mode"] == mode);
            if same {
                continue;
            }
            total += file.bytes.len() as u64;
            operations.push(
                json!({"op": "put", "domain": domain, "path": path, "mode": mode,
                "content_b64": base64(&file.bytes)}),
            );
        }
        for path in current.keys() {
            if !local.contains_key(*path) {
                operations.push(json!({"op": "delete", "domain": domain, "path": path}));
            }
        }
    }
    if !any {
        return Err(failed(output, exit::USAGE, ChangeMsg::NoDomain));
    }
    if operations.is_empty() {
        return Err(failed(output, exit::USAGE, ChangeMsg::NothingChanged));
    }
    if operations.len() > MAX_OPERATIONS {
        return Err(failed(
            output,
            exit::USAGE,
            ChangeMsg::TooManyOperations {
                count: operations.len(),
            },
        ));
    }
    if total > MAX_TOTAL_BYTES {
        return Err(failed(
            output,
            exit::USAGE,
            ChangeMsg::TooLarge { bytes: total },
        ));
    }
    Ok(operations)
}

/// `andromeda change propose --from DIR --title T`.
fn propose(context: &Context, dir: &Path, title: &str) -> Result<(), CliError> {
    let output = context.output;
    let length = title.chars().count();
    if !(1..=120).contains(&length) {
        return Err(failed(output, exit::USAGE, ChangeMsg::BadTitle));
    }
    let client = context.client();
    let list = context.request(
        &client,
        Method::Get,
        &with_query("/v2/generations", &[("limit", Some("1"))]),
        None,
    )?;
    let current = list["current"]
        .as_u64()
        .ok_or_else(|| failed(output, exit::NOT_FOUND, ChangeMsg::NoCurrent))?;
    let generation = context.request(
        &client,
        Method::Get,
        &format!("/v2/generations/{current}"),
        None,
    )?;
    let entries = generation["entries"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let operations = operations(output, dir, &entries)?;
    let body = json!({"base_generation": current, "title": title, "operations": operations});
    if output.json {
        let answer = context.request_raw(&client, Method::Post, "/v2/changes", Some(&body))?;
        return Output::raw(&answer);
    }
    let answer = context.request(&client, Method::Post, "/v2/changes", Some(&body))?;
    print(&change_lines(output, unwrap(&answer)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_rfc_4648() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), expected, "{input}");
        }
        assert_eq!(base64(&[0xff, 0xfe, 0xfd]), "//79");
    }
}
