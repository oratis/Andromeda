//! `andromeda change list|show|withdraw|propose|preview|apply` (T10 §4.6.4,
//! T10-13): the changes of T08 §4.5–§4.11.
//!
//! - `list [--state S]`: `GET /v2/changes`, one row per change, with the
//!   whole ID (`show`, `apply` and `withdraw` need it).
//! - `show ID [--diff]`: `GET /v2/changes/{id}`: state, base, proposer,
//!   session and taint, rationale, classification (ring, direction, kinds,
//!   executable content, new egress, new secret references, packages),
//!   validation findings, the policy decision, the operations, the digest
//!   and, in a final state, the result. `--diff` adds the preview's files.
//!   Both the wire `change` object (T08 §4.5) and the stored record
//!   (`proposal` inside, T08-7) are read.
//! - `withdraw ID`: its `POST`. `preview ID`: the files, the
//!   classification, the effects (restarts, new egress, new secret
//!   references, packages) and whether a person must approve: from the
//!   preview when it says, else from the change record's decision
//!   (T08-12's preview leaves the policy's part to the record).
//! - `apply ID`: shows the change on stderr and asks (or needs `--yes`)
//!   before it sends the digest shown as `expected_digest`: what is
//!   applied is what was shown (T10 §4.6.4).
//! - `propose --from DIR --title T [--rationale R]`: `DIR/andromeda/…` and
//!   `DIR/lisa/…` are the desired content of those domains (the
//!   scaffold's layout). They are compared with the current generation's
//!   effective content (T08 §4.1): for `andromeda`, the image's factory
//!   layer with the generation's overlay on top (a put replaces, a
//!   whiteout removes); for `lisa`, the overlay alone (it has no factory
//!   layer in a change, as in T08-12's `effective`). A new or different
//!   file is a `put` (mode `0755` when executable, else `0644`); a file of
//!   a domain given in `DIR` but missing there is a `delete`. A domain not
//!   given is left alone. Every operation is listed on stderr and the
//!   proposal is sent on a yes (or `--yes`).
//!
//! Files are opened one directory at a time without following a symlink
//! (a FIFO does not block), their type and size checked on the open file,
//! and at most the limit plus one byte read: a symlink, FIFO or device is
//! refused, never followed or read. T08 §4.5's limits (1–256 operations,
//! 2 MiB a file, an 8 MiB request body, 512-byte paths, 1–120 character
//! titles, rationales up to 2000) are checked before anything is sent.
//!
//! A missing field the operator relies on reads as unknown (`?`), never as
//! "none" or "clean" (ADR 0007). Every text that came from andromedad or
//! from file names is sanitized.

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::io::Read as _;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use andromeda_core::paths::{InstallLayout, Paths, install_layout};
use clap::Subcommand;
use rustix::fs::{Dir, FileType, Mode, OFlags};
use rustix::io::Errno;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::Context;
use super::generation::{agree, file_lines, files_of, list_of, tell};
use crate::client::Method;
use crate::client::http::{percent_encode, with_query};
use crate::failure::{CliError, exit};
use crate::messages::{ChangeMsg, Msg};
use crate::output::{Output, sanitize_line, table};

/// T08 §4.5's limits.
const MAX_OPERATIONS: usize = 256;
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// The request body, as andromedad counts it (`change_body_bytes`).
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_PATH_BYTES: usize = 512;
const MAX_TITLE_CHARS: usize = 120;
const MAX_RATIONALE_CHARS: usize = 2000;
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
        /// Why (at most 2000 characters).
        #[arg(long, value_name = "TEXT")]
        rationale: Option<String>,
    },
    /// What a change would do, file by file.
    Preview {
        #[arg(value_name = "ID")]
        id: String,
    },
    /// Apply an approved change, as shown.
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
        ChangeCommand::Propose {
            from,
            title,
            rationale,
        } => propose(context, from, title, rationale.as_deref()),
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
    value.as_str().map_or_else(|| "?".to_owned(), sanitize_line)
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

/// A list of names, comma-separated (empty when the list is); `None` when
/// the answer has no list there.
fn names(value: &Value) -> Option<String> {
    value.as_array().map(|list| {
        list.iter()
            .map(|item| {
                item.as_str()
                    .map_or_else(|| sanitize_line(&item.to_string()), sanitize_line)
            })
            .collect::<Vec<_>>()
            .join(", ")
    })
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
    let changes = match answer.as_array() {
        Some(changes) => changes.as_slice(),
        None => list_of(output, &answer, "changes")?,
    };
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
    for change in changes {
        rows.push(vec![
            text(&change["id"]),
            text(&change["state"]),
            field(change, "base_generation")
                .as_u64()
                .map_or_else(|| "?".to_owned(), |n| n.to_string()),
            text(field(change, "proposer")),
            text(field(change, "title")),
        ]);
    }
    let mut out = table(&rows).join("\n");
    out.push('\n');
    Output::raw(out.as_bytes())
}

/// T08 §4.7's classification, each field as the answer gives it.
fn classification(class: &Value) -> ChangeMsg {
    ChangeMsg::Classification {
        ring: text(&class["ring"]),
        direction: text(&class["direction"]),
        kinds: names(&class["kinds"]),
        executable: class["executable"].as_bool(),
        egress: names(&class["adds_egress"]),
        secrets: names(&class["adds_secret_refs"]),
        packages: names(&class["packages"]),
    }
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
            tainted: field(change, "tainted").as_bool(),
            session: field(change, "session").as_str().map(sanitize_line),
        }),
    ];
    if let Some(rationale) = field(change, "rationale").as_str()
        && !rationale.is_empty()
    {
        lines.push(render(ChangeMsg::Rationale {
            text: sanitize_line(rationale),
        }));
    }
    let class = field(change, "classification");
    lines.push(render(if class.is_object() {
        classification(class)
    } else {
        ChangeMsg::NoClassification
    }));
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
    let result = &change["result"];
    if !result.is_null() {
        let failure = result["code"].as_str().map(|code| {
            let code = sanitize_line(code);
            match result["message"].as_str() {
                Some(message) => format!("{code}: {}", sanitize_line(message)),
                None => code,
            }
        });
        lines.push(render(ChangeMsg::Outcome {
            generation: result["generation"].as_u64(),
            failure,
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
        lines.extend(file_lines(output, files_of(output, &preview)?));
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
    let mut lines = file_lines(output, files_of(output, &answer)?);
    if answer["classification"].is_object() {
        lines.push(render(classification(&answer["classification"])));
    }
    let effects = &answer["effects"];
    lines.push(render(ChangeMsg::Effects {
        restarts: names(&effects["restarts"]),
        egress: names(&effects["new_egress"]),
        secrets: names(&effects["new_secret_refs"]),
        install: names(&effects["packages"]["install"]),
        remove: names(&effects["packages"]["remove"]),
    }));
    if let Some(needed) = answer["requires_confirmation"].as_bool() {
        lines.push(render(ChangeMsg::Confirmation {
            needed: Some(needed),
            why: reasons(&answer["why"]),
        }));
    } else {
        // T08-12's preview leaves the policy's part to the change record.
        let record = context.request(&client, Method::Get, &change_path(id), None)?;
        let decision = &unwrap(&record)["decision"];
        lines.push(render(if decision.is_object() {
            ChangeMsg::Decision {
                effect: text(&decision["effect"]),
                reasons: reasons(&decision["reasons"]),
            }
        } else {
            ChangeMsg::Confirmation {
                needed: None,
                why: String::new(),
            }
        }));
    }
    print(&lines)
}

/// `andromeda change apply ID`: shows the change, asks, and sends back the
/// digest shown.
fn apply(context: &Context, id: &str) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let answer = context.request(&client, Method::Get, &change_path(id), None)?;
    let change = unwrap(&answer);
    let digest = field(change, "digest")
        .as_str()
        .ok_or_else(|| failed(output, exit::RUNTIME, ChangeMsg::NoDigest))?
        .to_owned();
    let mut shown = vec![output.render(&Msg::Change(ChangeMsg::ApplyTitle))];
    shown.extend(change_lines(output, change));
    tell(&shown);
    agree(context, &Msg::Change(ChangeMsg::ApplyNeedsYes))?;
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

/// What a path holds: its digest, and whether it is executable.
type Tree = BTreeMap<String, (String, bool)>;

fn sha256(bytes: &[u8]) -> String {
    andromeda_core::encoding::hex::encode(&Sha256::digest(bytes))
}

/// Opens `name` under `dir` read-only without following a symlink; a FIFO
/// opens without blocking (and is then refused by its type).
fn open_at(dir: impl AsFd, name: impl rustix::path::Arg) -> Result<OwnedFd, Errno> {
    rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// How the walk reads the files it finds.
#[derive(Clone, Copy)]
enum Limits {
    /// The operator's directory: T08 §4.5's limits apply.
    Change,
    /// The image's factory layer: read whole, for its digests.
    Factory,
}

/// The regular files under `root`, by `/`-separated relative path. Each
/// directory and file is opened relative to its parent without following
/// a symlink, and its type and size come from the open file (`fstat`), so
/// nothing swapped in after a check is followed or read past the limit.
/// A symlink, FIFO, socket or device is refused.
fn walk(output: Output, root: &Path, limits: Limits) -> Result<BTreeMap<String, Local>, CliError> {
    let unreadable = |path: &str, error: &dyn std::fmt::Display| {
        failed(
            output,
            exit::RUNTIME,
            ChangeMsg::Unreadable {
                path: sanitize_line(path),
                error: sanitize_line(&error.to_string()),
            },
        )
    };
    let not_a_file = |path: &str| {
        failed(
            output,
            exit::USAGE,
            ChangeMsg::NotAFile {
                path: sanitize_line(path),
            },
        )
    };
    let shown_root = root.display().to_string();
    let opened = match open_at(rustix::fs::CWD, root) {
        Ok(fd) => fd,
        // FreeBSD says EMLINK where Linux and macOS say ELOOP.
        Err(Errno::LOOP | Errno::MLINK) => return Err(not_a_file(&shown_root)),
        Err(error) => return Err(unreadable(&shown_root, &error)),
    };
    let stat = rustix::fs::fstat(&opened).map_err(|error| unreadable(&shown_root, &error))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(not_a_file(&shown_root));
    }
    let mut files = BTreeMap::new();
    let mut stack = vec![(opened, String::new())];
    while let Some((dir_fd, prefix)) = stack.pop() {
        let shown_dir = format!("{shown_root}/{prefix}");
        let mut dir = Dir::read_from(&dir_fd).map_err(|error| unreadable(&shown_dir, &error))?;
        while let Some(entry) = dir.read() {
            let entry = entry.map_err(|error| unreadable(&shown_dir, &error))?;
            let name: &CStr = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            let shown = format!("{shown_dir}{}", name.to_string_lossy());
            let Ok(name_text) = name.to_str() else {
                return Err(failed(
                    output,
                    exit::USAGE,
                    ChangeMsg::BadPath {
                        path: sanitize_line(&shown),
                    },
                ));
            };
            let relative = if prefix.is_empty() {
                name_text.to_owned()
            } else {
                format!("{prefix}/{name_text}")
            };
            let fd = match open_at(&dir_fd, name) {
                Ok(fd) => fd,
                Err(Errno::LOOP | Errno::MLINK) => return Err(not_a_file(&shown)),
                Err(error) => return Err(unreadable(&shown, &error)),
            };
            let stat = rustix::fs::fstat(&fd).map_err(|error| unreadable(&shown, &error))?;
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory => stack.push((fd, relative)),
                FileType::RegularFile => {
                    let local = read_file(output, fd, &stat, &shown, &relative, limits)?;
                    files.insert(relative, local);
                }
                _ => return Err(not_a_file(&shown)),
            }
        }
    }
    Ok(files)
}

/// Reads the regular file `fd` (`stat` is its `fstat`): at most the limit
/// plus one byte when T08 §4.5's limits apply.
fn read_file(
    output: Output,
    fd: OwnedFd,
    stat: &rustix::fs::Stat,
    shown: &str,
    relative: &str,
    limits: Limits,
) -> Result<Local, CliError> {
    let limited = matches!(limits, Limits::Change);
    let refuse = |message: ChangeMsg| failed(output, exit::USAGE, message);
    if limited && relative.len() > MAX_PATH_BYTES {
        return Err(refuse(ChangeMsg::BadPath {
            path: sanitize_line(shown),
        }));
    }
    let too_large = || {
        refuse(ChangeMsg::FileTooLarge {
            path: sanitize_line(shown),
        })
    };
    let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
    if limited && size > MAX_FILE_BYTES {
        return Err(too_large());
    }
    let cap = if limited {
        MAX_FILE_BYTES + 1
    } else {
        u64::MAX
    };
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(cap)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            failed(
                output,
                exit::RUNTIME,
                ChangeMsg::Unreadable {
                    path: sanitize_line(shown),
                    error: sanitize_line(&error.to_string()),
                },
            )
        })?;
    if limited && bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(too_large());
    }
    Ok(Local {
        bytes,
        executable: stat.st_mode & 0o111 != 0,
    })
}

/// The Andromeda domain's factory layer (T08 §4.1), from the install
/// layout.
fn factory_dir() -> PathBuf {
    // Test builds only: black-box tests point it at a temporary directory.
    // Release builds do not contain this.
    #[cfg(debug_assertions)]
    if let Some(dir) = std::env::var_os("ANDROMEDA_TEST_FACTORY_HARNESS") {
        return PathBuf::from(dir);
    }
    let layout = install_layout().unwrap_or(InstallLayout::LinuxFhs);
    Paths::for_layout(&layout)
        .expect("the Linux and FreeBSD layouts need no configuration")
        .defaults_harness()
}

/// The effective content of `domain` in a generation with `entries`
/// (T08 §4.1): `factory` with the overlay on top. A put replaces, a
/// whiteout removes.
fn effective(
    output: Output,
    domain: &str,
    factory: Tree,
    entries: &[Value],
) -> Result<Tree, CliError> {
    let bad = || failed(output, exit::RUNTIME, ChangeMsg::BadEntry);
    let mut tree = factory;
    for entry in entries.iter().filter(|entry| entry["domain"] == domain) {
        let path = entry["path"].as_str().ok_or_else(bad)?;
        match entry["op"].as_str() {
            Some("put") => {
                let sha = entry["sha256"].as_str().ok_or_else(bad)?;
                let mode = entry["mode"]
                    .as_str()
                    .and_then(|mode| u32::from_str_radix(mode, 8).ok())
                    .ok_or_else(bad)?;
                tree.insert(path.to_owned(), (sha.to_owned(), mode & 0o111 != 0));
            }
            Some("whiteout") => {
                tree.remove(path);
            }
            _ => return Err(bad()),
        }
    }
    Ok(tree)
}

/// The operations that turn the current generation's effective content
/// into the content of `dir`'s domains.
fn operations(output: Output, dir: &Path, entries: &[Value]) -> Result<Vec<Value>, CliError> {
    let mut operations = Vec::new();
    let mut any = false;
    for domain in DOMAINS {
        let root = dir.join(domain);
        // Not given: left alone. Given as anything but a directory (a
        // symlink included): refused by the walk.
        if std::fs::symlink_metadata(&root).is_err() {
            continue;
        }
        any = true;
        let local = walk(output, &root, Limits::Change)?;
        let factory = if domain == "andromeda" {
            walk(output, &factory_dir(), Limits::Factory)?
                .into_iter()
                .map(|(path, file)| (path, (sha256(&file.bytes), file.executable)))
                .collect()
        } else {
            Tree::new()
        };
        let current = effective(output, domain, factory, entries)?;
        for (path, file) in &local {
            let sha = sha256(&file.bytes);
            if current.get(path) == Some(&(sha, file.executable)) {
                continue;
            }
            let mode = if file.executable { "0755" } else { "0644" };
            operations.push(
                json!({"op": "put", "domain": domain, "path": path, "mode": mode,
                "content_b64": base64(&file.bytes)}),
            );
        }
        for path in current.keys() {
            if !local.contains_key(path) {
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
    Ok(operations)
}

/// `andromeda change propose --from DIR --title T [--rationale R]`.
fn propose(
    context: &Context,
    dir: &Path,
    title: &str,
    rationale: Option<&str>,
) -> Result<(), CliError> {
    let output = context.output;
    if !(1..=MAX_TITLE_CHARS).contains(&title.chars().count()) {
        return Err(failed(output, exit::USAGE, ChangeMsg::BadTitle));
    }
    if rationale.is_some_and(|text| text.chars().count() > MAX_RATIONALE_CHARS) {
        return Err(failed(output, exit::USAGE, ChangeMsg::BadRationale));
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
    let entries = list_of(output, &generation, "entries")?;
    let operations = operations(output, dir, entries)?;
    let mut body = json!({"base_generation": current, "title": title, "operations": operations});
    if let Some(rationale) = rationale {
        body["rationale"] = json!(rationale);
    }
    let bytes = serde_json::to_vec(&body).map_or(usize::MAX, |body| body.len());
    if bytes > MAX_BODY_BYTES {
        return Err(failed(
            output,
            exit::USAGE,
            ChangeMsg::TooLarge {
                bytes: bytes as u64,
            },
        ));
    }
    let render = |message: ChangeMsg| output.render(&Msg::Change(message));
    let mut plan = vec![render(ChangeMsg::ProposePlan {
        generation: current,
        count: operations.len(),
    })];
    for operation in &operations {
        plan.push(render(ChangeMsg::Operation {
            op: text(&operation["op"]),
            domain: text(&operation["domain"]),
            path: text(&operation["path"]),
            mode: operation["mode"].as_str().map(sanitize_line),
        }));
    }
    tell(&plan);
    agree(context, &Msg::Change(ChangeMsg::ProposeNeedsYes))?;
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

    fn entry(path: &str, op: &str, sha: &str, mode: &str) -> Value {
        json!({"domain": "andromeda", "path": path, "op": op, "sha256": sha, "mode": mode})
    }

    /// T08 §4.1: the factory layer with the overlay on top.
    #[test]
    fn the_overlay_goes_on_the_factory_layer() {
        let factory: Tree = [
            ("policy/base.toml".to_owned(), ("f1".to_owned(), false)),
            ("harness.toml".to_owned(), ("f2".to_owned(), false)),
            ("tools/x/run".to_owned(), ("f3".to_owned(), true)),
        ]
        .into();
        let entries = [
            entry("policy/base.toml", "put", "o1", "0644"),
            json!({"domain": "andromeda", "path": "harness.toml", "op": "whiteout"}),
            entry("tools/y/run", "put", "o2", "0755"),
            entry("skills/z/SKILL.md", "put", "o3", "0644"),
        ];
        let mut lisa = entries[3].clone();
        lisa["domain"] = json!("lisa");
        let tree = effective(Output::default(), "andromeda", factory, &entries[..3]).unwrap();
        assert_eq!(
            tree,
            [
                ("policy/base.toml".to_owned(), ("o1".to_owned(), false)),
                ("tools/x/run".to_owned(), ("f3".to_owned(), true)),
                ("tools/y/run".to_owned(), ("o2".to_owned(), true)),
            ]
            .into()
        );
        let tree = effective(Output::default(), "lisa", Tree::new(), &[lisa]).unwrap();
        assert_eq!(tree.len(), 1);
        // An entry without its op or digest cannot be read.
        for bad in [
            json!({"domain": "andromeda", "path": "a"}),
            json!({"domain": "andromeda", "path": "a", "op": "put", "mode": "0644"}),
            json!({"domain": "andromeda", "op": "whiteout"}),
        ] {
            assert!(effective(Output::default(), "andromeda", Tree::new(), &[bad]).is_err());
        }
    }
}
