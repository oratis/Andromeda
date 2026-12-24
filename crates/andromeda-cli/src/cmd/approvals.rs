//! `andromeda approvals list|show|approve|deny` (T10 §4.6.3, F04): the items
//! that ask a person, from `GET /v2/approvals`, and the decision
//! (`POST /v2/approvals/{id}/decide`).
//!
//! - **What is shown** (F04 §3.2): the taint first, then everything the
//!   digest binds (the tool, each action in full: arguments, environment
//!   variables, write roots, every limit; the grants a session scope would
//!   add; any other field as canonical JSON), then the harness's own words,
//!   marked untrusted; why it asks, the scopes offered, the digest (first
//!   16 and last 4), the time left and how often this session was asked.
//!   Before a decision it goes to stderr, beside the prompt.
//!   Every daemon string is escaped (T10 §4.4 rule 7).
//! - **The digest is checked here** before a decision is sent (F04 §3.2
//!   rule 5): a call's is recomputed from its `subject`; a change's (T08
//!   §4.5) from its details with the harness's own function (`DigestInput`,
//!   #427). Before a change is approved, andromedad's record of it and a
//!   fresh preview must agree with the item too (release item 35,
//!   [`live_change`]); what is shown is that preview. One that differs is
//!   refused and nothing is sent; so is a change whose preview is cut
//!   (64 KiB a file, T08 §4.11): what was not shown is not approved (F04
//!   §3.2 rule 3).
//! - **Approving asks for a code** (F04 §6.2.3): 4 characters from
//!   `/dev/urandom`, typed-ahead input discarded first; anything else
//!   cancels. Denying asks for Enter. Without a terminal both need the
//!   whole ID and `--digest`; `--yes` does not stand in for it.
//! - `approve` refuses to run where `ANDROMEDA_SESSION` is set: that is
//!   the harness's context (andromedad refuses it too).
//! - An ID may be given by its first 8 or more characters (T10 §4.4 rule
//!   6) when it names one item among the 200 newest.

use std::io::{IsTerminal as _, Write as _};
use std::time::Duration;

use andromeda_core::encoding::{canonical_json, hex};
use chrono::{DateTime, Utc};
use clap::Subcommand;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::Context;
use crate::client::http::{percent_encode, with_query};
use crate::client::{Client, ClientError, Method};
use crate::failure::{CliError, exit};
use crate::messages::{ApprovalsMsg, ConsoleMsg, Msg};
use crate::output::{Output, sanitize_line, table};

/// `andromeda approvals …`
#[derive(Debug, Subcommand)]
pub(crate) enum ApprovalsCommand {
    /// The items that ask a person (pending ones unless --state says
    /// otherwise).
    List(ListArgs),
    /// One item in full: the actions the kernel resolved, why it asks, its
    /// digest.
    Show {
        /// The item's ID, or at least its first 8 characters.
        id: String,
    },
    /// Approve one item after reading it; asks for a confirmation code.
    Approve(ApproveArgs),
    /// Deny one item.
    Deny(DenyArgs),
    /// Withdraw one pending item without deciding it (operator): whatever
    /// waited for it is refused, and nothing is granted, so no code is asked.
    Cancel {
        /// The item's ID, or at least its first 8 characters.
        #[arg(value_name = "ID")]
        id: String,
    },
}

#[derive(Debug, clap::Args)]
pub(crate) struct ListArgs {
    #[arg(long, value_enum, default_value = "pending")]
    state: State,
    /// Only this session's items (the whole ID).
    #[arg(long, value_name = "ID", value_parser = whole_id)]
    session: Option<String>,
    /// Keep the list up to date; ring the bell when a new item asks.
    #[arg(long)]
    watch: bool,
}

#[derive(Debug, clap::Args)]
pub(crate) struct ApproveArgs {
    /// The item's ID, or at least its first 8 characters (the whole ID
    /// without a terminal).
    id: String,
    /// `session` also allows what the item offers for the rest of the
    /// session, when it offers that.
    #[arg(long, value_enum, default_value = "once")]
    scope: Scope,
    /// The item's whole digest: required without a terminal.
    #[arg(long, value_name = "HEX64")]
    digest: Option<String>,
}

#[derive(Debug, clap::Args)]
pub(crate) struct DenyArgs {
    /// The item's ID, or at least its first 8 characters (the whole ID
    /// without a terminal).
    id: String,
    /// Why, for the harness (at most 500 characters).
    #[arg(long, value_name = "TEXT")]
    reason: Option<String>,
    /// The item's whole digest: required without a terminal.
    #[arg(long, value_name = "HEX64")]
    digest: Option<String>,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum State {
    Pending,
    Approved,
    Denied,
    Expired,
    Cancelled,
    All,
}

impl State {
    fn wire(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::All => "all",
        }
    }
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum Scope {
    Once,
    Session,
}

impl Scope {
    fn wire(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Session => "session",
        }
    }
}

/// The longest `--reason` (F04 §5.5 `note`).
const NOTE_CHARS: usize = 500;

/// How many of the newest items a short ID is looked up among.
const LOOKUP_LIMIT: &str = "200";

pub(crate) fn run(context: &Context, command: &ApprovalsCommand) -> Result<(), CliError> {
    match command {
        ApprovalsCommand::List(args) => list(context, args),
        ApprovalsCommand::Show { id } => show(context, id),
        ApprovalsCommand::Approve(args) => approve(context, args),
        ApprovalsCommand::Deny(args) => deny(context, args),
        ApprovalsCommand::Cancel { id } => cancel(context, id),
    }
}

fn whole(text: &str) -> bool {
    text.len() == 36
        && text.char_indices().all(|(index, c)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

fn whole_id(text: &str) -> Result<String, String> {
    if whole(text) {
        Ok(text.to_ascii_lowercase())
    } else {
        Err("give the whole 36-character ID".to_owned())
    }
}

fn failed(output: Output, exit: u8, message: ApprovalsMsg) -> CliError {
    CliError {
        exit,
        code: None,
        message: output.render(&Msg::Approvals(message)),
        causes: Vec::new(),
    }
}

/// The whole ID `text` names: itself, or the one item among the newest
/// whose ID starts with it (8 characters at least).
fn resolve(context: &Context, client: &Client, text: &str) -> Result<String, CliError> {
    let output = context.output;
    if whole(text) {
        return Ok(text.to_ascii_lowercase());
    }
    let prefix = text.to_ascii_lowercase();
    if prefix.len() < 8 || !prefix.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return Err(failed(output, exit::USAGE, ApprovalsMsg::BadId));
    }
    let path = with_query(
        "/v2/approvals",
        &[("state", Some("all")), ("limit", Some(LOOKUP_LIMIT))],
    );
    let answer = context.request(client, Method::Get, &path, None)?;
    let matches: Vec<String> = items(&answer)
        .iter()
        .filter_map(|item| item["id"].as_str())
        .filter(|id| id.starts_with(&prefix))
        .map(str::to_owned)
        .collect();
    match matches.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(failed(output, exit::NOT_FOUND, ApprovalsMsg::NoSuchItem)),
        many => Err(failed(
            output,
            exit::USAGE,
            ApprovalsMsg::Ambiguous { count: many.len() },
        )),
    }
}

pub(crate) fn items(answer: &Value) -> Vec<Value> {
    answer["approvals"].as_array().cloned().unwrap_or_default()
}

pub(crate) fn item_path(id: &str) -> String {
    format!("/v2/approvals/{}", percent_encode(id))
}

/// `L3` for `l3_external_side_effect`.
pub(crate) fn risk(item: &Value) -> String {
    item["risk"]
        .as_str()
        .and_then(|risk| risk.split('_').next())
        .map_or_else(
            || "—".to_owned(),
            |level| sanitize_line(&level.to_ascii_uppercase()),
        )
}

/// Time left until `expires_at`: `08:41` under an hour, `23:58h` beyond.
pub(crate) fn left(item: &Value, now: DateTime<Utc>) -> Option<String> {
    let until: DateTime<Utc> = item["expires_at"].as_str()?.parse().ok()?;
    let seconds = (until - now).num_seconds().max(0);
    Some(if seconds < 3600 {
        format!("{:02}:{:02}", seconds / 60, seconds % 60)
    } else {
        format!("{:02}:{:02}h", seconds / 3600, seconds % 3600 / 60)
    })
}

pub(crate) fn short(id: &Value) -> String {
    id.as_str().map_or_else(
        || "—".to_owned(),
        |id| sanitize_line(&id.chars().take(8).collect::<String>()),
    )
}

/// The list as table lines, with the count after it.
fn list_lines(output: Output, answer: &Value, state: State, now: DateTime<Utc>) -> Vec<String> {
    let render = |message: ApprovalsMsg| output.render(&Msg::Approvals(message));
    let found = items(answer);
    if found.is_empty() {
        return vec![render(ApprovalsMsg::NoneListed {
            state: state.wire().to_owned(),
        })];
    }
    let mut rows = vec![
        render(ApprovalsMsg::ListHeader)
            .split('\t')
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    ];
    for item in &found {
        let pending = item["state"] == "pending";
        rows.push(vec![
            short(&item["id"]),
            sanitize_line(item["kind"].as_str().unwrap_or("?")),
            risk(item),
            render(if item["tainted"] == true {
                ApprovalsMsg::Yes
            } else {
                ApprovalsMsg::No
            }),
            if pending {
                left(item, now).unwrap_or_else(|| "—".to_owned())
            } else {
                sanitize_line(item["state"].as_str().unwrap_or("?"))
            },
            short(&item["session"]),
            sanitize_line(
                &item["summary"]
                    .as_str()
                    .unwrap_or("")
                    .chars()
                    .take(60)
                    .collect::<String>(),
            ),
        ]);
    }
    let mut lines = table(&rows);
    lines.push(render(ApprovalsMsg::ListFooter {
        pending: answer["counts"]["pending"].as_u64().unwrap_or(0),
    }));
    lines
}

/// `andromeda approvals list [--state …] [--session ID] [--watch]`.
fn list(context: &Context, args: &ListArgs) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let state = args.state.wire();
    let base = |since: Option<&str>| {
        with_query(
            "/v2/approvals",
            &[
                ("state", Some(state)),
                ("session", args.session.as_deref()),
                // `long_poll` adds `wait_seconds` itself.
                ("since_rev", since),
            ],
        )
    };
    if !args.watch {
        if output.json {
            let body = context.request_raw(&client, Method::Get, &base(None), None)?;
            return Output::raw(&body);
        }
        let answer = context.request(&client, Method::Get, &base(None), None)?;
        return print_lines(&list_lines(output, &answer, args.state, Utc::now()));
    }
    let mut answer = context.request(&client, Method::Get, &base(None), None)?;
    let mut shown_rev = None;
    let mut pending_before: Option<std::collections::BTreeSet<String>> = None;
    let mut failures = 0_usize;
    loop {
        let rev = answer["rev"].as_u64().unwrap_or(0);
        if shown_rev != Some(rev) {
            let pending = pending_ids(&answer);
            if output.json {
                print_lines(&[answer.to_string()])?;
            } else {
                let mut lines = vec![output.render(&Msg::Approvals(ApprovalsMsg::WatchHeader {
                    at: Utc::now().format("%H:%M:%S UTC").to_string(),
                }))];
                lines.extend(list_lines(output, &answer, args.state, Utc::now()));
                print_lines(&lines)?;
                // A new item asks: ring the terminal's bell (stderr, so a
                // pipe of stdout stays text).
                if pending_before
                    .as_ref()
                    .is_some_and(|before| pending.iter().any(|id| !before.contains(id)))
                {
                    let _ = std::io::stderr().write_all(b"\x07");
                }
            }
            pending_before = Some(pending);
            shown_rev = Some(rev);
        }
        let since = rev.to_string();
        let asked = std::time::Instant::now();
        match client.long_poll(&base(Some(&since)), Duration::from_secs(25)) {
            Ok(next) => {
                failures = 0;
                // Nothing changed and the answer came at once: wait a
                // little before asking again, never in a tight loop.
                if next["rev"] == answer["rev"] {
                    std::thread::sleep(Duration::from_secs(1).saturating_sub(asked.elapsed()));
                }
                answer = next;
            }
            Err(error) if error.may_be_restart() => {
                let seconds = [1, 2, 5, 10][failures.min(3)];
                failures += 1;
                std::thread::sleep(Duration::from_secs(seconds));
            }
            Err(error) => return Err(CliError::from_client(&error, &client, output)),
        }
    }
}

fn print_lines(lines: &[String]) -> Result<(), CliError> {
    let mut text = lines.join("\n");
    text.push('\n');
    // Every daemon string in them is escaped.
    Output::raw(text.as_bytes())
}

/// The IDs of the pending items listed: a new one rings the bell, even when
/// another was decided meanwhile and the count stayed the same (#280
/// review).
fn pending_ids(answer: &Value) -> std::collections::BTreeSet<String> {
    answer["approvals"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item["state"] == "pending")
        .filter_map(|item| item["id"].as_str().map(str::to_owned))
        .collect()
}

/// An argument as it would be typed: quoted (JSON-style) when it is empty
/// or has spaces, quotes or anything unusual, so `["push origin"]` never
/// looks like two arguments (#280 review).
fn word(value: &Value) -> String {
    let Some(text) = value.as_str() else {
        return sanitize_line(&value.to_string());
    };
    let plain = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@%+,".contains(c));
    if plain {
        text.to_owned()
    } else {
        sanitize_line(&Value::String(text.to_owned()).to_string())
    }
}

/// What is left of `object` once `shown` keys are taken out, as canonical
/// JSON; `None` when nothing is left. Fields this CLI does not render on
/// their own are shown this way, so a field added later is never hidden.
fn rest(object: &Value, shown: &[&str]) -> Option<String> {
    let mut rest = object.clone();
    let map = rest.as_object_mut()?;
    map.retain(|key, _| !shown.contains(&key.as_str()));
    (!map.is_empty()).then(|| sanitize_line(&canonical_json::to_string(&rest)))
}

/// One action of `subject.actions`, as lines: everything the digest binds
/// (F04 §3.2 rule 1, §5.3), each daemon string escaped.
fn action_lines(index: usize, action: &Value) -> Vec<String> {
    let kind = sanitize_line(action["kind"].as_str().unwrap_or("?"));
    let text = |value: &Value| sanitize_line(value.as_str().unwrap_or("?"));
    let pad = format!("     {:<9} ", "");
    match action["kind"].as_str() {
        Some("execute") => {
            let mut words = vec![word(&action["program"])];
            words.extend(action["args"].as_array().into_iter().flatten().map(word));
            let mut lines = vec![
                format!("  {index}  {kind:<9} {}", words.join(" ")),
                // Quoted when unusual, so a value with spaces cannot pass
                // for more fields (#280 review).
                format!(
                    "{pad}cwd {} · network {}",
                    word(&action["cwd"]),
                    text(&action["network"])
                ),
                format!("{pad}env {}", text(&action["env"]["mode"])),
            ];
            match &action["env"]["vars"] {
                Value::Object(vars) => {
                    for (name, value) in vars {
                        lines.push(format!("{pad}  {}={}", sanitize_line(name), word(value)));
                    }
                }
                Value::Null => {}
                other => lines.push(format!("{pad}  {}", sanitize_line(&other.to_string()))),
            }
            if let Some(env_rest) = rest(&action["env"], &["mode", "vars"]) {
                lines.push(format!("{pad}  {env_rest}"));
            }
            for root in action["write_roots"].as_array().into_iter().flatten() {
                lines.push(format!("{pad}write {}", word(root)));
            }
            let limits: Vec<String> = action["limits"]
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(_, value)| !value.is_null())
                .map(|(name, value)| {
                    format!(
                        "{} {}",
                        sanitize_line(name),
                        sanitize_line(&value.to_string())
                    )
                })
                .collect();
            if !limits.is_empty() {
                lines.push(format!("{pad}limits {}", limits.join(" · ")));
            }
            if let Some(other) = rest(
                action,
                &[
                    "kind",
                    "program",
                    "args",
                    "cwd",
                    "env",
                    "network",
                    "write_roots",
                    "limits",
                ],
            ) {
                lines.push(format!("{pad}{other}"));
            }
            lines
        }
        Some("network_request") => {
            let mut lines = vec![format!(
                "  {index}  {kind:<9} {}:{}",
                text(&action["host"]),
                action["port"]
                    .as_u64()
                    .map_or_else(|| "?".to_owned(), |port| port.to_string())
            )];
            if let Some(other) = rest(action, &["kind", "host", "port"]) {
                lines.push(format!("{pad}{other}"));
            }
            lines
        }
        _ => vec![format!(
            "  {index}  {kind:<9} {}",
            rest(action, &["kind"]).unwrap_or_default()
        )],
    }
}

pub(crate) fn text(value: &Value) -> Option<String> {
    value.as_str().map(sanitize_line)
}

/// The taint's sources: kind, reference and time.
fn taint_sources(details: &Value) -> Vec<String> {
    details["taint_sources"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|source| {
            let at = source["at"]
                .as_str()
                .and_then(|at| at.parse::<DateTime<Utc>>().ok())
                .map(|at| format!(" ({})", at.format("%H:%M:%SZ")))
                .unwrap_or_default();
            format!(
                "{} {}{at}",
                text(&source["kind"]).unwrap_or_default(),
                text(&source["reference"]).unwrap_or_default()
            )
        })
        .collect()
}

/// What the item would do (F04 §3.2 rule 1): a change's files, or a call's
/// tool, actions, the grants a session scope would add and the rest of
/// what the digest binds; then the harness's own words, marked untrusted.
fn body_lines(output: Output, item: &Value) -> Vec<String> {
    let render = |message: ApprovalsMsg| output.render(&Msg::Approvals(message));
    let details = &item["details"];
    let mut lines = Vec::new();
    // What is shown follows what the digest covers (`digest_kind`), as
    // `checked` does, not the item's `kind`.
    if item["digest_kind"] == "call_subject" {
        let subject = &item["subject"];
        lines.push(render(ApprovalsMsg::Tool {
            name: text(&subject["tool"]).unwrap_or_else(|| "?".to_owned()),
        }));
        lines.push(render(ApprovalsMsg::ActionsTitle));
        for (index, action) in subject["actions"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            lines.extend(action_lines(index + 1, action));
        }
        let grants: Vec<String> = subject["offered_grants"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|grant| sanitize_line(&canonical_json::to_string(grant)))
            .collect();
        // Only where a session scope is offered: a tainted session gets
        // none (#280 review).
        let session_offered = item["scopes"]
            .as_array()
            .is_some_and(|scopes| scopes.iter().any(|scope| scope == "session"));
        if !grants.is_empty() && session_offered {
            lines.push(render(ApprovalsMsg::SessionGrants { grants }));
        }
        // #254: a list of keys in andromedad's words; [] is "nothing more",
        // an answer without the list is unknown (ADR 0007).
        match details["confirms_for_session"].as_array() {
            Some(keys) if keys.is_empty() => {}
            Some(keys) => {
                lines.push(render(ApprovalsMsg::ConfirmsForSession));
                for key in keys {
                    lines.push(render(ApprovalsMsg::ConfirmsForSessionKey {
                        key: key.as_str().map_or_else(|| "?".to_owned(), sanitize_line),
                    }));
                }
            }
            None => lines.push(render(ApprovalsMsg::ConfirmsForSessionUnknown)),
        }
        // What else the digest binds, so nothing bound goes unseen.
        if let Some(other) = rest(
            subject,
            &[
                "tool",
                "actions",
                "offered_grants",
                "tainted",
                "reason_codes",
            ],
        ) {
            lines.push(render(ApprovalsMsg::Binds { text: other }));
        }
    } else {
        lines.push(render(ApprovalsMsg::OperationsTitle));
        for operation in details["operations"].as_array().into_iter().flatten() {
            lines.push(format!(
                "  {:<7} {}:{}{}",
                text(&operation["op"]).unwrap_or_default(),
                text(&operation["domain"]).unwrap_or_default(),
                text(&operation["path"]).unwrap_or_default(),
                operation["size"]
                    .as_u64()
                    .map(|size| format!(" ({size} B)"))
                    .unwrap_or_default()
            ));
        }
    }
    lines.push(render(ApprovalsMsg::Untrusted {
        text: text(&item["summary"]).unwrap_or_default(),
    }));
    if item["digest_kind"] != "call_subject"
        && let Some(rationale) = text(&details["rationale"])
    {
        lines.push(render(ApprovalsMsg::Untrusted { text: rationale }));
    }
    lines
}

/// Why it asks: the kernel's reasons with their messages (a call's
/// `details.reasons`, a change's `details.why`, changes.rs), else the codes.
fn reasons_of(item: &Value) -> Vec<String> {
    let details = &item["details"];
    let reasons = details["reasons"]
        .as_array()
        .or_else(|| details["why"].as_array());
    reasons.map_or_else(
        || {
            item["reason_codes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(text)
                .collect()
        },
        |reasons| {
            reasons
                .iter()
                .map(|reason| {
                    format!(
                        "{}: {}",
                        text(&reason["code"]).unwrap_or_default(),
                        text(&reason["message"]).unwrap_or_default()
                    )
                })
                .collect()
        },
    )
}

/// Whether the item is tainted: the checked subject's flag (the digest
/// binds it), or the item's.
pub(crate) fn tainted(item: &Value) -> bool {
    item["subject"]["tainted"] == true || item["tainted"] == true
}

/// The item as `show` prints it (F04 §3.2's order: the taint and what it
/// would do first).
pub(crate) fn show_lines(output: Output, item: &Value, now: DateTime<Utc>) -> Vec<String> {
    show_parts(output, item, now).0
}

/// [`show_lines`], with where each file of a change starts among them
/// (the console's `Tab`): a change item's lines end with [`change_lines`].
pub(crate) fn show_parts(
    output: Output,
    item: &Value,
    now: DateTime<Utc>,
) -> (Vec<String>, Vec<usize>) {
    let mut lines = head_lines(output, item, now);
    let mut files = Vec::new();
    if item["digest_kind"] == "change" {
        let (more, starts) = change_lines(output, &item["details"]);
        files = starts
            .into_iter()
            .map(|start| start + lines.len())
            .collect();
        lines.extend(more);
    }
    (lines, files)
}

/// What a change item's digest binds beyond its operations, and what it
/// would do (F04 §3.2, §5.1): the proposer and base generation, the
/// classification, the effects, T08-6's findings, then each file of the
/// preview; with where each file starts.
pub(crate) fn change_lines(output: Output, details: &Value) -> (Vec<String>, Vec<usize>) {
    let render = |message: ConsoleMsg| output.render(&Msg::Console(message));
    let json = |value: &Value| sanitize_line(&canonical_json::to_string(value));
    let mut lines = vec![
        render(ConsoleMsg::ChangeBase {
            proposer: json(&details["proposer"]),
            base_generation: json(&details["base_generation"]),
        }),
        render(ConsoleMsg::ChangeClassification {
            text: json(&details["classification"]),
        }),
        render(ConsoleMsg::ChangeEffects {
            text: json(&details["effects"]),
        }),
    ];
    for warning in details["warnings"].as_array().into_iter().flatten() {
        lines.push(render(ConsoleMsg::ChangeWarning {
            text: json(warning),
        }));
    }
    if details["files"]
        .as_array()
        .is_some_and(|files| !files.is_empty())
    {
        lines.push(render(ConsoleMsg::DiffsByDaemon));
    }
    let mut files = Vec::new();
    for file in details["files"].as_array().into_iter().flatten() {
        files.push(lines.len());
        lines.extend(file_lines(output, file));
    }
    (lines, files)
}

/// One file of a change (T08 §4.11's preview) or of a generation diff: a
/// heading, then the diff, or a binary's size and digest.
pub(crate) fn file_lines(output: Output, file: &Value) -> Vec<String> {
    let render = |message: ConsoleMsg| output.render(&Msg::Console(message));
    let text = |key: &str| file[key].as_str().map(sanitize_line).unwrap_or_default();
    let mut lines = vec![render(ConsoleMsg::FileHeader {
        name: format!("{}:{}", text("domain"), text("path")),
        op: text("op"),
        mode: text("mode"),
    })];
    if file["is_text"] == true {
        // Split at `\n` only: `lines` would drop the `\r` of a `\r\n`, which
        // changes what a script does (`#!/bin/sh\r`); it shows as `\x0d`.
        lines.extend(
            file["diff"]
                .as_str()
                .unwrap_or_default()
                .split_terminator('\n')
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

/// The head of [`show_lines`]: everything but a change's details.
fn head_lines(output: Output, item: &Value, now: DateTime<Utc>) -> Vec<String> {
    let render = |message: ApprovalsMsg| output.render(&Msg::Approvals(message));
    let details = &item["details"];
    let mut lines = vec![
        render(ApprovalsMsg::Title {
            id: text(&item["id"]).unwrap_or_else(|| "?".to_owned()),
            state: text(&item["state"]).unwrap_or_else(|| "?".to_owned()),
            left: (item["state"] == "pending")
                .then(|| left(item, now))
                .flatten(),
        }),
        render(ApprovalsMsg::Facts {
            kind: text(&item["kind"]).unwrap_or_else(|| "?".to_owned()),
            risk: risk(item),
            session: item["session"].as_str().map(|_| short(&item["session"])),
            origin: text(&details["session_origin"]["origin"]),
            generation: item["generation"].as_u64(),
        }),
    ];
    // The checked subject's taint, as the digest binds it (#280 review).
    if tainted(item) {
        lines.push(render(ApprovalsMsg::Tainted {
            sources: taint_sources(details),
            dropped: details["taint_dropped"].as_u64().unwrap_or(0),
        }));
    }
    lines.extend(body_lines(output, item));
    lines.push(render(ApprovalsMsg::Reasons {
        reasons: reasons_of(item),
    }));
    lines.push(render(ApprovalsMsg::Scopes {
        scopes: item["scopes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(text)
            .collect(),
    }));
    let digest = item["digest"].as_str().unwrap_or("");
    lines.push(render(ApprovalsMsg::Digest {
        short: if digest.len() > 20
            && digest.is_char_boundary(16)
            && digest.is_char_boundary(digest.len() - 4)
        {
            sanitize_line(&format!(
                "{}…{}",
                &digest[..16],
                &digest[digest.len() - 4..]
            ))
        } else {
            sanitize_line(digest)
        },
    }));
    let stats = &details["ask_stats"];
    if let (Some(asked), Some(denied)) = (stats["asked"].as_u64(), stats["denied"].as_u64()) {
        lines.push(render(ApprovalsMsg::AskStats {
            asked,
            denied,
            minutes: stats["window_seconds"].as_u64().unwrap_or(3600) / 60,
        }));
    }
    lines
}

fn fetch(context: &Context, client: &Client, id: &str) -> Result<Value, CliError> {
    let answer = context.request(client, Method::Get, &item_path(id), None)?;
    Ok(answer["approval"].clone())
}

/// `andromeda approvals show <ID>`.
fn show(context: &Context, id: &str) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let id = resolve(context, &client, id)?;
    if output.json {
        let body = context.request_raw(&client, Method::Get, &item_path(&id), None)?;
        return Output::raw(&body);
    }
    let item = fetch(context, &client, &id)?;
    print_lines(&show_lines(output, &item, Utc::now()))
}

/// A call's digest as F04 §5.3 defines it, from the subject andromedad
/// sent.
pub(crate) fn call_digest(subject: &Value) -> String {
    let mut hash = Sha256::new();
    hash.update(andromeda_policy::APPROVAL_DOMAIN.as_bytes());
    hash.update(canonical_json::to_string(subject).as_bytes());
    hex::encode(&hash.finalize())
}

/// A change's digest as T08 §4.5 defines it, from a change record or a
/// change item's details as andromedad serves them: the harness's own
/// `DigestInput` (#427), so this CLI and andromedad cannot drift. `None`
/// when they do not carry what it covers.
pub(crate) fn change_digest(served: &Value) -> Option<String> {
    serde_json::from_value::<andromeda_harness::change::DigestInput>(served.clone())
        .ok()
        .map(|input| input.digest().as_str().to_owned())
}

/// Before a change is approved (release item 35): andromedad's own record
/// of the change and a fresh preview (T08 §4.11) must agree with the item.
/// The change is still awaiting approval; the digest recomputed from the
/// record is the item's; the preview's digest is the item's and its files
/// are the record's operations, one each, in order: the same domain, path
/// and op, a put's mode, a binary's size and sha256. A text put's new
/// content is served only as its diff, so its sha256 is held by the digest
/// (andromedad's preview reads the content by it and refuses one that
/// does not match). Every file's diff must be there to its end: a preview
/// cut at 64 KiB (T08 §4.11) leaves content nobody was shown, so the
/// change is not approved here, by any surface (F04 §3.2 rule 3); it can
/// still be denied. The item to show is returned, with the fresh
/// preview's files and effects in place of those recorded when it asked.
pub(crate) fn live_change(
    output: Output,
    client: &Client,
    item: &Value,
    digest: &str,
) -> Result<Value, CliError> {
    let differs = |what: &str| {
        failed(
            output,
            exit::RUNTIME,
            ApprovalsMsg::ChangeDiffers {
                what: what.to_owned(),
            },
        )
    };
    let request = |method: Method, path: &str| {
        client
            .send(method, path, None)
            .map_err(|error| CliError::from_client(&error, client, output))
    };
    let Some(id) = item["change"].as_str().filter(|id| whole(id)) else {
        return Err(differs("change"));
    };
    let id = percent_encode(id);
    let record = request(Method::Get, &format!("/v2/changes/{id}"))?
        .get("change")
        .cloned()
        .unwrap_or_default();
    if record["state"] != "awaiting_approval" {
        return Err(failed(
            output,
            exit::CONFLICT,
            ApprovalsMsg::ChangeNotAwaiting {
                state: sanitize_line(record["state"].as_str().unwrap_or("?")),
            },
        ));
    }
    if record["id"] != item["change"] || change_digest(&record).as_deref() != Some(digest) {
        return Err(differs("record"));
    }
    let preview = request(Method::Post, &format!("/v2/changes/{id}/preview"))?;
    if preview["digest"] != digest {
        return Err(differs("preview.digest"));
    }
    let operations = record["operations"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let files = preview["files"].as_array().map_or(&[][..], Vec::as_slice);
    if files.len() != operations.len() {
        return Err(differs("preview.files"));
    }
    for (file, op) in files.iter().zip(operations) {
        let same = |key: &str| file[key] == op[key];
        let put = op["op"] == "put";
        // What is shown as binary (anything but `is_text: true`) is checked
        // as binary; a flag that is not a boolean is not read at all (#428
        // review, ADR 0007).
        let binary = file["is_text"] != true;
        if !file["is_text"].is_boolean()
            || !same("domain")
            || !same("path")
            || !same("op")
            || (put && !same("mode"))
            || (put && binary && !(same("sha256") && same("size")))
        {
            return Err(differs(&format!(
                "preview.files: {}:{}",
                text(&op["domain"]).unwrap_or_default(),
                text(&op["path"]).unwrap_or_default()
            )));
        }
    }
    let cut: Vec<String> = files
        .iter()
        .filter(|file| !shown_whole(file))
        .map(|file| {
            format!(
                "{}:{}",
                text(&file["domain"]).unwrap_or_default(),
                text(&file["path"]).unwrap_or_default()
            )
        })
        .collect();
    if !cut.is_empty() {
        return Err(failed(
            output,
            exit::RUNTIME,
            ApprovalsMsg::ChangeCut { files: cut },
        ));
    }
    let mut shown = item.clone();
    shown["details"]["files"] = preview["files"].clone();
    shown["details"]["effects"] = preview["effects"].clone();
    Ok(shown)
}

/// Whether a preview's file is shown to its end. andromedad leaves
/// `truncated` out unless it cut the diff (T08 §4.11); a value that is not
/// a boolean says nothing, so it counts as cut (ADR 0007).
fn shown_whole(file: &Value) -> bool {
    matches!(file.get("truncated"), None | Some(Value::Bool(false)))
}

/// What a decision needs before it is sent: the item pending, a digest
/// given matching, and the digest checked here (F04 §3.2 rule 5).
pub(crate) fn checked(
    output: Output,
    item: &Value,
    given: Option<&str>,
    approving: bool,
) -> Result<String, CliError> {
    let state = item["state"].as_str().unwrap_or("?");
    if state != "pending" {
        return Err(failed(
            output,
            exit::CONFLICT,
            ApprovalsMsg::NotPending {
                state: sanitize_line(state),
            },
        ));
    }
    let digest = item["digest"].as_str().unwrap_or("").to_owned();
    if let Some(given) = given
        && !given.eq_ignore_ascii_case(&digest)
    {
        return Err(failed(output, exit::CONFLICT, ApprovalsMsg::NotThisDigest));
    }
    match item["digest_kind"].as_str() {
        Some("call_subject") => {
            if !item["subject"].is_object() || call_digest(&item["subject"]) != digest {
                return Err(failed(output, exit::RUNTIME, ApprovalsMsg::DigestDiffers));
            }
        }
        Some("change") if approving => {
            if change_digest(&item["details"]).as_deref() != Some(digest.as_str()) {
                return Err(failed(output, exit::RUNTIME, ApprovalsMsg::DigestDiffers));
            }
        }
        // A denial cannot widen anything; it carries the digest shown.
        _ if !approving => {}
        other => {
            return Err(failed(
                output,
                exit::RUNTIME,
                ApprovalsMsg::CannotVerify {
                    kind: sanitize_line(other.unwrap_or("(none)")),
                },
            ));
        }
    }
    Ok(digest)
}

/// Sends the decision; prints the outcome, or explains the refusal.
fn decide(context: &Context, client: &Client, id: &str, body: &Value) -> Result<(), CliError> {
    let output = context.output;
    let path = format!("{}/decide", item_path(id));
    let answer = client
        .send_raw(Method::Post, &path, Some(body))
        .map_err(|error| decision_failed(output, client, &error))?;
    if output.json {
        return Output::raw(&answer);
    }
    let answer: Value = serde_json::from_slice(&answer).unwrap_or(Value::Null);
    let item = &answer["approval"];
    let seq = item["audit"]["decided_seq"].as_u64();
    output.line(&Msg::Approvals(if body["decision"] == "approve" {
        ApprovalsMsg::Approved {
            scope: sanitize_line(item["scope"].as_str().unwrap_or("once")),
            seq,
        }
    } else {
        ApprovalsMsg::Denied { seq }
    }))
}

/// F04 §4.2's refusals of a decision, said plainly.
pub(crate) fn decision_failed(output: Output, client: &Client, error: &ClientError) -> CliError {
    let ClientError::Http(failure) = error else {
        return CliError::from_client(error, client, output);
    };
    let details = failure.details.as_ref().unwrap_or(&Value::Null);
    let message = match (failure.status, failure.code.as_deref()) {
        (409, Some("revision_conflict")) => Some((
            exit::CONFLICT,
            ApprovalsMsg::NotPending {
                state: sanitize_line(details["state"].as_str().unwrap_or("?")),
            },
        )),
        (409, Some("approval_digest_mismatch")) => Some((exit::CONFLICT, ApprovalsMsg::Replaced)),
        (403, _) if details["reason"] == "agent_surface" => {
            let evidence = sanitize_line(details["evidence"].as_str().unwrap_or(""));
            // F04 §6.2.2 check 4(a): this shell has the flag every agent
            // process has, so the cause is its own environment.
            let no_new_privs = matches!(
                crate::privs::chain(),
                crate::privs::Chain::Set | crate::privs::Chain::Unknown
            ) || evidence.contains("no_new_privs")
                || evidence.contains("NoNewPrivs");
            Some((
                exit::PRINCIPAL,
                if no_new_privs {
                    ApprovalsMsg::AgentSurfaceNoNewPrivs { evidence }
                } else {
                    ApprovalsMsg::AgentSurface { evidence }
                },
            ))
        }
        _ => None,
    };
    match message {
        Some((exit, message)) => CliError {
            exit,
            code: failure.code.clone(),
            message: output.render(&Msg::Approvals(message)),
            causes: Vec::new(),
        },
        None => CliError::from_client(error, client, output),
    }
}

/// Where a decision is being made without a terminal, it must name the
/// whole ID and the digest: nothing is decided by accident.
fn unattended(output: Output, id: &str, digest: Option<&str>) -> Result<bool, CliError> {
    if std::io::stdin().is_terminal() {
        return Ok(false);
    }
    if !whole(id) || digest.is_none_or(|digest| digest.len() != 64) {
        return Err(failed(output, exit::USAGE, ApprovalsMsg::NeedsDigest));
    }
    Ok(true)
}

/// Prints the item where the person deciding reads it: stderr, beside the
/// prompt, so a redirected stdout cannot hide what is approved (#280
/// review).
fn present(output: Output, item: &Value) {
    let mut text = show_lines(output, item, Utc::now()).join("\n");
    text.push('\n');
    let mut stderr = std::io::stderr();
    let _ = stderr.write_all(text.as_bytes());
    let _ = stderr.flush();
}

/// `andromeda approvals approve <ID> [--scope once|session] [--digest HEX]`.
fn approve(context: &Context, args: &ApproveArgs) -> Result<(), CliError> {
    let output = context.output;
    // The harness's context (T09 §4.3): andromedad refuses it as well.
    if std::env::var_os("ANDROMEDA_SESSION").is_some() {
        return Err(failed(
            output,
            exit::PRINCIPAL,
            ApprovalsMsg::HarnessContext,
        ));
    }
    let unattended = unattended(output, &args.id, args.digest.as_deref())?;
    let client = context.client();
    let id = resolve(context, &client, &args.id)?;
    let item = fetch(context, &client, &id)?;
    let digest = checked(output, &item, args.digest.as_deref(), true)?;
    let shown = if item["digest_kind"] == "change" {
        live_change(output, &client, &item, &digest)?
    } else {
        item.clone()
    };
    let scope = args.scope.wire();
    let offered: Vec<String> = item["scopes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(sanitize_line)
        .collect();
    if !offered.iter().any(|offer| offer == scope) {
        return Err(failed(
            output,
            exit::USAGE,
            ApprovalsMsg::ScopeNotOffered { offered },
        ));
    }
    if !unattended {
        present(output, &shown);
        let tainted = tainted(&shown);
        let yes = super::control::code_confirmed(output, |code| {
            Msg::Approvals(ApprovalsMsg::CodePrompt { code, tainted })
        })?;
        if !yes {
            return Err(failed(output, exit::RUNTIME, ApprovalsMsg::Cancelled));
        }
    }
    decide(
        context,
        &client,
        &id,
        &json!({"decision": "approve", "digest": digest, "scope": scope, "surface": "cli",
                "note": null}),
    )
}

/// `andromeda approvals deny <ID> [--reason TEXT] [--digest HEX]`.
fn deny(context: &Context, args: &DenyArgs) -> Result<(), CliError> {
    let output = context.output;
    if args
        .reason
        .as_ref()
        .is_some_and(|reason| reason.chars().count() > NOTE_CHARS)
    {
        return Err(failed(output, exit::USAGE, ApprovalsMsg::ReasonTooLong));
    }
    let unattended = unattended(output, &args.id, args.digest.as_deref())?;
    let client = context.client();
    let id = resolve(context, &client, &args.id)?;
    let item = fetch(context, &client, &id)?;
    let digest = checked(output, &item, args.digest.as_deref(), false)?;
    if !unattended {
        present(output, &item);
        let mut stderr = std::io::stderr();
        let _ = rustix::termios::tcflush(std::io::stdin(), rustix::termios::QueueSelector::IFlush);
        let _ = stderr.write_all(
            output
                .render(&Msg::Approvals(ApprovalsMsg::DenyPrompt))
                .as_bytes(),
        );
        let _ = stderr.flush();
        let line = super::keys::read_stdin(64, true)
            .map_err(|error| CliError::runtime(format!("cannot read the answer: {error}")))?;
        // End of input cancels; Enter (whatever was typed) denies.
        if line.is_empty() {
            return Err(failed(output, exit::RUNTIME, ApprovalsMsg::Cancelled));
        }
    }
    decide(
        context,
        &client,
        &id,
        &json!({"decision": "deny", "digest": digest, "surface": "cli", "note": args.reason}),
    )
}

/// `andromeda approvals cancel <ID>` (T10 §4.6.3; coordinator,
/// 2026-12-14): `POST /v2/approvals/{id}/cancel` with `{}`. Not a decision:
/// the item is shown (on stderr) and withdrawn without a confirmation code,
/// since it grants nothing; whatever waited for it (a hook, a change) is
/// refused, and andromedad audits `approval.cancelled`. The whole ID or a
/// unique prefix of at least 8 characters, terminal or not: no digest binds
/// a cancel. An item no longer pending is refused here and by andromedad.
fn cancel(context: &Context, id: &str) -> Result<(), CliError> {
    let output = context.output;
    let client = context.client();
    let id = resolve(context, &client, id)?;
    let item = fetch(context, &client, &id)?;
    if item["state"] != "pending" {
        return Err(failed(
            output,
            exit::CONFLICT,
            ApprovalsMsg::NotPending {
                state: sanitize_line(item["state"].as_str().unwrap_or("?")),
            },
        ));
    }
    if !output.json {
        present(output, &item);
    }
    let path = format!("{}/cancel", item_path(&id));
    let answer = client
        .send_raw(Method::Post, &path, Some(&json!({})))
        .map_err(|error| decision_failed(output, &client, &error))?;
    if output.json {
        return Output::raw(&answer);
    }
    output.line(&Msg::Approvals(ApprovalsMsg::Withdrawn {
        id: sanitize_line(&id.chars().take(8).collect::<String>()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_left_read_like_f04() {
        let now: DateTime<Utc> = "2026-12-03T15:13:30Z".parse().unwrap();
        let item = |at: &str| json!({"expires_at": at});
        assert_eq!(
            left(&item("2026-12-03T15:22:11Z"), now).as_deref(),
            Some("08:41")
        );
        assert_eq!(
            left(&item("2026-12-04T15:11:30Z"), now).as_deref(),
            Some("23:58h")
        );
        assert_eq!(
            left(&item("2026-12-03T15:00:00Z"), now).as_deref(),
            Some("00:00")
        );
        assert_eq!(risk(&json!({"risk": "l3_external_side_effect"})), "L3");
    }

    /// Release item 35: a change's digest recomputed here is T08 §4.5's, as
    /// the harness's shared golden vector has it (computed independently,
    /// a non-ASCII path among its operations); read from the file, so a
    /// change to the definition fails here as well. Any covered field
    /// changed gives another digest; what it does not cover does not.
    #[test]
    fn a_change_digest_is_the_harness_golden_vector() {
        let golden: Value = serde_json::from_str(include_str!(
            "../../../andromeda-harness/tests/golden/change_digest.json"
        ))
        .unwrap();
        let served = &golden["served"];
        assert_eq!(change_digest(served).as_deref(), golden["digest"].as_str());
        let mut uncovered = served.clone();
        uncovered["title"] = json!("something else");
        uncovered["operations"][0]["size"] = json!(999);
        assert_eq!(
            change_digest(&uncovered).as_deref(),
            golden["digest"].as_str()
        );
        for (path, value) in [
            ("/base_generation", json!(8)),
            ("/proposer", json!("operator")),
            ("/operations/0/mode", json!("0755")),
            ("/operations/2/path", json!("skills/日记 ete/SKILL.md")),
            ("/classification/executable", json!(false)),
        ] {
            let mut changed = served.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert_ne!(
                change_digest(&changed).as_deref(),
                golden["digest"].as_str(),
                "{path}"
            );
        }
        let mut missing = served.clone();
        missing.as_object_mut().unwrap().remove("classification");
        assert_eq!(change_digest(&missing), None);
    }

    /// F04 §5.3: the digest recomputed here from a subject's JSON is the
    /// one the broker stores (`andromeda_policy::approval_digest` over the
    /// typed subject), and one changed byte gives another.
    #[test]
    fn a_call_digest_is_recomputed_from_its_subject() {
        let subject = andromeda_policy::ApprovalSubject {
            session: "7979a783-3202-4c37-81e0-5504bb5f6049".parse().unwrap(),
            envelope: "7979a783-3202-4c37-81e0-5504bb5f6050".parse().unwrap(),
            call: "7979a783-3202-4c37-81e0-5504bb5f6051".parse().unwrap(),
            tool: "bash".into(),
            actions: vec![
                serde_json::from_value(
                    json!({"kind": "network_request", "host": "github.com", "port": 443}),
                )
                .unwrap(),
            ],
            input_digest: "0".repeat(64),
            generation: andromeda_core::GenerationId::new(17).unwrap(),
            posture_digest: "a".repeat(64),
            change_digest: None,
            offered_grants: vec![],
            tainted: true,
            reason_codes: vec!["needs_confirmation".into()],
        };
        let wire = serde_json::to_value(&subject).unwrap();
        assert_eq!(
            call_digest(&wire),
            andromeda_policy::approval_digest(&subject)
        );
        let mut other = wire.clone();
        other["actions"][0]["port"] = json!(444);
        assert_ne!(call_digest(&wire), call_digest(&other));
    }
}
