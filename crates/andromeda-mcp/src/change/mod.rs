//! The change and generation tools (T09 §4.5.2, T09-6): what LISA uses to
//! read the harness, propose changes, preview, apply, withdraw and roll
//! back through T08's pipeline. Nothing here decides: the kernel classifies
//! and judges each change when it is proposed (T08 §4.7), and a person
//! confirms what needs confirming outside the conversation (F04).
//!
//! - Proposals, rollback requests, applies and withdrawals carry the
//!   caller's session (T09 §4.3): T08-7 records who applied a change and
//!   lets a harness session withdraw only its own. The read-only tools need
//!   none.
//! - Text that people or the model wrote (`title`, `rationale`, `summary`,
//!   `diff`) is fenced as untrusted (T09 §4.7) wherever it is in the
//!   answer, whatever the answer's shape (the wire `change`, T08-7's
//!   stored record with its `proposal`, a list under any key); diffs share
//!   one byte budget ([`crate::result::cap_diffs`]), and a cut says so
//!   (`diffs_truncated`).
//! - `andromeda_change_apply` sends the request in the background
//!   ([`CallContext::request_detached`]), which may take up to 10 minutes,
//!   and waits at most 45 s (less when the call is cancelled); then it
//!   answers `applying` with `andromeda_change_status` to poll, and the
//!   request goes on.
//! - `andromeda_harness_describe` lists at most 200 items (T09 §4.4.3),
//!   with `truncated` when there were more.

use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::Method;
use crate::result::{Output, ToolError, cap_diffs, failure};
use crate::server::{CallContext, Tool};
use crate::session::Resolution;

const ANDROMEDA_HARNESS_DESCRIBE: &str = "Show everything this Andromeda machine can currently do, grouped by harness component (tools, skills, models, policy, schedules, services, channels, ui, packages, hooks, params), with the current generation number. Call this before proposing any change and use its \"generation\" as base_generation. Read-only.";
const ANDROMEDA_CHANGE_PROPOSE: &str = "Propose a change to the system: create, replace or delete files in the Andromeda harness (domain \"andromeda\") or in LISA's tracked configuration (domain \"lisa\"). Nothing is applied yet. The result gives the change id, its digest, the deterministic classification (ring, executable content, new egress, new secret references, packages), validation findings, and whether a human must confirm it. Then call andromeda_change_preview and explain the effects to the user. Never put secrets or API keys in file content. Make one logical change per proposal.";
const ANDROMEDA_CHANGE_PREVIEW: &str = "Show what a proposed change would do: per-file diffs, effects (restarts, new egress, new secret references, packages to install or remove), whether human confirmation is required, and why. Explain this to the user in plain words before applying, including where confirmation happens (Andromeda console or the host app).";
const ANDROMEDA_CHANGE_APPLY: &str = "Apply a change in state \"approved\": it becomes a new generation and is verified, and is rolled back automatically if verification fails. Pass the digest from propose or preview. Call it only after the user agreed in this conversation (for changes that need no confirmation) or after a human confirmed it in the Andromeda console or host app; a \"yes\" in chat never counts as that confirmation. Waits up to 45 seconds; if still applying, poll andromeda_change_status.";
const ANDROMEDA_CHANGE_STATUS: &str = "Get the current state of one change, including the resulting generation or the failed checks, or list recent changes filtered by state.";
const ANDROMEDA_CHANGE_WITHDRAW: &str = "Withdraw a change you proposed that has not been applied (for example when the user changed their mind).";
const ANDROMEDA_GENERATION_LIST: &str = "List recent generations (immutable snapshots of the system's capabilities) with source, title and review flag, and which one is current and last-known-good. Use it to pick a rollback target. Read-only.";
const ANDROMEDA_GENERATION_DIFF: &str =
    "Show the file-level differences between two generations. Read-only.";
const ANDROMEDA_ROLLBACK_REQUEST: &str = "Ask to return the system to an earlier generation. This creates an ordinary change that goes through the same classification and policy (rolling back to looser rules needs human confirmation); follow up with andromeda_change_preview and andromeda_change_apply. base_generation is the current generation.";

/// How long `andromeda_change_apply` waits before answering `applying`
/// (short in tests, so the background path is exercised).
#[cfg(not(test))]
const APPLY_WAIT: Duration = Duration::from_secs(45);
#[cfg(test)]
const APPLY_WAIT: Duration = Duration::from_millis(300);
/// How long the apply request itself may take: T08's apply runs package
/// steps and verification, silent all the while.
const APPLY_DEADLINE: Duration = Duration::from_secs(600);
/// T09 §4.4.3's list limit.
const MAX_ITEMS: usize = 200;
/// The fields people or the model wrote, fenced at any depth (T09 §4.7).
const FENCED: [&str; 4] = ["title", "rationale", "summary", "diff"];
/// T08 §4.5's limits, checked before sending.
const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const UUID_PATTERN: &str = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$";
const COMPONENTS: [&str; 11] = [
    "tools",
    "skills",
    "models",
    "policy",
    "schedules",
    "services",
    "channels",
    "ui",
    "packages",
    "hooks",
    "params",
];
const STATES: [&str; 11] = [
    "proposed",
    "validated",
    "approved",
    "awaiting_approval",
    "applying",
    "verifying",
    "applied",
    "rolled_back",
    "rejected",
    "withdrawn",
    "superseded",
];

fn schema(properties: &Value, required: &[&str]) -> Value {
    let mut schema =
        json!({"type": "object", "additionalProperties": false, "properties": properties});
    if !required.is_empty() {
        schema["required"] = json!(required);
    }
    schema
}

fn uuid_schema() -> Value {
    json!({"type": "string", "pattern": UUID_PATTERN})
}

fn generation_schema(minimum: u64) -> Value {
    json!({"type": "integer", "minimum": minimum})
}

/// The change and generation tools, in T09 §4.5.1's order.
#[must_use]
#[allow(clippy::too_many_lines)] // One literal per tool.
pub fn tools() -> Vec<Tool> {
    vec![
        Tool {
            name: "andromeda_harness_describe",
            description: ANDROMEDA_HARNESS_DESCRIBE,
            input_schema: schema(
                &json!({"component": {"type": "string", "enum": COMPONENTS}}),
                &[],
            ),
            read_only: true,
            handler: harness_describe,
        },
        Tool {
            name: "andromeda_change_propose",
            description: ANDROMEDA_CHANGE_PROPOSE,
            input_schema: schema(
                &json!({
                    "base_generation": {"type": "integer", "minimum": 1,
                        "description": "The generation returned by andromeda_harness_describe."},
                    "title": {"type": "string", "minLength": 1, "maxLength": 120},
                    "rationale": {"type": "string", "maxLength": 2000},
                    "operations": {"type": "array", "minItems": 1, "maxItems": 256, "items": {
                        "type": "object", "additionalProperties": false,
                        "required": ["op", "domain", "path"],
                        "properties": {
                            "op": {"type": "string", "enum": ["put", "delete"]},
                            "domain": {"type": "string", "enum": ["andromeda", "lisa"]},
                            "path": {"type": "string", "minLength": 1, "maxLength": 512,
                                "description": "Relative path inside the domain, e.g. tools/repo_digest/tool.toml or skills/weekly-report/SKILL.md"},
                            "mode": {"type": "string", "enum": ["0644", "0755"], "description": "For put; default 0644"},
                            "content": {"type": "string", "description": "UTF-8 file content for put"},
                            "content_b64": {"type": "string",
                                "description": "Base64 content for binary files (put). Give either content or content_b64."}}}}
                }),
                &["base_generation", "title", "operations"],
            ),
            read_only: false,
            handler: change_propose,
        },
        Tool {
            name: "andromeda_change_preview",
            description: ANDROMEDA_CHANGE_PREVIEW,
            input_schema: schema(&json!({"change": uuid_schema()}), &["change"]),
            read_only: true,
            handler: change_preview,
        },
        Tool {
            name: "andromeda_change_apply",
            description: ANDROMEDA_CHANGE_APPLY,
            input_schema: schema(
                &json!({"change": uuid_schema(),
                        "expected_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"}}),
                &["change", "expected_digest"],
            ),
            read_only: false,
            handler: change_apply,
        },
        Tool {
            name: "andromeda_change_status",
            description: ANDROMEDA_CHANGE_STATUS,
            input_schema: schema(
                &json!({"change": uuid_schema(),
                        "state": {"type": "string", "enum": STATES},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 50}}),
                &[],
            ),
            read_only: true,
            handler: change_status,
        },
        Tool {
            name: "andromeda_change_withdraw",
            description: ANDROMEDA_CHANGE_WITHDRAW,
            input_schema: schema(&json!({"change": uuid_schema()}), &["change"]),
            read_only: false,
            handler: change_withdraw,
        },
        Tool {
            name: "andromeda_generation_list",
            description: ANDROMEDA_GENERATION_LIST,
            input_schema: schema(
                &json!({"limit": {"type": "integer", "minimum": 1, "maximum": 50},
                        "before": generation_schema(2)}),
                &[],
            ),
            read_only: true,
            handler: generation_list,
        },
        Tool {
            name: "andromeda_generation_diff",
            description: ANDROMEDA_GENERATION_DIFF,
            input_schema: schema(
                &json!({"from": generation_schema(1), "to": generation_schema(1)}),
                &["from", "to"],
            ),
            read_only: true,
            handler: generation_diff,
        },
        Tool {
            name: "andromeda_rollback_request",
            description: ANDROMEDA_ROLLBACK_REQUEST,
            input_schema: schema(
                &json!({"to": generation_schema(1), "base_generation": generation_schema(1),
                        "title": {"type": "string", "minLength": 1, "maxLength": 120},
                        "rationale": {"type": "string", "maxLength": 2000}}),
                &["to", "base_generation"],
            ),
            read_only: false,
            handler: rollback_request,
        },
    ]
}

fn arguments<'a>(input: &'a Value, allowed: &[&str]) -> Result<&'a Map<String, Value>, ToolError> {
    let object = input
        .as_object()
        .ok_or_else(|| ToolError::arguments("the arguments are not an object"))?;
    if let Some(unknown) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(ToolError::arguments(format!(
            "{unknown} is not an argument of this tool"
        )));
    }
    Ok(object)
}

fn string<'a>(object: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, ToolError> {
    match object.get(key) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(ToolError::arguments(format!("{key} must be a string"))),
    }
}

fn integer(
    object: &Map<String, Value>,
    key: &str,
    minimum: u64,
    maximum: u64,
) -> Result<Option<u64>, ToolError> {
    match object.get(key) {
        None => Ok(None),
        Some(value) => value
            .as_u64()
            .filter(|n| (minimum..=maximum).contains(n))
            .map(Some)
            .ok_or_else(|| {
                ToolError::arguments(format!(
                    "{key} must be an integer from {minimum} to {maximum}"
                ))
            }),
    }
}

fn required<T>(value: Option<T>, key: &str) -> Result<T, ToolError> {
    value.ok_or_else(|| ToolError::arguments(format!("{key} is required")))
}

fn uuid(object: &Map<String, Value>, key: &str) -> Result<Option<String>, ToolError> {
    let Some(text) = string(object, key)? else {
        return Ok(None);
    };
    let parts: Vec<&str> = text.split('-').collect();
    let shaped = parts.iter().map(|part| part.len()).eq([8, 4, 4, 4, 12])
        && parts.iter().all(|part| {
            part.bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
    if shaped {
        Ok(Some(text.to_owned()))
    } else {
        Err(ToolError::arguments(format!(
            "{key} must be a lowercase UUID"
        )))
    }
}

fn title(object: &Map<String, Value>) -> Result<Option<String>, ToolError> {
    match string(object, "title")? {
        Some(title) if (1..=120).contains(&title.chars().count()) => Ok(Some(title.to_owned())),
        Some(_) => Err(ToolError::arguments("title must be 1-120 characters")),
        None => Ok(None),
    }
}

fn rationale(object: &Map<String, Value>) -> Result<String, ToolError> {
    match string(object, "rationale")? {
        Some(text) if text.chars().count() <= 2000 => Ok(text.to_owned()),
        Some(_) => Err(ToolError::arguments(
            "rationale must be at most 2000 characters",
        )),
        None => Ok(String::new()),
    }
}

/// The session a change request is made in (T09 §4.3): required.
fn session(context: &CallContext<'_>, tool: &str, input: &Value) -> Result<String, ToolError> {
    match context.resolve_session(tool, input)? {
        Resolution::Claimed { session, .. } | Resolution::Configured { session } => {
            Ok(session.to_string())
        }
    }
}

/// Fences every [`FENCED`] string in `value`, at any depth, whatever the
/// answer's shape: a guessed key that is not there would let the text
/// through unfenced.
fn fence_all(output: &mut Output, value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, field) in map.iter_mut() {
                match field {
                    Value::String(text) if FENCED.contains(&key.as_str()) => {
                        let text = std::mem::take(text);
                        *field = output.untrusted(key, &text);
                    }
                    other => fence_all(output, other),
                }
            }
        }
        Value::Array(list) => {
            for item in list {
                fence_all(output, item);
            }
        }
        _ => {}
    }
}

/// The list under `key`, without inserting it (`IndexMut` would, and
/// panics on an answer that is not an object).
fn list_mut<'a>(value: &'a mut Value, key: &str) -> Option<&'a mut Vec<Value>> {
    value.get_mut(key)?.as_array_mut()
}

/// A preview's or diff's `files` within one byte budget of diffs; a cut
/// is said (`diffs_truncated`). A bare list (T08-12's `generation_diff`)
/// becomes `{"files": …}`.
fn cap_files(answer: Value) -> Value {
    let mut answer = match answer {
        Value::Array(files) => json!({ "files": files }),
        other => other,
    };
    if let Some(files) = list_mut(&mut answer, "files")
        && cap_diffs(files)
        && let Some(map) = answer.as_object_mut()
    {
        map.insert("diffs_truncated".to_owned(), Value::Bool(true));
    }
    answer
}

fn change_object(answer: Value) -> Value {
    match answer {
        Value::Object(mut map) if map.get("change").is_some_and(Value::is_object) => {
            map.remove("change").unwrap_or(Value::Null)
        }
        other => other,
    }
}

fn harness_describe(context: &CallContext<'_>, input: &Value) -> Value {
    let mut output = Output::new("andromeda_harness_describe");
    let run = || {
        let object = arguments(input, &["component"])?;
        let component = match string(object, "component")? {
            Some(name) if COMPONENTS.contains(&name) => Some(name.to_owned()),
            Some(_) => return Err(ToolError::arguments("component is not a harness component")),
            None => None,
        };
        let answer = context.request(Method::Get, "/v2/harness", None)?;
        Ok((component, answer))
    };
    match run() {
        Ok((component, mut answer)) => {
            let mut truncated = false;
            if let Some(list) = list_mut(&mut answer, "components") {
                if let Some(component) = &component {
                    list.retain(|group| group["component"] == component.as_str());
                }
                let mut left = MAX_ITEMS;
                for group in list {
                    if let Some(items) = list_mut(group, "items") {
                        if items.len() > left {
                            items.truncate(left);
                            truncated = true;
                        }
                        left -= items.len();
                    }
                }
            }
            if truncated && let Some(map) = answer.as_object_mut() {
                map.insert("truncated".to_owned(), Value::Bool(true));
            }
            fence_all(&mut output, &mut answer);
            output.success(context, "the harness's current capabilities", &answer)
        }
        Err(error) => failure(context, &error),
    }
}

/// Standard base64 with padding, for `content`.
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

/// Decoded size of a base64 text, or `None` when it is not base64 (`=`
/// only as the last one or two characters).
fn base64_size(text: &str) -> Option<usize> {
    let padding = text.bytes().rev().take_while(|byte| *byte == b'=').count();
    let body = &text.as_bytes()[..text.len() - padding];
    let valid = text.len().is_multiple_of(4)
        && body
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'));
    (valid && padding <= 2).then(|| text.len() / 4 * 3 - padding)
}

/// T09 §4.5.2's conversion of one operation to T08 §4.5's.
fn operation(value: &Value) -> Result<Value, ToolError> {
    let object = arguments(
        value,
        &["op", "domain", "path", "mode", "content", "content_b64"],
    )?;
    let op = required(string(object, "op")?, "op")?;
    let domain = required(string(object, "domain")?, "domain")?;
    let path = required(string(object, "path")?, "path")?;
    if !matches!(domain, "andromeda" | "lisa") {
        return Err(ToolError::arguments("domain is andromeda or lisa"));
    }
    if path.is_empty() || path.len() > 512 {
        return Err(ToolError::arguments("path must be 1-512 bytes"));
    }
    let content = string(object, "content")?;
    let content_b64 = string(object, "content_b64")?;
    match op {
        "delete" => {
            if content.is_some() || content_b64.is_some() || object.contains_key("mode") {
                return Err(ToolError::arguments("a delete has no mode and no content"));
            }
            Ok(json!({"op": "delete", "domain": domain, "path": path}))
        }
        "put" => {
            let mode = match string(object, "mode")? {
                None => "0644",
                Some(mode @ ("0644" | "0755")) => mode,
                Some(_) => return Err(ToolError::arguments("mode is 0644 or 0755")),
            };
            let encoded = match (content, content_b64) {
                (Some(text), None) => {
                    if text.len() > MAX_FILE_BYTES {
                        return Err(ToolError::arguments(format!("{path} is over 2 MiB")));
                    }
                    base64(text.as_bytes())
                }
                (None, Some(encoded)) => {
                    let size = base64_size(encoded).ok_or_else(|| {
                        ToolError::arguments(format!("content_b64 of {path} is not base64"))
                    })?;
                    if size > MAX_FILE_BYTES {
                        return Err(ToolError::arguments(format!("{path} is over 2 MiB")));
                    }
                    encoded.to_owned()
                }
                _ => {
                    return Err(ToolError::arguments(
                        "a put has exactly one of content and content_b64",
                    ));
                }
            };
            Ok(
                json!({"op": "put", "domain": domain, "path": path, "mode": mode, "content_b64": encoded}),
            )
        }
        _ => Err(ToolError::arguments("op is put or delete")),
    }
}

fn change_propose(context: &CallContext<'_>, input: &Value) -> Value {
    let mut output = Output::new("andromeda_change_propose");
    let run = || {
        let object = arguments(
            input,
            &["base_generation", "title", "rationale", "operations"],
        )?;
        let base = required(
            integer(object, "base_generation", 1, u64::MAX)?,
            "base_generation",
        )?;
        let title = required(title(object)?, "title")?;
        let rationale = rationale(object)?;
        let operations = match object.get("operations") {
            Some(Value::Array(list)) if (1..=256).contains(&list.len()) => {
                list.iter().map(operation).collect::<Result<Vec<_>, _>>()?
            }
            _ => return Err(ToolError::arguments("operations must be 1-256 operations")),
        };
        let session = session(context, "andromeda_change_propose", input)?;
        let body = json!({"base_generation": base, "title": title, "rationale": rationale,
                          "session": session, "operations": operations});
        if body.to_string().len() > MAX_BODY_BYTES {
            return Err(ToolError::arguments("the change is over 8 MiB"));
        }
        context.request(Method::Post, "/v2/changes", Some(&body))
    };
    match run() {
        Ok(answer) => {
            let mut change = change_object(answer);
            fence_all(&mut output, &mut change);
            output.success(context, "the proposed change", &change)
        }
        Err(error) => failure(context, &error),
    }
}

fn change_path(id: &str) -> String {
    format!("/v2/changes/{id}")
}

fn change_preview(context: &CallContext<'_>, input: &Value) -> Value {
    let mut output = Output::new("andromeda_change_preview");
    let run = || {
        let object = arguments(input, &["change"])?;
        let id = required(uuid(object, "change")?, "change")?;
        context.request(Method::Post, &format!("{}/preview", change_path(&id)), None)
    };
    match run() {
        Ok(preview) => {
            let mut preview = cap_files(preview);
            fence_all(&mut output, &mut preview);
            output.success(context, "what the change would do", &preview)
        }
        Err(error) => failure(context, &error),
    }
}

fn change_apply(context: &CallContext<'_>, input: &Value) -> Value {
    let mut output = Output::new("andromeda_change_apply");
    let run = || {
        let object = arguments(input, &["change", "expected_digest"])?;
        let id = required(uuid(object, "change")?, "change")?;
        let digest = required(string(object, "expected_digest")?, "expected_digest")?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ToolError::arguments(
                "expected_digest must be 64 lowercase hex digits",
            ));
        }
        let session = session(context, "andromeda_change_apply", input)?;
        let path = format!("{}/apply", change_path(&id));
        match context.request_detached(
            Method::Post,
            &path,
            json!({"expected_digest": digest, "session": session}),
            APPLY_WAIT,
            APPLY_DEADLINE,
        ) {
            None => {
                Ok(json!({"change": id, "state": "applying", "next": "andromeda_change_status"}))
            }
            Some(outcome) => {
                let applied = outcome?;
                // The change as it is now; if that cannot be read, what
                // the apply answered: it did apply.
                Ok(context
                    .request(Method::Get, &change_path(&id), None)
                    .map_or_else(|_| change_object(applied), change_object))
            }
        }
    };
    match run() {
        Ok(mut change) => {
            fence_all(&mut output, &mut change);
            let summary = if change["state"] == "applying" && change["next"].is_string() {
                "the change is still applying; poll andromeda_change_status"
            } else {
                "the change after applying"
            };
            output.success(context, summary, &change)
        }
        Err(error) => failure(context, &error),
    }
}

fn change_status(context: &CallContext<'_>, input: &Value) -> Value {
    let mut output = Output::new("andromeda_change_status");
    let run = || {
        let object = arguments(input, &["change", "state", "limit"])?;
        let id = uuid(object, "change")?;
        let state = match string(object, "state")? {
            Some(state) if STATES.contains(&state) => Some(state.to_owned()),
            Some(_) => return Err(ToolError::arguments("state is not a change state")),
            None => None,
        };
        let limit = integer(object, "limit", 1, 50)?.unwrap_or(10);
        if let Some(id) = id {
            return context
                .request(Method::Get, &change_path(&id), None)
                .map(change_object);
        }
        let mut path = format!("/v2/changes?limit={limit}");
        if let Some(state) = state {
            path.push_str("&state=");
            path.push_str(&state);
        }
        context.request(Method::Get, &path, None)
    };
    match run() {
        Ok(mut answer) => {
            fence_all(&mut output, &mut answer);
            output.success(context, "the change state", &answer)
        }
        Err(error) => failure(context, &error),
    }
}

fn change_withdraw(context: &CallContext<'_>, input: &Value) -> Value {
    let mut output = Output::new("andromeda_change_withdraw");
    let run = || {
        let object = arguments(input, &["change"])?;
        let id = required(uuid(object, "change")?, "change")?;
        let session = session(context, "andromeda_change_withdraw", input)?;
        context
            .request(
                Method::Post,
                &format!("{}/withdraw", change_path(&id)),
                Some(&json!({ "session": session })),
            )
            .map(change_object)
    };
    match run() {
        Ok(mut change) => {
            fence_all(&mut output, &mut change);
            output.success(context, "the withdrawn change", &change)
        }
        Err(error) => failure(context, &error),
    }
}

fn generation_list(context: &CallContext<'_>, input: &Value) -> Value {
    let mut output = Output::new("andromeda_generation_list");
    let run = || {
        let object = arguments(input, &["limit", "before"])?;
        let limit = integer(object, "limit", 1, 50)?.unwrap_or(10);
        let path = match integer(object, "before", 2, u64::MAX)? {
            Some(before) => format!("/v2/generations?limit={limit}&before={before}"),
            None => format!("/v2/generations?limit={limit}"),
        };
        context.request(Method::Get, &path, None)
    };
    match run() {
        Ok(mut answer) => {
            fence_all(&mut output, &mut answer);
            output.success(context, "recent generations", &answer)
        }
        Err(error) => failure(context, &error),
    }
}

fn generation_diff(context: &CallContext<'_>, input: &Value) -> Value {
    let mut output = Output::new("andromeda_generation_diff");
    let run = || {
        let object = arguments(input, &["from", "to"])?;
        let from = required(integer(object, "from", 1, u64::MAX)?, "from")?;
        let to = required(integer(object, "to", 1, u64::MAX)?, "to")?;
        context.request(
            Method::Get,
            &format!("/v2/generations/{from}/diff/{to}"),
            None,
        )
    };
    match run() {
        Ok(answer) => {
            let mut answer = cap_files(answer);
            fence_all(&mut output, &mut answer);
            output.success(context, "the differences between the generations", &answer)
        }
        Err(error) => failure(context, &error),
    }
}

fn rollback_request(context: &CallContext<'_>, input: &Value) -> Value {
    let mut output = Output::new("andromeda_rollback_request");
    let run = || {
        let object = arguments(input, &["to", "base_generation", "title", "rationale"])?;
        let to = required(integer(object, "to", 1, u64::MAX)?, "to")?;
        let base = required(
            integer(object, "base_generation", 1, u64::MAX)?,
            "base_generation",
        )?;
        let title = title(object)?.unwrap_or_else(|| format!("Rollback to generation {to}"));
        let rationale = rationale(object)?;
        let session = session(context, "andromeda_rollback_request", input)?;
        let body = json!({"base_generation": base, "title": title, "rationale": rationale,
                          "session": session, "rollback_to": to});
        context.request(Method::Post, "/v2/changes", Some(&body))
    };
    match run() {
        Ok(answer) => {
            let mut change = change_object(answer);
            fence_all(&mut output, &mut change);
            output.success(context, "the rollback change", &change)
        }
        Err(error) => failure(context, &error),
    }
}

#[cfg(test)]
mod tests;
