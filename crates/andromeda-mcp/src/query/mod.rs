//! The query tools (T09 §4.5.4, T09-4): posture, usage, approval status,
//! the model providers and routes, and a provider probe. Each checks its
//! input against its schema, asks the daemon, and returns the answer with
//! anything a person or a provider wrote fenced as untrusted.

use std::fmt::Write as _;

use serde_json::{Map, Value, json};

use crate::Method;
use crate::result::{LIST_ITEMS, Output, ToolError, failure};
use crate::server::{CallContext, Tool};
use crate::session::Resolution;

/// The query tools, for `Config.tools`.
#[must_use]
pub fn tools() -> Vec<Tool> {
    vec![
        Tool {
            name: "andromeda_posture",
            description: "Report this machine's posture: whether it is a disposable container/VM \
                          or holds personal data, which sandbox features the executor actually \
                          applies, whether outbound network control is enforced, resource limits, \
                          and any degraded protections. Read-only.",
            input_schema: schema(&json!({}), &[]),
            read_only: true,
            handler: posture,
        },
        Tool {
            name: "andromeda_usage",
            description: "Show model usage and budgets: requests and tokens by provider, model, \
                          session or day; the daily and monthly limits and what is left; and \
                          whether per-session attribution is active. Read-only.",
            input_schema: schema(
                &json!({
                    "by": {"type": "string", "enum": ["provider", "model", "session", "day"]},
                    "since": {"type": "string", "format": "date-time"},
                    "until": {"type": "string", "format": "date-time"},
                    "this_session_only": {"type": "boolean"},
                }),
                &[],
            ),
            read_only: true,
            handler: usage,
        },
        Tool {
            name: "andromeda_approval_status",
            description: "Check whether a pending confirmation (a command or a change waiting for \
                          a human) has been approved, denied or has expired. You cannot approve \
                          anything yourself; ask the user to decide in the Andromeda console or \
                          the host app.",
            input_schema: schema(
                &json!({
                    "approval": {"type": "string", "pattern": UUID_PATTERN},
                    "wait_seconds": {"type": "integer", "minimum": 0, "maximum": 25},
                }),
                &[],
            ),
            read_only: true,
            handler: approval_status,
        },
        Tool {
            name: "andromeda_models_list",
            description: "List the configured model providers (never their keys) and which model \
                          each tier uses. LISA has two tiers: strong (chat, plan, execute) and \
                          small (triage, summarize).{andromeda_change_propose| Changing them is a \
                          change to models/routes.toml through andromeda_change_propose.} Only a \
                          human can enter an API key, with \"andromeda keys add <provider>\"; never ask for \
                          a key in chat. Read-only.",
            input_schema: schema(&json!({}), &[]),
            read_only: true,
            handler: models_list,
        },
        Tool {
            name: "andromeda_models_probe",
            description: "Check whether a provider is reachable with its stored key, and \
                          optionally whether a model is listed. Providers that probe with a \
                          1-token request may cost a tiny amount.",
            input_schema: schema(
                &json!({
                    "provider": {"type": "string", "pattern": PROVIDER},
                    "model": {"type": "string", "minLength": 1, "maxLength": 200},
                }),
                &["provider"],
            ),
            read_only: false,
            handler: models_probe,
        },
    ]
}

/// T09 §4.5.1's `UUID`, written out in each schema (no `$ref`).
const UUID_PATTERN: &str = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$";
const PROVIDER: &str = "^[a-z][a-z0-9-]{0,31}$";

/// An input schema: an object of `properties`, nothing else allowed.
fn schema(properties: &Value, required: &[&str]) -> Value {
    let mut schema = json!({
        "type": "object",
        "additionalProperties": false,
        "properties": properties,
    });
    if !required.is_empty() {
        schema["required"] = json!(required);
    }
    schema
}

/// The arguments as an object with only `allowed` keys (the server checks
/// what LISA's validator may not, T09 §4.5.1).
fn arguments<'a>(
    arguments: &'a Value,
    allowed: &[&str],
) -> Result<&'a Map<String, Value>, ToolError> {
    let object = arguments
        .as_object()
        .ok_or_else(|| ToolError::arguments("the arguments are not an object"))?;
    if let Some(unknown) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(ToolError::arguments(format!(
            "{unknown} is not an argument of this tool"
        )));
    }
    Ok(object)
}

fn text<'a>(object: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, ToolError> {
    match object.get(key) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(ToolError::arguments(format!("{key} must be a string"))),
    }
}

fn time(object: &Map<String, Value>, key: &str) -> Result<Option<String>, ToolError> {
    text(object, key)?
        .map(|text| {
            chrono::DateTime::parse_from_rfc3339(text)
                .map(|_| text.to_owned())
                .map_err(|_| ToolError::arguments(format!("{key} must be an RFC 3339 date-time")))
        })
        .transpose()
}

fn uuid(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    parts.iter().map(|part| part.len()).eq([8, 4, 4, 4, 12])
        && parts.iter().all(|part| {
            part.bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

/// `%XX` for everything but the unreserved characters (RFC 3986).
fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// The session of this call, when one can be told; `None` otherwise (the
/// query then covers what the harness may see).
fn session_of(context: &CallContext<'_>, tool: &str, input: &Value) -> Option<String> {
    match context.resolve_session(tool, input) {
        Ok(Resolution::Claimed { session, .. } | Resolution::Configured { session }) => {
            Some(session.to_string())
        }
        Err(_) => None,
    }
}

fn posture(context: &CallContext<'_>, input: &Value) -> Value {
    let run = || {
        arguments(input, &[])?;
        context.request(Method::Get, "/v2/posture", None)
    };
    match run() {
        Ok(posture) => {
            Output::new("andromeda_posture").success(context, "this machine's posture", &posture)
        }
        Err(error) => failure(context, &error),
    }
}

fn usage(context: &CallContext<'_>, input: &Value) -> Value {
    let run = || {
        let object = arguments(input, &["by", "since", "until", "this_session_only"])?;
        let by = match text(object, "by")? {
            None => "provider",
            Some(by @ ("provider" | "model" | "session" | "day")) => by,
            Some(_) => {
                return Err(ToolError::arguments(
                    "by is provider, model, session or day",
                ));
            }
        };
        let only_this = match object.get("this_session_only") {
            None => false,
            Some(Value::Bool(only)) => *only,
            Some(_) => return Err(ToolError::arguments("this_session_only must be a boolean")),
        };
        let mut query = format!("by={by}");
        for key in ["since", "until"] {
            if let Some(at) = time(object, key)? {
                let _ = write!(query, "&{key}={}", encode(&at));
            }
        }
        // Asked for this session's usage but no session can be told: the
        // answer covers everything the harness may see, and says so (#220
        // review), never passing for this session's own.
        let filtered = if only_this {
            match session_of(context, "andromeda_usage", input) {
                Some(session) => {
                    let _ = write!(query, "&session={session}");
                    Some(true)
                }
                None => Some(false),
            }
        } else {
            None
        };
        let mut answer = context.request(Method::Get, &format!("/v2/usage?{query}"), None)?;
        if let (Some(filtered), Some(object)) = (filtered, answer.as_object_mut()) {
            object.insert("this_session_only".to_owned(), json!(filtered));
        }
        Ok((by, filtered, answer))
    };
    match run() {
        Ok((by, filtered, answer)) => {
            let summary = match filtered {
                Some(false) => format!(
                    "model usage by {by}, NOT limited to this session: the session could not \
                     be told, so these are the totals the harness may see"
                ),
                Some(true) => format!("model usage by {by}, this session only"),
                None => format!("model usage by {by}"),
            };
            Output::new("andromeda_usage").success(context, &summary, &answer)
        }
        Err(error) => failure(context, &error),
    }
}

/// Most approvals one listing returns (F04 §5.4 allows up to 200; 50 keep
/// the result well inside 96 KiB).
const LIST_LIMIT: usize = 50;

/// The fields of an approval LISA may see (T09 §4.5.4); `summary` and
/// `note` are fenced, the rest dropped (§4.7: digests, subject, challenge,
/// who decided, audit, scopes, rev).
const APPROVAL_FIELDS: [&str; 15] = [
    "id",
    "kind",
    "state",
    "session",
    "call",
    "change",
    "risk",
    "reason_codes",
    "tainted",
    "created_at",
    "expires_at",
    "decided_at",
    "decision",
    "cancel_cause",
    "consumed_at",
];

fn approval_view(output: &mut Output, approval: &Value) -> Value {
    let mut view = Map::new();
    for field in APPROVAL_FIELDS {
        if let Some(value) = approval.get(field) {
            view.insert(field.to_owned(), value.clone());
        }
    }
    for field in ["summary", "note"] {
        let value = match approval.get(field) {
            Some(Value::String(text)) => output.untrusted(field, text),
            Some(other) => other.clone(),
            None => continue,
        };
        view.insert(field.to_owned(), value);
    }
    let details = &approval["details"];
    let mut kept = Map::new();
    for field in ["reasons", "taint_sources"] {
        if let Some(value) = details.get(field) {
            kept.insert(field.to_owned(), value.clone());
        }
    }
    view.insert("details".to_owned(), Value::Object(kept));
    view.insert(
        "where".to_owned(),
        json!("andromeda console or the host app"),
    );
    Value::Object(view)
}

fn approval_status(context: &CallContext<'_>, input: &Value) -> Value {
    let run = || {
        let object = arguments(input, &["approval", "wait_seconds"])?;
        let wait = match object.get("wait_seconds") {
            None => None,
            Some(value) => match value.as_u64() {
                Some(seconds) if seconds <= 25 => Some(seconds),
                _ => {
                    return Err(ToolError::arguments(
                        "wait_seconds is a whole number from 0 to 25",
                    ));
                }
            },
        };
        match text(object, "approval")? {
            Some(id) if !uuid(id) => Err(ToolError::arguments("approval must be an approval id")),
            Some(id) => {
                let mut path = format!("/v2/approvals/{id}");
                if let Some(wait) = wait {
                    let _ = write!(path, "?wait_seconds={wait}");
                }
                Ok((
                    Some(id.to_owned()),
                    context.request(Method::Get, &path, None)?,
                ))
            }
            None => {
                let mut path = format!("/v2/approvals?state=pending&limit={LIST_LIMIT}");
                if let Some(session) = session_of(context, "andromeda_approval_status", input) {
                    let _ = write!(path, "&session={session}");
                }
                Ok((None, context.request(Method::Get, &path, None)?))
            }
        }
    };
    match run() {
        Ok((Some(id), answer)) => {
            let mut output = Output::new("andromeda_approval_status");
            let approval = answer.get("approval").unwrap_or(&answer);
            let view = approval_view(&mut output, approval);
            let state = view["state"].as_str().unwrap_or("unknown").to_owned();
            output.success(
                context,
                &format!("approval {id} is {state}"),
                &json!({"approval": view}),
            )
        }
        Ok((None, answer)) => {
            let mut output = Output::new("andromeda_approval_status");
            // An answer without the list is not "none pending" (#220 review).
            let Some(listed) = answer.get("approvals").and_then(Value::as_array) else {
                return failure(
                    context,
                    &ToolError::new(
                        "internal_error",
                        "andromedad's answer has no list of approvals",
                    ),
                );
            };
            let items: Vec<Value> = listed
                .iter()
                .map(|item| approval_view(&mut output, item))
                .collect();
            // F04 §5.4: `counts` has every pending one, the page at most
            // LIST_LIMIT; `next_before_rev` says there are more.
            let total = answer["counts"]["pending"]
                .as_u64()
                .and_then(|total| usize::try_from(total).ok())
                .unwrap_or(items.len())
                .max(items.len());
            let truncated = total > items.len() || !answer["next_before_rev"].is_null();
            let approvals = count(total, "pending approval");
            let summary = match (truncated, items.len()) {
                (false, _) => approvals,
                (true, 0) => format!("{approvals}; none could be listed"),
                (true, 1) => format!("{approvals}; only the newest is listed"),
                (true, listed) => format!("{approvals}; the {listed} newest are listed"),
            };
            output.success(
                context,
                &summary,
                &json!({"approvals": items, "pending_total": total, "truncated": truncated}),
            )
        }
        Err(error) => failure(context, &error),
    }
}

/// `n` and `noun`, in the plural unless `n` is 1: "1 route", "0 routes".
fn count(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

fn models_list(context: &CallContext<'_>, input: &Value) -> Value {
    let run = || {
        arguments(input, &[])?;
        let providers = context.request(Method::Get, "/v2/models/providers", None)?;
        let routes = context.request(Method::Get, "/v2/models/routes", None)?;
        Ok((providers, routes))
    };
    match run() {
        Ok((providers, routes)) => {
            // Never the secret's name, only whether it is stored.
            let listed: Vec<Value> = providers["providers"]
                .as_array()
                .map(|providers| {
                    providers
                        .iter()
                        .map(|provider| {
                            let mut provider = provider.clone();
                            if let Some(object) = provider.as_object_mut() {
                                object.remove("secret");
                            }
                            provider
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut summary = format!(
                "{}, {}",
                count(listed.len(), "provider"),
                count(routes["routes"].as_array().map_or(0, Vec::len), "route")
            );
            // T09 §4.4.3: each list at most LIST_ITEMS long.
            let mut truncated = false;
            let mut first = |list: &Value| match list.as_array() {
                Some(items) if items.len() > LIST_ITEMS => {
                    truncated = true;
                    Value::Array(items[..LIST_ITEMS].to_vec())
                }
                _ => list.clone(),
            };
            let view = json!({
                "generation": routes.get("generation").or_else(|| providers.get("generation")),
                "providers": first(&Value::Array(listed)),
                "routes": first(&routes["routes"]),
                "fallback": first(&routes["fallback"]),
                "allow": first(&routes["allow"]),
                "lisa_env": routes["lisa_env"],
                "warnings": first(&routes["warnings"]),
                "truncated": truncated,
            });
            if truncated {
                let _ = write!(summary, "; each list shows only its first {LIST_ITEMS}");
            }
            Output::new("andromeda_models_list").success(context, &summary, &view)
        }
        Err(error) => failure(context, &error),
    }
}

fn models_probe(context: &CallContext<'_>, input: &Value) -> Value {
    let run = || {
        let object = arguments(input, &["provider", "model"])?;
        let provider = text(object, "provider")?
            .ok_or_else(|| ToolError::arguments("provider is required"))?;
        let valid = provider.len() <= 32
            && provider.starts_with(|first: char| first.is_ascii_lowercase())
            && provider
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if !valid {
            return Err(ToolError::arguments(
                "provider is a provider id such as \"anthropic\"",
            ));
        }
        let mut body = json!({"provider": provider});
        if let Some(model) = text(object, "model")? {
            if model.is_empty() || model.chars().count() > 200 {
                return Err(ToolError::arguments("model is 1 to 200 characters"));
            }
            body["model"] = json!(model);
        }
        let answer = context.request(Method::Post, "/v2/models/probe", Some(&body))?;
        Ok((provider.to_owned(), answer))
    };
    match run() {
        Ok((provider, mut answer)) => {
            let mut output = Output::new("andromeda_models_probe");
            // The provider's words: fenced.
            if let Some(message) = answer["error"]["message"].as_str().map(str::to_owned) {
                answer["error"]["message"] = output.untrusted("error.message", &message);
            }
            let verdict = if answer["ok"] == Value::Bool(true) {
                "reachable"
            } else {
                "not reachable"
            };
            output.success(context, &format!("{provider} is {verdict}"), &answer)
        }
        Err(error) => failure(context, &error),
    }
}

#[cfg(test)]
mod tests;
