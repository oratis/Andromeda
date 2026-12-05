//! `andromeda-provider-shapes`: the parts of the weekly live provider check
//! (`tests/acceptance/providers-live.sh`, T17 §4.8.4) that are easier to
//! get right in Rust than in shell.
//!
//! - `plan` reads the built-in provider catalogue and
//!   `providers-live.toml`, writes the two request bodies (one streamed
//!   request that must call the `bash` tool, one plain request), and prints
//!   `name=value` lines for the script: URLs, the auth header name and its
//!   value template. The key itself never passes through this program.
//! - `compare` extracts the field paths of captured responses (structure
//!   only, never values) and compares them with `shapes/<family>.json`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use andromeda_mock_upstream::shapes;
use clap::{Parser, Subcommand};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Parser)]
#[command(about = "Plan and compare the live provider check (T17 §4.8.4)")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write the request bodies and print the request plan.
    Plan {
        #[arg(long)]
        provider: String,
        /// The built-in catalogue (`base_url`, `family`, `auth`).
        #[arg(
            long,
            default_value = "crates/andromeda-gateway/builtin/providers.toml"
        )]
        catalogue: PathBuf,
        /// The hand-maintained models and token limits.
        #[arg(long, default_value = "tests/acceptance/providers-live.toml")]
        live: PathBuf,
        /// Model for the streamed tool-call request (default: the
        /// configured model). The mock upstream picks its scenario by it.
        #[arg(long)]
        model_stream: Option<String>,
        /// Model for the plain request (default: the configured model).
        #[arg(long)]
        model_plain: Option<String>,
        /// Directory for `stream.json` and `plain.json`.
        #[arg(long)]
        out: PathBuf,
    },
    /// Compare captured responses with the recorded shapes.
    Compare {
        #[arg(long)]
        family: String,
        #[arg(long, default_value = "tests/mock-upstream/shapes")]
        shapes_dir: PathBuf,
        /// Response bodies: JSON, or server-sent events.
        #[arg(required = true)]
        captures: Vec<PathBuf>,
    },
}

#[derive(Deserialize)]
struct Catalogue {
    provider: Vec<CatalogueEntry>,
}

#[derive(Deserialize)]
struct CatalogueEntry {
    id: String,
    family: String,
    base_url: String,
    auth: Option<Auth>,
}

#[derive(Deserialize)]
struct Auth {
    header: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Live {
    schema: u32,
    provider: BTreeMap<String, LiveEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LiveEntry {
    model: String,
    max_tokens: u32,
    /// The OpenAI-compatible body field that carries `max_tokens`.
    max_tokens_field: Option<String>,
}

const TOOL: &str = "bash";
const TOOL_DESCRIPTION: &str = "Run a shell command and return its output";
/// "directory" is what the mock's `g_d1_stream_and_tool` scenario expects.
const PROMPT_TOOL: &str = "List the files in the current directory with the bash tool.";
const PROMPT_PLAIN: &str = "Reply with the single word pong.";

fn tool_schema() -> Value {
    json!({
        "type": "object",
        "properties": { "command": { "type": "string", "description": "The command" } },
        "required": ["command"]
    })
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// A value the script puts on one line of a curl config file inside double
/// quotes: no quotes, backslashes or control characters.
fn config_safe(what: &str, value: &str) -> Result<(), String> {
    if value.is_empty()
        || value
            .chars()
            .any(|c| c == '"' || c == '\\' || c.is_control())
    {
        return Err(format!(
            "{what} {value:?} cannot go into a curl config line"
        ));
    }
    Ok(())
}

struct Plan {
    lines: Vec<(&'static str, String)>,
    stream: Value,
    plain: Value,
}

fn plan(
    provider: &str,
    catalogue: &Catalogue,
    live: &Live,
    model_stream: Option<&str>,
    model_plain: Option<&str>,
) -> Result<Plan, String> {
    if live.schema != 1 {
        return Err(format!(
            "providers-live.toml: unsupported schema {}",
            live.schema
        ));
    }
    let entry = catalogue
        .provider
        .iter()
        .find(|p| p.id == provider)
        .ok_or_else(|| format!("no provider {provider} in the built-in catalogue"))?;
    let settings = live
        .provider
        .get(provider)
        .ok_or_else(|| format!("no [provider.{provider}] in providers-live.toml"))?;
    let auth = entry
        .auth
        .as_ref()
        .ok_or_else(|| format!("{provider} has no auth header in the catalogue"))?;
    let rest = entry
        .base_url
        .strip_prefix("https://")
        .ok_or_else(|| format!("{provider}: only https providers are checked live"))?;
    let authority = rest.split('/').next().unwrap_or_default();
    let host = authority.split(':').next().unwrap_or_default();
    let port = authority.split_once(':').map_or("443", |(_, p)| p);
    if host.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!(
            "{provider}: cannot read the host of {}",
            entry.base_url
        ));
    }
    config_safe("the auth header", &auth.header)?;
    config_safe("the auth value template", &auth.value)?;
    if auth.value.matches("{secret}").count() != 1
        || !auth
            .header
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(format!(
            "{provider}: unexpected auth {:?}: {:?}",
            auth.header, auth.value
        ));
    }
    let configured = settings.model.as_str();
    let pick = |over: Option<&str>| -> Result<String, String> {
        let model = over.unwrap_or(configured);
        if model.is_empty() {
            return Err(format!(
                "no model for {provider} in providers-live.toml: set one when its test key is configured"
            ));
        }
        if !model
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/'))
        {
            return Err(format!(
                "{provider}: model {model:?} has unexpected characters"
            ));
        }
        Ok(model.to_owned())
    };
    let (stream_model, plain_model) = (pick(model_stream)?, pick(model_plain)?);
    let mut lines = vec![
        ("family", entry.family.clone()),
        ("host", host.to_owned()),
        ("port", port.to_owned()),
        ("auth_header", auth.header.clone()),
        ("auth_template", auth.value.clone()),
    ];
    let (stream, plain) = requests(
        &entry.family,
        entry.base_url.trim_end_matches('/'),
        settings,
        (&stream_model, &plain_model),
        &mut lines,
    )
    .map_err(|e| format!("{provider}: {e}"))?;
    // Every value lands in a curl config line or a shell variable.
    for (name, value) in &lines {
        config_safe(name, value)?;
    }
    Ok(Plan {
        lines,
        stream,
        plain,
    })
}

/// The two request bodies for `family`, adding the URLs (and any extra
/// header) to `lines`.
fn requests(
    family: &str,
    base: &str,
    settings: &LiveEntry,
    (stream_model, plain_model): (&str, &str),
    lines: &mut Vec<(&'static str, String)>,
) -> Result<(Value, Value), String> {
    let max = settings.max_tokens;
    let user = |text: &str| json!([{ "role": "user", "content": text }]);
    Ok(match family {
        "anthropic" => {
            let url = format!("{base}/v1/messages");
            lines.push(("url_stream", url.clone()));
            lines.push(("url_plain", url));
            lines.push(("extra_header", "anthropic-version: 2023-06-01".to_owned()));
            (
                json!({
                    "model": stream_model, "max_tokens": max, "stream": true,
                    "tools": [{ "name": TOOL, "description": TOOL_DESCRIPTION, "input_schema": tool_schema() }],
                    "tool_choice": { "type": "tool", "name": TOOL },
                    "messages": user(PROMPT_TOOL),
                }),
                json!({ "model": plain_model, "max_tokens": max, "messages": user(PROMPT_PLAIN) }),
            )
        }
        "openai" => {
            let url = format!("{base}/chat/completions");
            lines.push(("url_stream", url.clone()));
            lines.push(("url_plain", url));
            let field = settings.max_tokens_field.as_deref().unwrap_or("max_tokens");
            let mut stream = json!({
                "model": stream_model, "stream": true,
                "stream_options": { "include_usage": true },
                "tools": [{ "type": "function", "function": {
                    "name": TOOL, "description": TOOL_DESCRIPTION, "parameters": tool_schema() } }],
                "tool_choice": { "type": "function", "function": { "name": TOOL } },
                "messages": user(PROMPT_TOOL),
            });
            let mut plain = json!({ "model": plain_model, "messages": user(PROMPT_PLAIN) });
            stream[field] = json!(max);
            plain[field] = json!(max);
            (stream, plain)
        }
        "gemini" => {
            for model in [stream_model, plain_model] {
                if model.contains(['/', ':']) {
                    return Err(format!("model {model:?} cannot go into the URL path"));
                }
            }
            lines.push((
                "url_stream",
                format!("{base}/v1beta/models/{stream_model}:streamGenerateContent?alt=sse"),
            ));
            lines.push((
                "url_plain",
                format!("{base}/v1beta/models/{plain_model}:generateContent"),
            ));
            let contents = |text: &str| json!([{ "role": "user", "parts": [{ "text": text }] }]);
            (
                json!({
                    "contents": contents(PROMPT_TOOL),
                    "tools": [{ "functionDeclarations": [{
                        "name": TOOL, "description": TOOL_DESCRIPTION, "parameters": tool_schema() }] }],
                    "toolConfig": { "functionCallingConfig": { "mode": "ANY", "allowedFunctionNames": [TOOL] } },
                    "generationConfig": { "maxOutputTokens": max },
                }),
                json!({ "contents": contents(PROMPT_PLAIN), "generationConfig": { "maxOutputTokens": max } }),
            )
        }
        other => return Err(format!("unknown family {other}")),
    })
}

fn run_plan(
    provider: &str,
    catalogue: &Path,
    live: &Path,
    model_stream: Option<&str>,
    model_plain: Option<&str>,
    out: &Path,
) -> Result<(), String> {
    let catalogue: Catalogue = toml::from_str(&read(catalogue)?).map_err(|e| e.to_string())?;
    let live: Live = toml::from_str(&read(live)?).map_err(|e| e.to_string())?;
    let plan = plan(provider, &catalogue, &live, model_stream, model_plain)?;
    for (name, body) in [("stream.json", &plan.stream), ("plain.json", &plan.plain)] {
        let path = out.join(name);
        std::fs::write(&path, body.to_string()).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    for (name, value) in plan.lines {
        println!("{name}={value}");
    }
    Ok(())
}

/// Exit 0: no drift; 1: the provider sent shapes the recording lacks; the
/// report (paths only) is printed either way.
fn run_compare(family: &str, dir: &Path, captures: &[PathBuf]) -> Result<bool, String> {
    if !matches!(family, "anthropic" | "openai" | "gemini") {
        return Err(format!("unknown family {family}"));
    }
    let recorded: BTreeMap<String, std::collections::BTreeSet<String>> =
        serde_json::from_str(&read(&dir.join(format!("{family}.json")))?)
            .map_err(|e| e.to_string())?;
    let mut events = Vec::new();
    for path in captures {
        let mut found =
            shapes::of_capture(&read(path)?).map_err(|e| format!("{}: {e}", path.display()))?;
        events.append(&mut found);
    }
    let diff = shapes::diff(&recorded, &shapes::of_events(&events));
    let report = json!({
        "family": family,
        "captures": captures.len(),
        "events": events.len(),
        "drifted": diff.drifted(),
        "diff": diff,
    });
    println!("{report:#}");
    Ok(!diff.drifted())
}

fn main() -> ExitCode {
    let result = match Args::parse().command {
        Command::Plan {
            provider,
            catalogue,
            live,
            model_stream,
            model_plain,
            out,
        } => run_plan(
            &provider,
            &catalogue,
            &live,
            model_stream.as_deref(),
            model_plain.as_deref(),
            &out,
        )
        .map(|()| true),
        Command::Compare {
            family,
            shapes_dir,
            captures,
        } => run_compare(&family, &shapes_dir, &captures),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(message) => {
            eprintln!("andromeda-provider-shapes: {message}");
            ExitCode::from(2)
        }
    }
}
