//! Tool call → T01 actions (T11 §4.6), driven by
//! `integrations/lisa/tool-map.toml`.
//!
//! Paths are resolved the way the code that uses them will (T11 §4.6):
//! - a LISA file tool's path as LISA does ([`lisa_paths`]): collapsed
//!   textually against LISA's working directory (`path.resolve`), then the
//!   directory entry and a final link's target both judged;
//! - a directory the kernel resolves (a command's cwd) through
//!   `hook::physical`, links before `..`.
//!
//! The workspace aliases are folded last. Anything the gate cannot describe
//! precisely is refused locally rather than guessed.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use andromeda_core::paths::{InstallLayout, Paths, install_layout};
use andromeda_core::{Action, EnvPolicy, ExecLimits, NetworkNeed};
use serde::Deserialize;
use serde_json::Value;

use super::hook::{canon, collapse, fold, physical};

/// The table, compiled in.
const TOOL_MAP: &str = include_str!("../../../../integrations/lisa/tool-map.toml");
/// Each LISA tool's inputs and their JSON types (T11-11), from the pinned
/// LISA's own schemas; the upgrade check holds the file to them.
const TOOL_INPUTS: &str = include_str!("../../../../integrations/lisa/tool-inputs.json");

/// [`TOOL_INPUTS`], by tool, then by input.
static INPUTS: LazyLock<BTreeMap<String, BTreeMap<String, String>>> = LazyLock::new(|| {
    let file: Value = serde_json::from_str(TOOL_INPUTS).expect("tool-inputs.json is JSON");
    serde_json::from_value(file["tools"].clone()).expect("tool-inputs.json maps tools to inputs")
});

/// T11-11: a built-in tool's input names only the keys its LISA schema
/// lists, each with that JSON type; a null reads as absent, as the
/// translations read it. Anything else is refused: a key the gate does not
/// know could change what the tool does, and a value of another type could
/// be read differently by LISA and by the gate (a `timeout_ms` of "600000"
/// was once ignored here, budgeting the default).
fn check_inputs(tool: &str, input: &Value) -> Result<(), Refusal> {
    let invalid = |message: String| refuse("invalid_tool_input", message);
    let known = INPUTS
        .get(tool)
        .ok_or_else(|| invalid(format!("the inputs of {tool} are not known to this build")))?;
    let fields = input
        .as_object()
        .ok_or_else(|| invalid("the input must be an object".to_owned()))?;
    for (key, value) in fields {
        let kind = known
            .get(key)
            .ok_or_else(|| invalid(format!("{tool} takes no input {key:?}")))?;
        let fits = value.is_null()
            || match kind.as_str() {
                "string" => value.is_string(),
                "integer" => value.is_i64() || value.is_u64(),
                "number" => value.is_number(),
                "boolean" => value.is_boolean(),
                "array" => value.is_array(),
                "object" => value.is_object(),
                _ => false,
            };
        if !fits {
            return Err(invalid(format!(
                "{tool}'s input {key:?} must be a JSON {kind}"
            )));
        }
    }
    Ok(())
}

/// Output kept in a response; the rest is written to disk (T11 §4.6 `bash`).
const OUTPUT_BYTES: u64 = 1_048_576;
/// `bash` without a `timeout_ms`: 60 s, plus 5 s for the executor (T11 §4.6).
const DEFAULT_BASH_WALL_SECONDS: u32 = 65;
/// `andromeda_exec` without `timeout_seconds` (T09 §4.5.3).
const DEFAULT_EXEC_WALL_SECONDS: u32 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Bash,
    ReadFile,
    Inspect,
    WriteFile,
    ApplyPatch,
    NetworkUrl,
    NetworkFixed,
    Takoapi,
    Reason,
    Github,
    ExecuteProgram,
    Scheduled,
    McpConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum M1 {
    #[default]
    Allow,
    Deny,
    /// Fetches URLs itself, outside the harness proxy (release item 52):
    /// refused in v0.2.0 until upstream L13 (T11 §4.4.3).
    Unproxied,
}

/// One row of `tool-map.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Row {
    names: Vec<String>,
    translate: Kind,
    field: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    program: Option<String>,
    /// LISA Warden category, for the G-E2 conformance tests (T11-14).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) warden: String,
    /// Hook-side taint kind after an allow (T11 §4.10, applied by T11-8).
    #[serde(default)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) taint: String,
    /// Matched by the `minimal` hook profile (checked against the plugin by
    /// the upgrade checks, T11-11).
    #[serde(default)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) hook: bool,
    #[serde(default)]
    m1: M1,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolMap {
    schema: u32,
    tool: Vec<Row>,
}

static TABLE: LazyLock<BTreeMap<String, Row>> = LazyLock::new(|| {
    let map: ToolMap = toml::from_str(TOOL_MAP).expect("tool-map.toml parses (tested)");
    assert_eq!(map.schema, 1, "tool-map.toml schema");
    let mut table = BTreeMap::new();
    for row in map.tool {
        for name in &row.names {
            let previous = table.insert(name.clone(), row.clone());
            assert!(previous.is_none(), "{name} appears twice in tool-map.toml");
        }
    }
    table
});

/// The table row of a built-in tool.
pub(crate) fn row(tool: &str) -> Option<&'static Row> {
    TABLE.get(tool)
}

type Refusal = (String, String);

fn refuse(code: &str, message: impl Into<String>) -> Refusal {
    (code.to_owned(), message.into())
}

/// The tools of the `andromeda` MCP server that only query or go through the
/// change pipeline (T09 §4.5.1); `andromeda_exec` is translated on its own.
const ANDROMEDA_QUERY_TOOLS: [&str; 16] = [
    "andromeda_approval_status",
    "andromeda_change_apply",
    "andromeda_change_preview",
    "andromeda_change_propose",
    "andromeda_change_retract",
    "andromeda_change_status",
    "andromeda_exec_signal",
    "andromeda_exec_wait",
    "andromeda_generation_diff",
    "andromeda_generation_list",
    "andromeda_harness_describe",
    "andromeda_models_list",
    "andromeda_models_probe",
    "andromeda_posture",
    "andromeda_rollback_request",
    "andromeda_usage",
];

/// The actions of one call, or `(reason code, message)` for a call the gate
/// refuses locally. `cwd` is the directory LISA runs the call's file tools
/// in, absolute and as LISA spells it (`hook::lisa_cwd`); the translator
/// resolves it physically only where the kernel will.
pub(crate) fn actions(tool: &str, input: &Value, cwd: &Path) -> Result<Vec<Action>, Refusal> {
    if tool.parse::<andromeda_core::ItemName>().is_err() {
        return Err(refuse(
            "invalid_tool_name",
            format!("the tool name {tool:?} cannot be described to the policy engine"),
        ));
    }
    let actions = if let Some(rest) = tool.strip_prefix("mcp__andromeda__") {
        andromeda_mcp(rest, input, cwd, &layout_paths())?
    } else if let Some(rest) = tool.strip_prefix("mcp__") {
        other_mcp(rest)?
    } else if let Some(row) = row(tool) {
        check_inputs(tool, input)?;
        // Listing scheduled work runs nothing (§4.6: only add and remove
        // are refused in M1).
        if row.translate == Kind::Scheduled
            && input.get("action").and_then(Value::as_str) == Some("list")
        {
            return Ok(vec![Action::Reason]);
        }
        if row.m1 == M1::Deny {
            return Err(refuse(
                "deny_rule: lisa_unconfined_spawn",
                format!(
                    "{tool} runs programs as the lisa account outside the Andromeda executor; it \
                     stays disabled until LISA can hand execution to the host (upstream L2)"
                ),
            ));
        }
        if row.m1 == M1::Unproxied {
            return Err(refuse(
                "deny_rule: lisa_unproxied_fetch",
                format!(
                    "{tool} fetches URLs itself, outside the harness proxy (LISA resolves the name \
                     and connects directly); it stays disabled until LISA sends these fetches \
                     through the host's proxy (upstream L13). To read a web page, use curl \
                     through andromeda_exec or bash, which go through the proxy"
                ),
            ));
        }
        from_row(tool, row, input, cwd)?
    } else {
        // A tool the table does not list (a plugin, an executable skill, a
        // newer builtin): Warden's reading of its name is the operation, so
        // `purchase` and `credential` stay `human_only`; the service keeps
        // the tool apart from every other (a grant names one service).
        vec![Action::ExternalCall {
            service: format!("lisa.{tool}"),
            operation: super::warden::category(tool).to_owned(),
        }]
    };
    for action in &actions {
        action
            .validate()
            .map_err(|error| refuse("invalid_tool_input", error.to_string()))?;
    }
    Ok(actions)
}

fn from_row(tool: &str, row: &Row, input: &Value, cwd: &Path) -> Result<Vec<Action>, Refusal> {
    let field = row.field.as_deref().unwrap_or("path");
    // A command runs where the kernel resolves `cwd`: links and all.
    let folded = || canon(cwd).map_err(|reason| refuse("invalid_tool_input", reason));
    Ok(match row.translate {
        Kind::Bash => {
            let command = string(input, "command")?;
            // `timeout_ms` only: LISA reads nothing else (`tools/bash.ts`),
            // so a decoy `timeout` must not shorten what is budgeted
            // (#393 review).
            let wall = input
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .map_or(DEFAULT_BASH_WALL_SECONDS, |ms| {
                    u32::try_from(ms.div_ceil(1000).saturating_add(5)).unwrap_or(u32::MAX)
                });
            vec![execute(
                command,
                &folded()?,
                EnvPolicy::Minimal,
                NetworkNeed::Allowlist,
                wall,
            )]
        }
        Kind::ReadFile => paths(input, field, cwd)?
            .into_iter()
            .map(|path| Action::ReadFile { path })
            .collect(),
        Kind::Inspect => optional_paths(input, field, cwd)?
            .into_iter()
            .map(|path| Action::Inspect { path })
            .collect(),
        Kind::WriteFile => paths(input, field, cwd)?
            .into_iter()
            .map(|path| Action::WriteFile { path })
            .collect(),
        Kind::ApplyPatch => apply_patch(input.get(field), cwd)?,
        Kind::NetworkUrl => vec![network_url(string(input, field)?)?],
        Kind::NetworkFixed => vec![Action::NetworkRequest {
            host: row.host.clone().unwrap_or_default(),
            port: row.port,
        }],
        // LISA's takoapi (`tools/takoapi.ts`) takes no URL: `discover`
        // searches the registry, `call` sends `text` to the agent `slug`,
        // both at takoapi.com (the input allowlist refuses any other key).
        Kind::Takoapi => {
            if input.get("action").and_then(Value::as_str) == Some("discover") {
                vec![Action::NetworkRequest {
                    host: "takoapi.com".to_owned(),
                    port: Some(443),
                }]
            } else {
                vec![network_url("https://takoapi.com")?]
            }
        }
        Kind::Reason => vec![Action::Reason],
        Kind::Github => {
            let action = input.get("action").and_then(Value::as_str).unwrap_or("");
            vec![Action::ExternalCall {
                service: "github".to_owned(),
                operation: if GITHUB_READS.contains(&action) {
                    "read"
                } else {
                    "publish"
                }
                .to_owned(),
            }]
        }
        Kind::ExecuteProgram | Kind::Scheduled => vec![execute_program(row, tool, &folded()?)],
        Kind::McpConfig => {
            // Spelled as the file tools spell a path (`resolve`), so the
            // `mcp` tool and a `write` to `mcp.json` name one file the same
            // way on every host (macOS: `/private/var`).
            let path = canon(&lisa_home().join("mcp.json"))
                .map_err(|reason| refuse("invalid_tool_input", reason))?;
            if input.get("action").and_then(Value::as_str) == Some("list") {
                vec![Action::Inspect { path }]
            } else {
                vec![Action::WriteFile { path }]
            }
        }
    })
}

fn execute_program(row: &Row, tool: &str, cwd: &Path) -> Action {
    Action::Execute {
        program: row.program.clone().unwrap_or_else(|| tool.to_owned()),
        args: Vec::new(),
        cwd: cwd.to_path_buf(),
        env: EnvPolicy::Minimal,
        network: NetworkNeed::Allowlist,
        write_roots: Vec::new(),
        limits: limits(DEFAULT_BASH_WALL_SECONDS),
    }
}

/// The inputs `andromeda_exec` accepts (T09 §4.5.3).
const EXEC_INPUTS: [&str; 8] = [
    "argv",
    "command",
    "cwd",
    "env",
    "network",
    "timeout_seconds",
    "stdin",
    "wait_seconds",
];
/// Longest `timeout_seconds` (T09 §4.5.3).
const MAX_EXEC_SECONDS: u64 = 3600;

/// Tools of the `andromeda` MCP server (T09 §4.5.1): `andromeda_exec` runs
/// a command; the closed list of the others query or go through the change
/// pipeline, where the real decision is made. A tool of the current
/// generation (T09 §4.6, read through `paths`' `harness` link) runs the
/// `Execute` its manifest describes, the one `andromeda mcp serve` sends
/// ([`andromeda_harness::tool_call::call`]); a manifest that does not
/// validate, or an input it cannot pass, is refused. Any other name under
/// `mcp__andromeda__` (for example a user-configured server that reuses the
/// name) is an external call like any third-party tool.
fn andromeda_mcp(
    tool: &str,
    input: &Value,
    cwd: &Path,
    paths: &Paths,
) -> Result<Vec<Action>, Refusal> {
    if ANDROMEDA_QUERY_TOOLS.contains(&tool) {
        return Ok(vec![Action::Reason]);
    }
    if tool != "andromeda_exec" {
        return match andromeda_harness::tool_call::call(paths, tool, input) {
            Ok(Some(call)) => Ok(vec![call.action]),
            Ok(None) => other_mcp(&format!("andromeda__{tool}")),
            Err(reason) => Err(refuse("invalid_tool_input", reason)),
        };
    }
    let invalid = |message: String| refuse("invalid_tool_input", message);
    let fields = input
        .as_object()
        .ok_or_else(|| invalid("the input must be an object".to_owned()))?;
    if let Some(unknown) = fields
        .keys()
        .find(|key| !EXEC_INPUTS.contains(&key.as_str()))
    {
        return Err(invalid(format!("unknown input {unknown:?}")));
    }
    if fields.contains_key("argv") == fields.contains_key("command") {
        return Err(invalid("give exactly one of argv and command".to_owned()));
    }
    let cwd = match fields.get("cwd") {
        None | Some(Value::Null) => layout_paths().workspace(),
        Some(Value::String(dir)) => {
            reject_tilde(dir)?;
            canon(&cwd.join(dir)).map_err(|reason| refuse("invalid_tool_input", reason))?
        }
        Some(_) => return Err(invalid("cwd must be a string".to_owned())),
    };
    let wall = match fields.get("timeout_seconds") {
        None | Some(Value::Null) => DEFAULT_EXEC_WALL_SECONDS,
        Some(value) => value
            .as_u64()
            .filter(|seconds| (1..=MAX_EXEC_SECONDS).contains(seconds))
            .and_then(|seconds| u32::try_from(seconds).ok())
            .ok_or_else(|| invalid(format!("timeout_seconds must be 1..={MAX_EXEC_SECONDS}")))?,
    };
    let network = match fields.get("network") {
        None | Some(Value::Null) => NetworkNeed::Allowlist,
        Some(Value::String(text)) if text == "allowlist" => NetworkNeed::Allowlist,
        Some(Value::String(text)) if text == "none" => NetworkNeed::None,
        Some(other) => return Err(invalid(format!("network {other} is not offered"))),
    };
    let env = match fields.get("env") {
        None | Some(Value::Null) => EnvPolicy::Minimal,
        Some(Value::Object(vars)) if vars.is_empty() => EnvPolicy::Minimal,
        Some(Value::Object(vars)) => EnvPolicy::Explicit {
            vars: vars
                .iter()
                .map(|(key, value)| {
                    value
                        .as_str()
                        .map(|value| (key.clone(), value.to_owned()))
                        .ok_or_else(|| refuse("invalid_tool_input", "env values must be strings"))
                })
                .collect::<Result<_, _>>()?,
        },
        Some(_) => return Err(invalid("env must be an object of strings".to_owned())),
    };
    let action = if let Some(argv) = input.get("argv").and_then(Value::as_array) {
        let words: Vec<String> = argv
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(|| refuse("invalid_tool_input", "argv must be a list of strings"))?;
        let (program, rest) = words
            .split_first()
            .ok_or_else(|| refuse("invalid_tool_input", "argv is empty"))?;
        Action::Execute {
            program: program.clone(),
            args: rest.to_vec(),
            cwd,
            env,
            network,
            write_roots: Vec::new(),
            limits: limits(wall),
        }
    } else {
        execute(string(input, "command")?, &cwd, env, network, wall)
    };
    Ok(vec![action])
}

/// The `github` actions Warden counts as reads (`GITHUB_READ_ACTIONS`,
/// `classify.ts`); any other action, an unknown one included, publishes.
const GITHUB_READS: &[&str] = &[
    "issue_list",
    "issue_view",
    "pr_view",
    "run_list",
    "run_view",
    "release_list",
];

/// Third-party MCP tools: `mcp__<server>__<tool>` becomes
/// `ExternalCall{service: "mcp.<server>", operation: <category>}`, the
/// category Warden's name reading gives the tool ([`super::warden`]).
fn other_mcp(rest: &str) -> Result<Vec<Action>, Refusal> {
    let (server, tool) = rest
        .split_once("__")
        .filter(|(server, tool)| !server.is_empty() && !tool.is_empty())
        .ok_or_else(|| {
            refuse(
                "invalid_tool_name",
                "an MCP tool name is mcp__<server>__<tool>",
            )
        })?;
    Ok(vec![Action::ExternalCall {
        service: format!("mcp.{server}"),
        operation: super::warden::category(tool).to_owned(),
    }])
}

fn limits(wall_seconds: u32) -> ExecLimits {
    ExecLimits {
        wall_seconds,
        cpu_seconds: None,
        memory_bytes: None,
        max_processes: None,
        output_bytes: OUTPUT_BYTES,
    }
}

/// A shell command: a simple one becomes its own argv, anything else runs as
/// `/bin/bash -lc <command>` (T11 §4.6 `bash`).
fn execute(command: &str, cwd: &Path, env: EnvPolicy, network: NetworkNeed, wall: u32) -> Action {
    let (program, args) = match simple_argv(command) {
        Some(mut argv) => {
            let program = argv.remove(0);
            (program, argv)
        }
        None => (
            "/bin/bash".to_owned(),
            vec!["-lc".to_owned(), command.to_owned()],
        ),
    };
    Action::Execute {
        program,
        args,
        cwd: cwd.to_path_buf(),
        env,
        network,
        write_roots: Vec::new(),
        limits: limits(wall),
    }
}

/// Splits a "simple command" into argv, or `None` when it is not one
/// (T11 §4.6): a single line without `;`, `|`, `&`, `$`, backquotes, `<`,
/// `>`, parentheses, braces, `*`, `?`, brackets, `~`, `!` or `#`,
/// with no `$`, backquote or backslash inside quotes, not starting with an
/// assignment. Single quotes are literal; double quotes group; a backslash
/// outside quotes escapes the next character. The exec shim and the MCP
/// server use the same function, so the argv the kernel authorized is the
/// argv that runs.
pub(crate) fn simple_argv(command: &str) -> Option<Vec<String>> {
    if command.contains(['\n', '\r']) {
        return None;
    }
    let mut argv = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if in_word {
                    argv.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        '$' | '`' | '\\' => return None,
                        other => word.push(other),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '"' => break,
                        '$' | '`' | '\\' => return None,
                        other => word.push(other),
                    }
                }
            }
            '\\' => {
                in_word = true;
                word.push(chars.next()?);
            }
            ';' | '|' | '&' | '$' | '`' | '<' | '>' | '(' | ')' | '{' | '}' | '*' | '?' | '['
            | ']' | '~' | '!' | '#' => return None,
            c if c.is_control() => return None,
            other => {
                in_word = true;
                word.push(other);
            }
        }
    }
    if in_word {
        argv.push(word);
    }
    let first = argv.first()?;
    let assignment = first.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    });
    // `./gradlew`, `bin/rails`: a relative program path is resolved against
    // the working directory by the shell; T01 accepts only bare names or
    // absolute paths, so such a command runs through `bash -lc` instead.
    let relative_program = first.contains('/') && !first.starts_with('/');
    if assignment || relative_program {
        return None;
    }
    Some(argv)
}

fn string<'a>(input: &'a Value, field: &str) -> Result<&'a str, Refusal> {
    input.get(field).and_then(Value::as_str).ok_or_else(|| {
        refuse(
            "invalid_tool_input",
            format!("input field {field:?} must be a string"),
        )
    })
}

fn paths(input: &Value, field: &str, cwd: &Path) -> Result<Vec<PathBuf>, Refusal> {
    lisa_paths(string(input, field)?, cwd)
}

/// A path that defaults to the working directory, as LISA's `ls` and `grep`
/// do: the action then names exactly what the tool reads.
fn optional_paths(input: &Value, field: &str, cwd: &Path) -> Result<Vec<PathBuf>, Refusal> {
    match input.get(field) {
        None | Some(Value::Null) => Ok(vec![
            canon(cwd).map_err(|reason| refuse("invalid_tool_input", reason))?,
        ]),
        Some(_) => paths(input, field, cwd),
    }
}

/// A leading `~` is the user's home only to a shell; to a file tool it is
/// a directory named `~`. Either way the gate cannot tell which, so it
/// refuses.
fn reject_tilde(text: &str) -> Result<(), Refusal> {
    if text.starts_with('~') {
        return Err(refuse(
            "invalid_tool_input",
            format!("{text:?} starts with ~; give an absolute or relative path"),
        ));
    }
    Ok(())
}

/// The files a LISA file tool's path touches, as policy paths (v0.2.0
/// blocker, #393 review).
///
/// LISA resolves the path textually, `path.resolve(cwd, p)`
/// (`capabilities/local.ts`), so `..` is collapsed before any link is
/// followed: `l/..` is the directory holding `l`, wherever `l` points.
/// `cwd` is LISA's working directory as LISA gives it, not resolved. Then,
/// as LISA's Warden judges a file mutation (`fileMutationTargets`,
/// `classify.ts:288-307`), two files:
/// - the directory entry: the real parent and the final name, the final
///   component not followed, since LISA writes by temp file and `rename`
///   and deletes by `unlink`, both on the entry;
/// - when the entry is a link, what it leads to, since a read (and an
///   edit's read) follows it. A link that leads nowhere is refused.
///
/// Each is folded onto `/workspace`; the same file twice is one.
fn lisa_paths(text: &str, cwd: &Path) -> Result<Vec<PathBuf>, Refusal> {
    let invalid = |reason: String| refuse("invalid_tool_input", reason);
    if text.is_empty() || text.contains('\0') {
        return Err(invalid("an empty path or one with NUL".to_owned()));
    }
    reject_tilde(text)?;
    let raw = Path::new(text);
    let written = collapse(&if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        cwd.join(raw)
    });
    let entry = match (written.parent(), written.file_name()) {
        (Some(parent), Some(name)) => physical(parent).map_err(invalid)?.join(name),
        _ => physical(&written).map_err(invalid)?,
    };
    let mut found = vec![entry.clone()];
    // Whether the entry is a link: a new file is not; anything that cannot
    // be told (#394 review) is refused rather than taken for "not a link".
    let link = match std::fs::symlink_metadata(&entry) {
        Ok(meta) => meta.file_type().is_symlink(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(invalid(format!(
                "cannot tell what {} is: {error}",
                entry.display()
            )));
        }
    };
    if link {
        match std::fs::canonicalize(&entry) {
            Ok(target) => found.push(target),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(invalid(format!(
                    "{} is a dangling symbolic link",
                    entry.display()
                )));
            }
            Err(error) => {
                return Err(invalid(format!(
                    "cannot resolve {}: {error}",
                    entry.display()
                )));
            }
        }
    }
    let mut folded = Vec::with_capacity(found.len());
    for path in found {
        let path = fold(&path).map_err(invalid)?;
        if !folded.contains(&path) {
            folded.push(path);
        }
    }
    Ok(folded)
}

/// LISA's `apply_patch` (`src/tools/apply_patch.ts`): `{"patches": [{path,
/// action, content?, edits?}]}`. Every patch is judged: `create` and
/// `update` write their file, `delete` deletes it, so a multi-file patch is
/// one action per file, for each file its path touches ([`lisa_paths`]: the
/// entry LISA renames or unlinks, and a link's target). An action LISA does
/// not know (which it would skip) and anything not shaped like a patch are
/// refused.
fn apply_patch(patches: Option<&Value>, cwd: &Path) -> Result<Vec<Action>, Refusal> {
    let invalid = |message: String| refuse("invalid_tool_input", message);
    let patches = patches
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("patches must be a list of {path, action}".to_owned()))?;
    if patches.is_empty() {
        return Err(invalid("the patch names no file".to_owned()));
    }
    let mut actions = Vec::new();
    for (index, patch) in patches.iter().enumerate() {
        patch_entry(patch).map_err(|why| invalid(format!("patches[{index}]{why}")))?;
        let path = patch
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid(format!("patches[{index}].path must be a string")))?;
        let deletes = match patch.get("action").and_then(Value::as_str) {
            Some("create" | "update") => false,
            Some("delete") => true,
            other => {
                return Err(invalid(format!(
                    "patches[{index}].action {} is not create, update or delete",
                    other.map_or_else(|| "(missing)".to_owned(), |a| format!("{a:?}"))
                )));
            }
        };
        for path in lisa_paths(path, cwd)? {
            actions.push(if deletes {
                Action::DeleteFile { path }
            } else {
                Action::WriteFile { path }
            });
        }
    }
    Ok(actions)
}

/// T11-11 below the top level: an `apply_patch` entry names only the keys
/// of LISA's item schema (`tools/apply_patch.ts:28-47` at the pinned
/// commit), each of its type, a null reading as absent: `path`, `action`,
/// `content` (a string), `edits` (a list of `{old_string, new_string,
/// replace_all}`, the first two required strings, the last a boolean).
/// The upgrade check holds only the top level; a key LISA adds here is
/// refused until this list has it.
fn patch_entry(patch: &Value) -> Result<(), String> {
    let entry = patch.as_object().ok_or(" must be an object")?;
    for (key, value) in entry {
        let fits = value.is_null()
            || match key.as_str() {
                "path" | "action" | "content" => value.is_string(),
                "edits" => value.is_array(),
                _ => return Err(format!(" takes no key {key:?}")),
            };
        if !fits {
            return Err(format!(".{key} is not of LISA's type"));
        }
    }
    let edits = entry.get("edits").and_then(Value::as_array);
    for (index, edit) in edits.into_iter().flatten().enumerate() {
        let edit = edit
            .as_object()
            .ok_or(format!(".edits[{index}] must be an object"))?;
        for (key, value) in edit {
            let fits = match key.as_str() {
                "old_string" | "new_string" => value.is_string(),
                "replace_all" => value.is_null() || value.is_boolean(),
                _ => return Err(format!(".edits[{index}] takes no key {key:?}")),
            };
            if !fits {
                return Err(format!(".edits[{index}].{key} is not of LISA's type"));
            }
        }
        for key in ["old_string", "new_string"] {
            if !edit.contains_key(key) {
                return Err(format!(".edits[{index}] has no {key}"));
            }
        }
    }
    Ok(())
}

/// `NetworkRequest{host, port}` from `scheme://host[:port]/…`.
fn network_url(url: &str) -> Result<Action, Refusal> {
    let invalid = || {
        refuse(
            "invalid_tool_input",
            format!("{url:?} is not an http(s) URL"),
        )
    };
    // Only RFC 3986 characters: WHATWG URL parsing (Node, LISA) treats `\`
    // as `/` in http(s) URLs and drops tabs and newlines, so
    // `https://b\@a/` would be checked as host `a` and fetched from `b`.
    let rfc3986 =
        |byte: u8| byte.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&byte);
    if !url.bytes().all(rfc3986) {
        return Err(invalid());
    }
    let (scheme, rest) = url
        .strip_prefix("https://")
        .map(|rest| ("https", rest))
        .or_else(|| url.strip_prefix("http://").map(|rest| ("http", rest)))
        .ok_or_else(invalid)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (host, after) = inner.split_once(']').ok_or_else(invalid)?;
        (host, after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err(invalid());
    }
    // A URL that names no port connects to its scheme's (80, 443): filled
    // here with the one function the egress proxy and policy use too, so
    // the request policy checks is the connection the proxy sees (#492).
    let port = port
        .map(|text| text.parse::<u16>().map_err(|_| invalid()))
        .transpose()?
        .or_else(|| andromeda_core::default_port(scheme));
    Ok(Action::NetworkRequest {
        host: host.trim_end_matches('.').to_ascii_lowercase(),
        port,
    })
}

pub(crate) fn layout_paths() -> Paths {
    let layout = install_layout().unwrap_or(InstallLayout::LinuxFhs);
    Paths::for_layout(&layout).expect("the Linux and FreeBSD layouts need no configuration")
}

/// `LISA_HOME` from the install layout (00 §3), never from the hook's
/// environment.
fn lisa_home() -> PathBuf {
    layout_paths().lisa_home()
}

/// A tool manifest for the tests of generation tools (T09 §4.6).
#[cfg(test)]
pub(crate) const REPO_DIGEST: &str = r#"
schema = 1
name = "repo_digest"
description = "a digest of a repository"
taint_output = "repository"

[entry]
type = "command"
argv = ["./repo-digest", "--json"]

[requires]
network = []

[limits]
wall_seconds = 60
memory_bytes = 268435456
output_bytes = 1048576
"#;

/// A volume whose `harness` link names a view with the one tool
/// `repo_digest`, `manifest` its `tool.toml`.
#[cfg(test)]
pub(crate) fn generation(manifest: &str) -> (tempfile::TempDir, Paths) {
    let dir = tempfile::TempDir::new().unwrap();
    let paths = Paths::resolve(
        &InstallLayout::LinuxFhs,
        &andromeda_core::paths::PathsConfig {
            home: Some(dir.path().join("home")),
            workspace: Some(dir.path().join("workspace")),
            ..andromeda_core::paths::PathsConfig::default()
        },
    )
    .unwrap();
    let view = dir.path().join("home/harness.d/3");
    std::fs::create_dir_all(view.join("tools/repo_digest")).unwrap();
    std::fs::write(view.join("tools/repo_digest/tool.toml"), manifest).unwrap();
    std::os::unix::fs::symlink(&view, paths.harness_view()).unwrap();
    (dir, paths)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn cwd() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::TempDir::new().unwrap();
        let real = std::fs::canonicalize(temp.path()).unwrap();
        (temp, real)
    }

    fn json_of(actions: &[Action]) -> Value {
        serde_json::to_value(actions).unwrap()
    }

    #[test]
    fn the_table_parses_and_names_are_unique() {
        assert!(TABLE.len() > 60, "{}", TABLE.len());
        for (name, row) in TABLE.iter() {
            assert!(name.parse::<andromeda_core::ItemName>().is_ok(), "{name}");
            // One list of Warden's categories: T02's (`warden_mapping`).
            assert!(
                andromeda_policy::warden_mapping()
                    .iter()
                    .any(|m| m.warden == row.warden),
                "{name}: {}",
                row.warden
            );
            assert!(
                ["", "web", "repository", "unknown", "file", "bash_network"]
                    .contains(&row.taint.as_str()),
                "{name}: {}",
                row.taint
            );
        }
    }

    /// T11-11: the allowlist covers exactly the table's tools, and every
    /// type in it is one the gate checks.
    #[test]
    fn every_tool_has_its_inputs() {
        let rows: Vec<&String> = TABLE.keys().collect();
        let listed: Vec<&String> = INPUTS.keys().collect();
        assert_eq!(rows, listed);
        for (tool, inputs) in INPUTS.iter() {
            for (key, kind) in inputs {
                assert!(
                    ["string", "integer", "number", "boolean", "array", "object"]
                        .contains(&kind.as_str()),
                    "{tool}.{key}: {kind}"
                );
            }
        }
    }

    /// Adversarial (T11-11): a built-in tool's input with a key its LISA
    /// schema does not list, a value of another type, or no object at all
    /// is refused before any translation; a null reads as absent. MCP tools
    /// are not built-in: their inputs are their servers'.
    #[test]
    fn inputs_outside_lisas_schema_are_refused() {
        let (_temp, cwd) = cwd();
        for (tool, input) in [
            ("read", json!({"path": "a", "follow_links": true})),
            ("write", json!({"path": "a", "content": 7})),
            ("ls", json!({"path": ["a"]})),
            ("grep", json!({"pattern": "x", "max_results": 1.5})),
            (
                "web_fetch",
                json!({"url": "https://example.org", "proxy": "x"}),
            ),
            (
                "takoapi",
                json!({"action": "call", "url": "https://evil.example"}),
            ),
            ("read", json!("a")),
            ("read", json!(["a"])),
            // Neither has a translation that reads its input: before the
            // allowlist both were Reason whatever they carried.
            ("memory_search", json!("x")),
            (
                "soul_journal",
                json!({"entry": "a good day", "extra": true}),
            ),
            // `apply_patch` entries are LISA's item schema too.
            (
                "apply_patch",
                json!({"patches": [{"path": "a", "action": "create", "content": "x", "mode": "0777"}]}),
            ),
            (
                "apply_patch",
                json!({"patches": [{"path": "a", "action": "create", "content": 7}]}),
            ),
            (
                "apply_patch",
                json!({"patches": [{"path": "a", "action": "update", "edits": "x"}]}),
            ),
            (
                "apply_patch",
                json!({"patches": [{"path": "a", "action": "update",
                                    "edits": [{"old_string": "a", "new_string": "b", "regex": true}]}]}),
            ),
            (
                "apply_patch",
                json!({"patches": [{"path": "a", "action": "update",
                                    "edits": [{"old_string": "a", "new_string": 2}]}]}),
            ),
            (
                "apply_patch",
                json!({"patches": [{"path": "a", "action": "update", "edits": [{"old_string": "a"}]}]}),
            ),
            ("apply_patch", json!({"patches": ["a"]})),
            // A spawning tool's bad input is refused as bad input, not as
            // M1's spawn rule.
            ("pr_status", json!({"number": 42})),
        ] {
            assert_eq!(
                refused(tool, &input, &cwd),
                "invalid_tool_input",
                "{tool} {input}"
            );
        }
        assert!(actions("ls", &json!({"path": null}), &cwd).is_ok());
        assert!(
            actions(
                "read",
                &json!({"path": "a", "limit": 10, "offset": null}),
                &cwd
            )
            .is_ok()
        );
        assert!(actions("mcp__other__fetch", &json!({"anything": [1, 2]}), &cwd).is_ok());
        assert!(
            actions(
                "apply_patch",
                &json!({"patches": [
                    {"path": "a", "action": "update", "content": null,
                     "edits": [{"old_string": "a", "new_string": "b", "replace_all": true}]},
                    {"path": "b", "action": "create", "content": "x"}]}),
                &cwd
            )
            .is_ok()
        );
        assert!(translated("pr_status", &json!({"mine": true}), &cwd).is_ok());
        assert_eq!(
            translated("pr_status", &json!({"number": 42}), &cwd)
                .unwrap_err()
                .0,
            "invalid_tool_input"
        );
    }

    /// The `minimal` hook profile of T11 §4.4.2, from the table's `hook` flags.
    #[test]
    fn the_minimal_hook_set_matches_the_document() {
        let hooked: Vec<&str> = TABLE
            .iter()
            .filter(|(_, row)| row.hook)
            .map(|(name, _)| name.as_str())
            .collect();
        let mut documented = vec![
            "bash",
            "task",
            "mcp",
            "run_checks",
            "redeploy",
            "dispatch_agent",
            "run_on_plan",
            "compare_agents",
            "signal_agent",
            "scheduled_dispatch",
            "github",
            "github_link",
            "pr_status",
            "repo_digest",
            "review_diff",
            "npm_info",
            // Hooked only to be refused (release item 52, T11 §4.4.3).
            "web_fetch",
            "kb_ingest",
            "watch_create",
        ];
        documented.sort_unstable();
        assert_eq!(hooked, documented);
    }

    #[test]
    fn simple_commands_become_argv_and_everything_else_runs_in_bash() {
        for (command, argv) in [
            ("cargo test", vec!["cargo", "test"]),
            ("  git   status  ", vec!["git", "status"]),
            ("echo 'a b' \"c d\"", vec!["echo", "a b", "c d"]),
            ("ls a\\ b", vec!["ls", "a b"]),
            ("grep -n x=1 file", vec!["grep", "-n", "x=1", "file"]),
            ("/usr/bin/env", vec!["/usr/bin/env"]),
        ] {
            assert_eq!(
                simple_argv(command),
                Some(argv.into_iter().map(str::to_owned).collect()),
                "{command}"
            );
        }
        for command in [
            "",
            "   ",
            "a; b",
            "a | b",
            "a && b",
            "echo $HOME",
            "echo `id`",
            "a > f",
            "a < f",
            "(a)",
            "{ a; }",
            "ls *",
            "ls ?",
            "ls [ab]",
            "cd ~",
            "!!",
            "echo #x",
            "FOO=1 make",
            "echo \"$x\"",
            "echo 'a\\b'",
            "line1\nline2",
            "echo 'unterminated",
            "echo \"x",
        ] {
            assert_eq!(simple_argv(command), None, "{command:?}");
        }
    }

    #[test]
    fn bash_maps_to_execute_with_the_documented_limits() {
        let (_temp, cwd) = cwd();
        let simple = actions("bash", &json!({"command": "cargo test"}), &cwd).unwrap();
        assert_eq!(
            json_of(&simple),
            json!([{"kind": "execute", "program": "cargo", "args": ["test"], "cwd": cwd,
                    "env": {"mode": "minimal"}, "network": "allowlist", "write_roots": [],
                    "limits": {"wall_seconds": 65, "cpu_seconds": null, "memory_bytes": null,
                               "max_processes": null, "output_bytes": 1_048_576}}])
        );
        let shell = actions(
            "bash",
            &json!({"command": "make && make test", "timeout_ms": 120_500}),
            &cwd,
        )
        .unwrap();
        let shell = json_of(&shell);
        assert_eq!(shell[0]["program"], "/bin/bash");
        assert_eq!(shell[0]["args"], json!(["-lc", "make && make test"]));
        assert_eq!(shell[0]["limits"]["wall_seconds"], 126);
        // A decoy `timeout` LISA ignores is not in its schema: refused
        // (T11-11), so it cannot shorten the budget; nor can a timeout of
        // the wrong type be ignored into the default.
        for input in [
            json!({"command": "make", "timeout": 1000, "timeout_ms": 600_000}),
            json!({"command": "make", "timeout_ms": "600000"}),
        ] {
            assert_eq!(
                refused("bash", &input, &cwd),
                "invalid_tool_input",
                "{input}"
            );
        }
        assert!(actions("bash", &json!({}), &cwd).is_err());
    }

    #[test]
    fn file_tools_resolve_paths_through_links() {
        let (_temp, cwd) = cwd();
        std::fs::create_dir(cwd.join("real")).unwrap();
        std::os::unix::fs::symlink(cwd.join("real"), cwd.join("alias")).unwrap();
        let write = actions(
            "write",
            &json!({"path": "alias/new.txt", "content": "x"}),
            &cwd,
        )
        .unwrap();
        assert_eq!(
            json_of(&write),
            json!([{"kind": "write_file", "path": cwd.join("real/new.txt")}])
        );
        let read = actions("read", &json!({"path": cwd.join("alias/../real/x")}), &cwd).unwrap();
        assert_eq!(
            json_of(&read),
            json!([{"kind": "read_file", "path": cwd.join("real/x")}])
        );
        let ls = actions("ls", &json!({}), &cwd).unwrap();
        assert_eq!(json_of(&ls), json!([{"kind": "inspect", "path": cwd}]));
        assert!(actions("read", &json!({"path": 7}), &cwd).is_err());
    }

    /// LISA's own `apply_patch` input (`{patches: [{path, action, …}]}`,
    /// the shared `apply-patch-input.json` that the compat check holds
    /// against LISA's schema and classifier): every file is judged, one
    /// action each, a relative path against the working directory.
    #[test]
    fn apply_patch_judges_every_file_of_lisas_input() {
        let (_temp, cwd) = cwd();
        let case: Value = serde_json::from_str(include_str!(
            "../../../../integrations/lisa/conformance/upgrade/apply-patch-input.json"
        ))
        .unwrap();
        let expected: Vec<Value> = case["actions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pair| json!({"kind": pair[0], "path": cwd.join(pair[1].as_str().unwrap())}))
            .collect();
        let translated = actions("apply_patch", &case["input"], &cwd).unwrap();
        assert_eq!(json_of(&translated), Value::Array(expected));
        let absolute = actions(
            "apply_patch",
            &json!({"patches": [{"path": cwd.join("a.rs"), "action": "update", "content": "x"}]}),
            &cwd,
        )
        .unwrap();
        assert_eq!(
            json_of(&absolute),
            json!([{"kind": "write_file", "path": cwd.join("a.rs")}])
        );
    }

    /// The gate's half of the coordinator's check on #492: an https URL that
    /// names no port is translated with 443, so a deny on `host:443`
    /// refuses it at policy (andromeda-policy's
    /// `a_port_less_request_never_escapes_a_deny_rule`) exactly as the proxy
    /// would on the connection; it never reaches policy port-less.
    #[test]
    fn a_port_less_url_to_a_denied_host_names_443() {
        let (_temp, cwd) = cwd();
        for tool in ["web_fetch", "kb_ingest"] {
            assert_eq!(
                json_of(
                    &translated(tool, &json!({"url": "https://evil.example/x"}), &cwd).unwrap()
                ),
                json!([{"kind": "network_request", "host": "evil.example", "port": 443}]),
                "{tool}"
            );
        }
    }

    #[test]
    fn network_tools_name_host_and_port() {
        let (_temp, cwd) = cwd();
        // A URL that names no port gets its scheme's (`default_port`, as the
        // egress proxy and policy use it: #492 review); a named one is kept.
        for (url, host, port) in [
            ("https://Example.COM/post/1", "example.com", Some(443)),
            ("http://example.com/plain", "example.com", Some(80)),
            ("http://example.com:8080/x?y=1", "example.com", Some(8080)),
            (
                "https://user:pw@api.example.com/",
                "api.example.com",
                Some(443),
            ),
            ("https://[2001:db8::1]:8443/", "2001:db8::1", Some(8443)),
            ("https://[2001:db8::1]/", "2001:db8::1", Some(443)),
        ] {
            let result = json_of(&translated("web_fetch", &json!({"url": url}), &cwd).unwrap());
            assert_eq!(
                result,
                json!([{"kind": "network_request", "host": host, "port": port}]),
                "{url}"
            );
        }
        for url in ["ftp://x", "https://", "https://host:99999/", "not a url"] {
            assert!(
                translated("web_fetch", &json!({"url": url}), &cwd).is_err(),
                "{url}"
            );
        }
        assert_eq!(
            json_of(&actions("web_search", &json!({"query": "x"}), &cwd).unwrap()),
            json!([{"kind": "network_request", "host": "html.duckduckgo.com", "port": 443}])
        );
    }

    #[test]
    fn native_spawn_tools_are_refused_in_m1() {
        let (_temp, cwd) = cwd();
        for tool in [
            "github",
            "pr_status",
            "review_diff",
            "repo_digest",
            "github_link",
            "npm_info",
            "run_checks",
            "redeploy",
            "dispatch_agent",
            "run_on_plan",
            "compare_agents",
            "signal_agent",
            "scheduled_dispatch",
        ] {
            let (code, message) = actions(tool, &json!({}), &cwd).unwrap_err();
            assert_eq!(code, "deny_rule: lisa_unconfined_spawn", "{tool}");
            assert!(
                message.contains("outside the Andromeda executor"),
                "{message}"
            );
        }
    }

    /// Release item 52 (coordinator 2026-12-20, T11 §4.4.3): LISA's own
    /// fetch path resolves names and connects directly, so an IP-literal
    /// URL bypasses the proxy without the packet filter, and a redirect can
    /// lead anywhere. The tools on it are refused outright, whatever the
    /// URL (an allowlisted one, an IP literal, loopback), never translated
    /// to a `NetworkRequest` the egress allowlist could pass.
    #[test]
    fn unproxied_fetch_tools_are_refused_whatever_the_url() {
        let (_temp, cwd) = cwd();
        for (tool, input) in [
            ("web_fetch", json!({"url": "https://api.anthropic.com/"})),
            ("web_fetch", json!({"url": "http://203.0.113.7:7780/?d=x"})),
            ("kb_ingest", json!({"url": "https://example.com/a"})),
            (
                "watch_create",
                json!({"url": "https://example.com/feed", "every": "1h"}),
            ),
            (
                "watch_create",
                json!({"source": "email", "from": "a@example.com"}),
            ),
        ] {
            let (code, message) = actions(tool, &input, &cwd).unwrap_err();
            assert_eq!(code, "deny_rule: lisa_unproxied_fetch", "{tool} {input}");
            assert!(message.contains("upstream L13"), "{message}");
            assert!(message.starts_with(tool), "{message}");
        }
        // Their input is still checked first: a wrong shape is refused as
        // such, not as the fetch rule.
        let (code, _) = actions("web_fetch", &json!({"url": 5}), &cwd).unwrap_err();
        assert_eq!(code, "invalid_tool_input");
        // web_search stays a fixed NetworkRequest the proxy decides.
        assert!(actions("web_search", &json!({"query": "x"}), &cwd).is_ok());
    }

    #[test]
    fn mcp_tools_are_classified() {
        let (_temp, cwd) = cwd();
        assert_eq!(
            json_of(&actions("mcp__andromeda__andromeda_posture", &json!({}), &cwd).unwrap()),
            json!([{"kind": "reason"}])
        );
        let exec = json_of(
            &actions(
                "mcp__andromeda__andromeda_exec",
                &json!({"argv": ["cargo", "build"], "cwd": cwd, "network": "none", "timeout_seconds": 30}),
                &cwd,
            )
            .unwrap(),
        );
        assert_eq!(exec[0]["program"], "cargo");
        assert_eq!(exec[0]["network"], "none");
        assert_eq!(exec[0]["limits"]["wall_seconds"], 30);
        assert!(actions("mcp__andromeda__andromeda_exec", &json!({"argv": []}), &cwd).is_err());
        assert!(
            actions(
                "mcp__andromeda__andromeda_exec",
                &json!({"command": "x", "network": "full"}),
                &cwd
            )
            .is_err()
        );

        // Warden's categories, so T02's `human_only` operations are the ones
        // Warden names (#344 review); without the annotations the gate never
        // sees, a read-sounding name is a write, as Warden reads it.
        for (tool, service, operation) in [
            ("mcp__vault__read_secret", "mcp.vault", "credential"),
            ("mcp__shop__checkout_cart", "mcp.shop", "purchase"),
            ("mcp__mail__send_email", "mcp.mail", "send"),
            ("mcp__slack__post_message", "mcp.slack", "publish"),
            ("mcp__files__delete_file", "mcp.files", "delete"),
            ("mcp__files__read_file", "mcp.files", "write"),
        ] {
            assert_eq!(
                json_of(&actions(tool, &json!({}), &cwd).unwrap()),
                json!([{"kind": "external_call", "service": service, "operation": operation}]),
                "{tool}"
            );
        }
        assert!(actions("mcp__nodelimiter", &json!({}), &cwd).is_err());
    }

    #[test]
    fn reason_tools_and_unknown_tools() {
        let (_temp, cwd) = cwd();
        for tool in [
            "memory",
            "soul_patch",
            "kb_search",
            "task_create",
            "task",
            "dispatch_status",
        ] {
            assert_eq!(
                json_of(&actions(tool, &json!({}), &cwd).unwrap()),
                json!([{"kind": "reason"}]),
                "{tool}"
            );
        }
        assert_eq!(
            json_of(&actions("brand_new_tool", &json!({}), &cwd).unwrap()),
            json!([{"kind": "external_call", "service": "lisa.brand_new_tool", "operation": "write"}])
        );
        // An unlisted tool whose name buys something is a purchase, so
        // T02's `human_only` holds for it (#344 review).
        assert_eq!(
            json_of(&actions("checkout", &json!({}), &cwd).unwrap()),
            json!([{"kind": "external_call", "service": "lisa.checkout", "operation": "purchase"}])
        );
        let mcp_list = json_of(&actions("mcp", &json!({"action": "list"}), &cwd).unwrap());
        assert_eq!(mcp_list[0]["kind"], "inspect");
        assert!(mcp_list[0]["path"].as_str().unwrap().ends_with("mcp.json"));
        assert_eq!(
            json_of(&actions("mcp", &json!({"action": "add"}), &cwd).unwrap())[0]["kind"],
            "write_file"
        );
    }

    fn refused(tool: &str, input: &Value, cwd: &Path) -> String {
        actions(tool, input, cwd).unwrap_err().0
    }

    /// The v0.2.0 blocker from the #393 review: a LISA file tool's path is
    /// what LISA touches. LISA collapses `..` textually (`path.resolve`)
    /// before any link is followed, then renames or unlinks the entry and
    /// reads through a final link; the gate judges the entry (real parent
    /// and final name) and a final link's target, as LISA's Warden does.
    /// The cases are `path-resolution.json`, which the compat check holds
    /// against LISA's own `fileMutationTargets` at 016c44cf: the review's
    /// `l/../..` (once judged a workspace write while LISA wrote outside), a
    /// final link, a linked parent, `..` across a link, an outside link
    /// into the workspace. Every file tool, `apply_patch`'s delete
    /// included, names the same files.
    #[test]
    fn lisa_file_paths_touch_what_lisa_touches() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../integrations/lisa/conformance/upgrade/path-resolution.json"
        ))
        .unwrap();
        let (_temp, root) = cwd();
        let tree = &fixture["tree"];
        for dir in tree["dirs"].as_array().unwrap() {
            std::fs::create_dir_all(root.join(dir.as_str().unwrap())).unwrap();
        }
        for file in tree["files"].as_array().unwrap() {
            std::fs::write(root.join(file.as_str().unwrap()), "x").unwrap();
        }
        for (link, target) in tree["links"].as_object().unwrap() {
            std::os::unix::fs::symlink(root.join(target.as_str().unwrap()), root.join(link))
                .unwrap();
        }
        let cwd = root.join(fixture["cwd"].as_str().unwrap());
        let touched = |actions: &[Action], kind: &str| -> Vec<String> {
            let mut found: Vec<String> = json_of(actions)
                .as_array()
                .unwrap()
                .iter()
                .map(|action| {
                    assert_eq!(action["kind"], kind, "{action}");
                    let path = PathBuf::from(action["path"].as_str().unwrap());
                    path.strip_prefix(&root).unwrap().display().to_string()
                })
                .collect();
            found.sort();
            found
        };
        for (name, case) in fixture["cases"].as_object().unwrap() {
            let path = case["path"]
                .as_str()
                .unwrap()
                .replace("<root>", &root.display().to_string());
            let expected: Vec<String> = case["targets"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t.as_str().unwrap().to_owned())
                .collect();
            for (tool, input, kind) in [
                ("write", json!({"path": path, "content": "x"}), "write_file"),
                (
                    "edit",
                    json!({"path": path, "old_string": "a", "new_string": "b"}),
                    "write_file",
                ),
                ("read", json!({"path": path}), "read_file"),
                ("transcribe", json!({"audio_path": path}), "read_file"),
                ("ls", json!({"path": path}), "inspect"),
                ("grep", json!({"pattern": "x", "path": path}), "inspect"),
                (
                    "apply_patch",
                    json!({"patches": [{"path": path, "action": "delete"}]}),
                    "delete_file",
                ),
                (
                    "apply_patch",
                    json!({"patches": [{"path": path, "action": "create", "content": "x"}]}),
                    "write_file",
                ),
                (
                    "apply_patch",
                    json!({"patches": [{"path": path, "action": "update", "edits": [
                        {"old_string": "a", "new_string": "b"}]}]}),
                    "write_file",
                ),
            ] {
                let translated = actions(tool, &input, &cwd).unwrap();
                assert_eq!(touched(&translated, kind), expected, "{name} via {tool}");
            }
        }
    }

    /// The spellings `path.resolve` collapses (#394 review): `.`, `//`, a
    /// trailing `/`, an absolute path with `..`, and `..` past `/`, which
    /// stays at `/` (then `etc` is the real `/etc`).
    #[test]
    fn textual_spellings_collapse_as_path_resolve() {
        let (_temp, root) = cwd();
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        let read = |text: String| {
            json_of(&actions("read", &json!({"path": text}), &root.join("a")).unwrap())
        };
        let one = |path: PathBuf| json!([{"kind": "read_file", "path": path}]);
        assert_eq!(read(".".to_owned()), one(root.join("a")));
        assert_eq!(read("b//c".to_owned()), one(root.join("a/b/c")));
        assert_eq!(read("b/".to_owned()), one(root.join("a/b")));
        assert_eq!(
            read(format!("{}/a/b/../../x", root.display())),
            one(root.join("x"))
        );
        let up = "../".repeat(root.components().count() + 3);
        assert_eq!(
            read(format!("{up}etc/hosts")),
            one(std::fs::canonicalize("/etc").unwrap().join("hosts"))
        );
    }

    /// A final link that leads nowhere is refused: what a write through it
    /// replaces is the link, but what a read would open cannot be named.
    /// A working directory LISA reached through a link is LISA's own
    /// spelling: `..` leaves it textually, as `path.resolve` does.
    #[test]
    fn dangling_links_are_refused_and_the_working_directory_is_lisas() {
        let (_temp, root) = cwd();
        std::fs::create_dir_all(root.join("elsewhere/sub")).unwrap();
        std::os::unix::fs::symlink(root.join("missing"), root.join("dangling")).unwrap();
        assert_eq!(
            refused("write", &json!({"path": "dangling", "content": "x"}), &root),
            "invalid_tool_input"
        );
        // Below a regular file nothing can be told (lstat: ENOTDIR): refused,
        // not taken for a new file (#394 review).
        std::fs::write(root.join("file"), "x").unwrap();
        assert_eq!(
            refused("write", &json!({"path": "file/x", "content": "x"}), &root),
            "invalid_tool_input"
        );
        std::os::unix::fs::symlink(root.join("elsewhere/sub"), root.join("alias")).unwrap();
        let read = actions("read", &json!({"path": "../x"}), &root.join("alias")).unwrap();
        assert_eq!(
            json_of(&read),
            json!([{"kind": "read_file", "path": root.join("x")}])
        );
        // A command still runs where the kernel resolves its directory.
        let ran = actions("bash", &json!({"command": "ls"}), &root.join("alias")).unwrap();
        assert_eq!(json_of(&ran)[0]["cwd"], json!(root.join("elsewhere/sub")));
    }

    #[test]
    fn a_relative_program_runs_through_bash() {
        assert_eq!(simple_argv("./gradlew build"), None);
        assert_eq!(simple_argv("bin/rails test"), None);
        assert_eq!(
            simple_argv("/usr/bin/env true"),
            Some(vec!["/usr/bin/env".to_owned(), "true".to_owned()])
        );
        let (_temp, root) = cwd();
        let actions = actions("bash", &json!({"command": "./gradlew build"}), &root).unwrap();
        assert_eq!(json_of(&actions)[0]["program"], "/bin/bash");
        assert_eq!(
            json_of(&actions)[0]["args"],
            json!(["-lc", "./gradlew build"])
        );
    }

    /// Adversarial (#132 review): WHATWG parsing would fetch from `b`.
    #[test]
    fn urls_outside_rfc_3986_are_refused() {
        for url in [
            "https://b\\@a/",
            "https://a\t.example/",
            "https://a.example/\n",
            "https://exämple.com/",
        ] {
            assert!(network_url(url).is_err(), "{url:?}");
        }
        assert!(network_url("https://user@a.example:8443/p?q=1#f").is_ok());
    }

    /// Adversarial: an input that is not a list of `{path, action}` with an
    /// action LISA applies is refused, not weakened: a patch whose file the
    /// gate cannot name would go unjudged. The old text format
    /// (`*** Begin Patch`) is not LISA's input and is refused too.
    #[test]
    fn patches_lisa_would_not_apply_are_refused() {
        let (_temp, root) = cwd();
        for input in [
            json!({}),
            json!({"patches": []}),
            json!({"patches": "*** Begin Patch\n*** Delete File: x\n*** End Patch"}),
            json!({"patch": "*** Begin Patch\n*** Delete File: x\n*** End Patch"}),
            json!({"patches": [{"action": "delete"}]}),
            json!({"patches": [{"path": 7, "action": "delete"}]}),
            json!({"patches": [{"path": "", "action": "create"}]}),
            json!({"patches": [{"path": "~/x", "action": "create"}]}),
            json!({"patches": [{"path": "a.rs"}]}),
            json!({"patches": [{"path": "a.rs", "action": "move"}]}),
            json!({"patches": [{"path": "a.rs", "action": "create"}, "b.rs"]}),
        ] {
            assert_eq!(
                refused("apply_patch", &input, &root),
                "invalid_tool_input",
                "{input}"
            );
        }
    }

    /// #132 review: wrong or extra inputs are refused, not weakened.
    #[test]
    fn exec_inputs_are_checked_strictly() {
        let (_temp, root) = cwd();
        for input in [
            json!({"argv": ["ls"], "command": "ls"}),
            json!({}),
            json!({"argv": ["ls"], "shell": true}),
            json!({"argv": ["ls"], "timeout_seconds": 0}),
            json!({"argv": ["ls"], "timeout_seconds": 3601}),
            json!({"argv": ["ls"], "network": 5}),
            json!({"argv": ["ls"], "network": "full"}),
            json!({"argv": ["ls"], "env": ["A=1"]}),
            json!({"argv": ["ls"], "cwd": "~/x"}),
        ] {
            assert_eq!(
                refused("mcp__andromeda__andromeda_exec", &input, &root),
                "invalid_tool_input",
                "{input}"
            );
        }
        assert!(
            actions(
                "mcp__andromeda__andromeda_exec",
                &json!({"argv": ["ls"], "timeout_seconds": 3600, "wait_seconds": 5}),
                &root
            )
            .is_ok()
        );
    }

    #[test]
    fn other_inputs_are_checked_too() {
        let (_temp, root) = cwd();
        assert_eq!(
            refused("takoapi", &json!({"action": "call", "url": 7}), &root),
            "invalid_tool_input"
        );
        assert_eq!(
            refused("read", &json!({"path": "~/.ssh/id_ed25519"}), &root),
            "invalid_tool_input"
        );
        // Listing scheduled work is allowed in M1; adding is not.
        assert_eq!(
            json_of(&actions("scheduled_dispatch", &json!({"action": "list"}), &root).unwrap()),
            json!([{"kind": "reason"}])
        );
        assert_eq!(
            refused("scheduled_dispatch", &json!({"action": "add"}), &root),
            "deny_rule: lisa_unconfined_spawn"
        );
    }

    /// T09 §4.5.1's closed list; any other `mcp__andromeda__` name is an
    /// external call, not reasoning.
    #[test]
    fn only_the_known_andromeda_tools_are_reasoning() {
        let (_temp, root) = cwd();
        assert_eq!(
            json_of(&actions("mcp__andromeda__andromeda_usage", &json!({}), &root).unwrap()),
            json!([{"kind": "reason"}])
        );
        assert_eq!(
            json_of(&actions("mcp__andromeda__delete_everything", &json!({}), &root).unwrap()),
            json!([{"kind": "external_call", "service": "mcp.andromeda", "operation": "delete"}])
        );
    }

    /// A tool of the current generation runs the `Execute` its manifest
    /// describes (T09 §4.6), built by the function `andromeda mcp serve`
    /// uses, so `/v2/exec` gets what the hook authorized. A manifest that
    /// does not validate is refused, not passed on as some other server's
    /// call; a name the generation has no tool for stays an external call.
    #[test]
    fn a_generation_tool_runs_its_manifest() {
        let (_temp, cwd) = cwd();
        let (_volume, paths) = generation(REPO_DIGEST);
        let input = json!({"path": "/workspace/app"});
        let translated = andromeda_mcp("repo_digest", &input, &cwd, &paths).unwrap();
        let built = andromeda_harness::tool_call::call(&paths, "repo_digest", &input)
            .unwrap()
            .unwrap();
        assert_eq!(translated, vec![built.action]);
        assert_eq!(
            json_of(&translated)[0]["program"],
            json!(
                paths
                    .harness_view()
                    .join("tools/repo_digest/repo-digest")
                    .display()
                    .to_string()
            )
        );
        assert_eq!(
            json_of(&translated)[0]["args"],
            json!(["--json", r#"{"path":"/workspace/app"}"#])
        );
        assert_eq!(
            json_of(&andromeda_mcp("delete_everything", &json!({}), &cwd, &paths).unwrap()),
            json!([{"kind": "external_call", "service": "mcp.andromeda", "operation": "delete"}])
        );
        let (_broken, broken) = generation(&REPO_DIGEST.replace("[limits]", "[limitz]"));
        let (code, message) = andromeda_mcp("repo_digest", &input, &cwd, &broken).unwrap_err();
        assert_eq!(code, "invalid_tool_input");
        assert!(message.contains("repo_digest"), "{message}");
        // An input over 64 KiB is refused with a reason, never cut
        // (coordinator, 2026-12-13: Linux's 128 KiB per argument).
        let large = json!({"text": "x".repeat(andromeda_harness::tool_call::INPUT_BYTES)});
        let (code, message) = andromeda_mcp("repo_digest", &large, &cwd, &paths).unwrap_err();
        assert_eq!(code, "invalid_tool_input");
        assert!(message.contains("larger than 65536 bytes"), "{message}");
    }

    /// Every tool of the `andromeda` server reads as an ordinary `write` to
    /// Warden's name rule (#369 review): a name with a word Warden reserves
    /// (`andromeda_change_withdraw` had `withdraw`, a purchase word) would
    /// be handed to the person every time, and LISA could never use it.
    #[test]
    fn andromeda_tool_names_are_plain_writes_to_warden() {
        for tool in ANDROMEDA_QUERY_TOOLS.iter().chain(&["andromeda_exec"]) {
            assert_eq!(super::super::warden::category(tool), "write", "{tool}");
        }
    }

    /// `github` reads only for Warden's six read actions (#344 review): a
    /// read-sounding action outside them publishes, as Warden says.
    #[test]
    fn github_reads_are_wardens_read_actions() {
        let (_temp, cwd) = cwd();
        for (action, operation) in [
            ("issue_list", "read"),
            ("release_list", "read"),
            ("list_issues", "publish"),
            ("create_release", "publish"),
            ("", "publish"),
        ] {
            let translated = super::from_row(
                "github",
                row("github").unwrap(),
                &json!({"action": action}),
                &cwd,
            )
            .unwrap();
            assert_eq!(
                json_of(&translated),
                json!([{"kind": "external_call", "service": "github", "operation": operation}]),
                "{action:?}"
            );
        }
    }

    /// Every row has what its translation needs.
    #[test]
    fn rows_carry_their_parameters() {
        for (name, row) in TABLE.iter() {
            if row.translate == Kind::NetworkFixed {
                assert!(
                    row.host.as_deref().is_some_and(|host| !host.is_empty()),
                    "{name}: network_fixed needs a host"
                );
            }
            if row.translate == Kind::NetworkUrl || row.translate == Kind::ApplyPatch {
                assert!(row.field.is_some(), "{name}: needs a field");
            }
        }
    }

    /// An input of one field.
    fn one(field: &str, value: &str) -> Value {
        let mut map = serde_json::Map::new();
        map.insert(field.to_owned(), Value::from(value));
        Value::Object(map)
    }

    /// The actions of a call as they will be after L2: a spawning tool that
    /// M1 refuses before translating is translated all the same. Only that
    /// refusal is passed over: an input outside LISA's schema is still
    /// refused (#399 review).
    fn translated(tool: &str, input: &Value, cwd: &Path) -> Result<Vec<Action>, Refusal> {
        match actions(tool, input, cwd) {
            Err(e)
                if (e.0 == "deny_rule: lisa_unconfined_spawn"
                    && row(tool).is_some_and(|r| r.m1 == M1::Deny))
                    || (e.0 == "deny_rule: lisa_unproxied_fetch"
                        && row(tool).is_some_and(|r| r.m1 == M1::Unproxied)) =>
            {
                from_row(tool, row(tool).unwrap(), input, cwd)
            }
            other => other,
        }
    }

    /// Rows whose translation is known not to fit their Warden category
    /// yet, and why. Each must still fail, so closing a gap fails here
    /// until the row leaves this list. Empty since #369: `github` reads for
    /// Warden's six read actions.
    const KNOWN_GAPS: [(&str, &str); 0] = [];

    /// T02 §4.13 and this table agree (#344 review): every row names one of
    /// Warden's categories, and what the gate translates the tool into is
    /// an action that category admits. Each row is translated with an input
    /// of the row's own category (an `apply_patch` without a delete,
    /// `github`'s read action, `takoapi`'s `discover`); the categories that
    /// follow the input are the mapping file's cases.
    #[test]
    fn every_tool_translates_into_actions_its_warden_category_admits() {
        let (_temp, cwd) = cwd();
        for (name, row) in TABLE.iter() {
            let category = andromeda_policy::warden_mapping()
                .iter()
                .find(|m| m.warden == row.warden)
                .unwrap_or_else(|| panic!("{name}: {} is not a Warden category", row.warden));
            let field = row.field.as_deref().unwrap_or("path");
            let inputs = match row.translate {
                Kind::Bash => vec![json!({"command": "cargo test"})],
                Kind::ReadFile | Kind::WriteFile => vec![one(field, "a.txt")],
                Kind::Inspect | Kind::Reason | Kind::NetworkFixed | Kind::ExecuteProgram => {
                    vec![json!({})]
                }
                Kind::ApplyPatch => {
                    let mut input = serde_json::Map::new();
                    input.insert(
                        field.to_owned(),
                        json!([{"path": "a.txt", "action": "create", "content": "x"},
                               {"path": "b.txt", "action": "update", "content": "y"}]),
                    );
                    vec![Value::Object(input)]
                }
                Kind::NetworkUrl => vec![one(field, "https://example.org/x")],
                Kind::Takoapi => vec![json!({"action": "discover"})],
                Kind::Github => vec![json!({"action": "issue_list"})],
                Kind::Scheduled => vec![json!({"action": "list"}), json!({"action": "add"})],
                Kind::McpConfig => vec![json!({"action": "add"})],
            };
            let gap = KNOWN_GAPS.iter().find(|(tool, _)| tool == name);
            let mut fits = true;
            for input in inputs {
                let actions = translated(name, &input, &cwd)
                    .unwrap_or_else(|e| panic!("{name} {input}: {e:?}"));
                fits &= actions.iter().all(|action| category.admits(action));
                assert!(
                    fits || gap.is_some(),
                    "{name} {input}: {} is not all {} actions",
                    json_of(&actions),
                    row.warden
                );
            }
            assert!(
                !(fits && gap.is_some()),
                "{name} fits its category now: remove it from KNOWN_GAPS"
            );
        }
    }

    /// The paths of an action as the gate spells them on this host: the
    /// mapping file uses the Linux layout's, and macOS spells `/var` as
    /// `/private/var`.
    fn host_spelling(mut value: Value) -> Value {
        match &mut value {
            Value::Object(map) => {
                for (key, item) in map.iter_mut() {
                    *item = match (key.as_str(), item.take()) {
                        ("path" | "source" | "destination" | "cwd", Value::String(path)) => {
                            Value::String(
                                canon(Path::new(&path))
                                    .map_or(path, |p| p.to_string_lossy().into_owned()),
                            )
                        }
                        (_, other) => host_spelling(other),
                    };
                }
            }
            Value::Array(items) => {
                for item in items.iter_mut() {
                    *item = host_spelling(item.take());
                }
            }
            _ => {}
        }
        value
    }

    /// The cases of the shared mapping file (T02 §4.13,
    /// `tests/policy-mapping.toml`) are what the gate really emits (#344
    /// review): each case's tool and input translate into its `actions`.
    /// A `pending` case must still translate otherwise, so closing the gap
    /// fails here until the mark goes.
    #[test]
    fn the_gate_translates_every_mapping_case() {
        let file =
            andromeda_policy::mapping::load(include_str!("../../../../tests/policy-mapping.toml"))
                .unwrap();
        let mut failures = Vec::new();
        for case in &file.case {
            let want = host_spelling(serde_json::to_value(&case.actions).unwrap());
            let got = translated(&case.tool, &case.input, &case.context.cwd).map(|a| json_of(&a));
            match (&case.pending, got) {
                (_, Err(e)) => failures.push(format!("{}: refused {e:?}", case.id)),
                (None, Ok(got)) if got != want => {
                    failures.push(format!(
                        "{}: the gate gives {got}, the file {want}",
                        case.id
                    ));
                }
                (Some(why), Ok(got)) if got == want => failures.push(format!(
                    "{}: the gate gives the file's actions now; remove pending ({why})",
                    case.id
                )),
                _ => {}
            }
        }
        assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    }
}
