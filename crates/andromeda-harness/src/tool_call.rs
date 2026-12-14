//! The generation's command tools as LISA calls them through the
//! `andromeda` MCP server (T09 §4.6, T09-7).
//!
//! Both sides read the tools through the `harness` link, the view of the
//! current generation: `andromeda mcp serve` lists them ([`listed`]) and
//! sends the call's action to `/v2/exec`; the gate builds the same action
//! ([`call`]) and asks the policy about it. One function builds it, so what
//! `/v2/exec` gets is byte for byte what the hook authorized.
//!
//! - **Which tools**: `expose_to_harness = true` and `entry.type =
//!   "command"`, with a manifest that validates (T08 §4.3). Its name never
//!   has the `andromeda_` prefix of T09's own tools. Left out of the
//!   listing, each with a line: a name longer than [`NAME_CHARS`] (the gate
//!   could not name the call), and a tool whose manifest needs secrets,
//!   which v0.2.0 does not give a tool (#392 review; [`call`] refuses it).
//! - **The program** is `$ANDROMEDA_HOME/harness/tools/<name>/<argv[0]>`,
//!   lexically normalized and not resolved: exactly the path T02-15's tool
//!   grant names (T02 §4.5).
//! - **The input** is the call's arguments as canonical JSON, passed as the
//!   last argument, after `entry.argv[1..]`. `/v2/exec` takes no input in
//!   v0.2 (T06 §4.12.6, `stdin: "none"`), and as an argument the input is
//!   part of the action the policy decides and an approval shows.
//! - **The rest** is the tool's manifest: `cwd` the workspace, the minimal
//!   environment, the write roots `requires.files` grants, an allowlist only
//!   when `requires.network` names hosts, the `[limits]`.

use std::path::{Component, Path, PathBuf};

use andromeda_core::encoding::canonical_json;
use andromeda_core::paths::Paths;
use andromeda_core::{Action, EnvPolicy, ExecLimits, ItemName, NetworkNeed, TaintKind};
use serde_json::Value;

use crate::manifest::tool::{Access, EntryType, RESERVED_PREFIX, ToolManifest, WORKSPACE_VAR};

/// What every listed description starts with (T09 §4.6).
pub const DESCRIPTION_PREFIX: &str = "[harness tool] ";
/// Longest listed description, in characters, prefix included.
pub const DESCRIPTION_CHARS: usize = 1000;
/// Largest input schema file.
pub const SCHEMA_BYTES: usize = 64 * 1024;
/// Largest input, as canonical JSON: well inside the action's 128 KiB of
/// arguments.
pub const INPUT_BYTES: usize = 64 * 1024;
/// Longest tool name: the gate names the call `mcp__andromeda__<name>`, an
/// `ItemName` of at most 64 characters.
pub const NAME_CHARS: usize = 64 - "mcp__andromeda__".len();

/// Why a tool that needs secrets is neither listed nor called.
const NEEDS_SECRETS: &str = "needs secrets, which v0.2.0 does not give a harness tool";

/// A tool for `tools/list`.
#[derive(Debug, Clone, PartialEq)]
pub struct Listed {
    pub name: String,
    /// [`DESCRIPTION_PREFIX`] and the manifest's description.
    pub description: String,
    /// The manifest's `input.schema` file, or an empty object schema.
    pub input_schema: Value,
}

/// A call of a tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// The `Execute` the gate authorizes and `/v2/exec` runs.
    pub action: Action,
    /// The manifest's `taint_output`: the taint an allowed call records.
    pub taint: Option<TaintKind>,
}

fn tools_dir(paths: &Paths) -> PathBuf {
    paths.harness_view().join("tools")
}

/// The manifest of exposed command tool `name`, or `None` when there is no
/// such tool (another name, not exposed, not a command).
fn manifest(paths: &Paths, name: &str) -> Result<Option<ToolManifest>, String> {
    if name.parse::<ItemName>().is_err() || name.starts_with(RESERVED_PREFIX) {
        return Ok(None);
    }
    let file = tools_dir(paths).join(name).join("tool.toml");
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("tools/{name}/tool.toml: {e}")),
    };
    let tool = ToolManifest::parse(name, &text).map_err(|e| e.to_string())?;
    Ok((tool.expose_to_harness && tool.entry.kind == EntryType::Command).then_some(tool))
}

/// `dir` joined with the manifest's `relative` path, `.` dropped; `None`
/// for an absolute path or one with `..` (the manifest's validation
/// refuses both already).
fn inside(dir: &Path, relative: &str) -> Option<PathBuf> {
    let relative = Path::new(relative);
    let mut out = dir.to_path_buf();
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

/// Whether `value` has a `$ref` key anywhere.
fn has_ref(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.contains_key("$ref") || map.values().any(has_ref),
        Value::Array(items) => items.iter().any(has_ref),
        _ => false,
    }
}

/// The tool's input schema (T09 §4.6): an object schema of at most
/// [`SCHEMA_BYTES`] without `$ref`; none declared is the empty one.
fn input_schema(dir: &Path, tool: &ToolManifest) -> Result<Value, String> {
    let Some(input) = &tool.input else {
        return Ok(serde_json::json!({"type": "object"}));
    };
    let file = inside(dir, &input.schema)
        .ok_or_else(|| format!("input.schema {:?} is not inside the tool", input.schema))?;
    let bytes = std::fs::read(&file).map_err(|e| format!("{}: {e}", input.schema))?;
    if bytes.len() > SCHEMA_BYTES {
        return Err(format!(
            "{} is larger than {SCHEMA_BYTES} bytes",
            input.schema
        ));
    }
    let schema: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", input.schema))?;
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return Err(format!("{} is not a schema of type object", input.schema));
    }
    if has_ref(&schema) {
        return Err(format!("{} uses $ref", input.schema));
    }
    Ok(schema)
}

/// Every exposed command tool of the current generation, by name, and a
/// line for each entry skipped (a manifest or schema that does not pass, a
/// name too long, a tool that needs secrets), for stderr (T09 §4.6). A
/// generation without `tools/` lists nothing, quietly; a `harness` link
/// that is missing or leads nowhere lists nothing with a line, rather than
/// reading as "no tools" (ADR 0007).
#[must_use]
pub fn listed(paths: &Paths) -> (Vec<Listed>, Vec<String>) {
    let link = paths.harness_view();
    if let Err(e) = std::fs::metadata(&link) {
        return (
            Vec::new(),
            vec![format!(
                "{}: no generation behind the harness link ({e}); no harness tool is offered",
                link.display()
            )],
        );
    }
    let dir = tools_dir(paths);
    let mut names: Vec<String> = match std::fs::read_dir(&dir) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return (Vec::new(), vec![format!("{}: {e}", dir.display())]),
    };
    names.sort();
    let mut tools = Vec::new();
    let mut skipped = Vec::new();
    for name in names {
        let tool = match manifest(paths, &name) {
            Ok(Some(tool)) => tool,
            Ok(None) => continue,
            Err(reason) => {
                skipped.push(format!("tools/{name}: {reason}"));
                continue;
            }
        };
        if name.chars().count() > NAME_CHARS {
            skipped.push(format!(
                "tools/{name}: the name is longer than {NAME_CHARS} characters, so the gate \
                 cannot name its call mcp__andromeda__<name>"
            ));
            continue;
        }
        if !tool.requires.secrets.is_empty() {
            skipped.push(format!("tools/{name}: {NEEDS_SECRETS}"));
            continue;
        }
        match input_schema(&dir.join(&name), &tool) {
            Ok(input_schema) => tools.push(Listed {
                description: format!("{DESCRIPTION_PREFIX}{}", tool.description)
                    .chars()
                    .take(DESCRIPTION_CHARS)
                    .collect(),
                name,
                input_schema,
            }),
            Err(reason) => skipped.push(format!("tools/{name}: {reason}")),
        }
    }
    (tools, skipped)
}

/// The call of exposed command tool `name` with `arguments`, or `None` when
/// the current generation has no such tool.
///
/// # Errors
/// The tool's manifest cannot be read or does not validate, the tool needs
/// secrets, or the input is not an object or is larger than
/// [`INPUT_BYTES`].
pub fn call(paths: &Paths, name: &str, arguments: &Value) -> Result<Option<Call>, String> {
    let Some(tool) = manifest(paths, name)? else {
        return Ok(None);
    };
    if !tool.requires.secrets.is_empty() {
        return Err(format!("tools/{name} {NEEDS_SECRETS}"));
    }
    if !arguments.is_object() {
        return Err("the input must be an object".to_owned());
    }
    let input = canonical_json::to_string(arguments);
    if input.len() > INPUT_BYTES {
        return Err(format!(
            "the input is larger than {INPUT_BYTES} bytes as JSON"
        ));
    }
    let (program, args) = tool
        .entry
        .argv
        .split_first()
        .ok_or_else(|| format!("tools/{name}: entry.argv names no program"))?;
    let program = inside(&tools_dir(paths).join(name), program)
        .ok_or_else(|| format!("tools/{name}: the program is not inside the tool"))?;
    let workspace = paths.workspace();
    let workspace_text = workspace.display().to_string();
    let write_roots = tool
        .requires
        .files
        .iter()
        .filter(|need| matches!(need.access, Access::Write | Access::ReadWrite))
        .map(|need| PathBuf::from(need.root.replace(WORKSPACE_VAR, &workspace_text)))
        .collect();
    let network = if tool.requires.network.is_empty() {
        NetworkNeed::None
    } else {
        NetworkNeed::Allowlist
    };
    let mut args = args.to_vec();
    args.push(input);
    Ok(Some(Call {
        action: Action::Execute {
            program: program.display().to_string(),
            args,
            cwd: workspace,
            env: EnvPolicy::Minimal,
            network,
            write_roots,
            limits: ExecLimits {
                wall_seconds: tool.limits.wall_seconds,
                cpu_seconds: None,
                memory_bytes: Some(tool.limits.memory_bytes),
                max_processes: None,
                output_bytes: tool.limits.output_bytes,
            },
        },
        taint: tool.taint_output,
    }))
}
