//! Tool call → T01 actions (T11 §4.6), driven by
//! `integrations/lisa/tool-map.toml`.
//!
//! Paths in tool inputs are resolved against the hook's canonical working
//! directory and made canonical themselves (symbolic links resolved, the
//! workspace aliases folded), so the policy sees the path a write would
//! really reach. Anything the gate cannot describe precisely is refused
//! locally rather than guessed.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use andromeda_core::paths::{InstallLayout, Paths, install_layout};
use andromeda_core::{Action, EnvPolicy, ExecLimits, NetworkNeed};
use serde::Deserialize;
use serde_json::Value;

use super::hook::canon;

/// The table, compiled in.
const TOOL_MAP: &str = include_str!("../../../../integrations/lisa/tool-map.toml");

/// Output kept in a response; the rest is written to disk (T11 §4.6 `bash`).
const OUTPUT_BYTES: u64 = 1_048_576;
/// `bash` without a `timeout`: 60 s, plus 5 s for the executor (T11 §4.6).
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

/// The actions of one call, or `(reason code, message)` for a call the gate
/// refuses locally.
pub(crate) fn actions(tool: &str, input: &Value, cwd: &Path) -> Result<Vec<Action>, Refusal> {
    if tool.parse::<andromeda_core::ItemName>().is_err() {
        return Err(refuse(
            "invalid_tool_name",
            format!("the tool name {tool:?} cannot be described to the policy engine"),
        ));
    }
    let actions = if let Some(rest) = tool.strip_prefix("mcp__andromeda__") {
        andromeda_mcp(rest, input, cwd)?
    } else if let Some(rest) = tool.strip_prefix("mcp__") {
        other_mcp(rest)?
    } else if let Some(row) = row(tool) {
        if row.m1 == M1::Deny {
            return Err(refuse(
                "deny_rule: lisa_unconfined_spawn",
                format!(
                    "{tool} runs programs as the lisa account outside the Andromeda executor; it \
                     stays disabled until LISA can hand execution to the host (upstream L2)"
                ),
            ));
        }
        from_row(tool, row, input, cwd)?
    } else {
        vec![Action::ExternalCall {
            service: "lisa".to_owned(),
            operation: tool.to_owned(),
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
    Ok(match row.translate {
        Kind::Bash => {
            let command = string(input, "command")?;
            let wall = input
                .get("timeout")
                .or_else(|| input.get("timeout_ms"))
                .and_then(Value::as_u64)
                .map_or(DEFAULT_BASH_WALL_SECONDS, |ms| {
                    u32::try_from(ms.div_ceil(1000).saturating_add(5)).unwrap_or(u32::MAX)
                });
            vec![execute(
                command,
                cwd,
                EnvPolicy::Minimal,
                NetworkNeed::Allowlist,
                wall,
            )]
        }
        Kind::ReadFile => vec![Action::ReadFile {
            path: path(input, field, cwd)?,
        }],
        Kind::Inspect => vec![Action::Inspect {
            path: optional_path(input, field, cwd)?,
        }],
        Kind::WriteFile => vec![Action::WriteFile {
            path: path(input, field, cwd)?,
        }],
        Kind::ApplyPatch => apply_patch(string(input, field)?, cwd)?,
        Kind::NetworkUrl => vec![network_url(string(input, field)?)?],
        Kind::NetworkFixed => vec![Action::NetworkRequest {
            host: row.host.clone().unwrap_or_default(),
            port: row.port,
        }],
        Kind::Takoapi => {
            if input.get("action").and_then(Value::as_str) == Some("discover") {
                vec![Action::NetworkRequest {
                    host: "takoapi.com".to_owned(),
                    port: Some(443),
                }]
            } else {
                vec![network_url(
                    string(input, "url").unwrap_or("https://takoapi.com"),
                )?]
            }
        }
        Kind::Reason => vec![Action::Reason],
        Kind::Github => {
            let action = input.get("action").and_then(Value::as_str).unwrap_or("");
            vec![Action::ExternalCall {
                service: "github".to_owned(),
                operation: if read_like(action) { "read" } else { "publish" }.to_owned(),
            }]
        }
        Kind::ExecuteProgram => vec![execute_program(row, tool, cwd)],
        Kind::Scheduled => {
            if input.get("action").and_then(Value::as_str) == Some("list") {
                vec![Action::Reason]
            } else {
                vec![execute_program(row, tool, cwd)]
            }
        }
        Kind::McpConfig => {
            let path = lisa_home().join("mcp.json");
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

/// Tools of the `andromeda` MCP server (T09 §4.5.1): `andromeda_exec` runs
/// a command, every other one is a query or goes through the change
/// pipeline, where the real decision is made.
fn andromeda_mcp(tool: &str, input: &Value, cwd: &Path) -> Result<Vec<Action>, Refusal> {
    if tool != "andromeda_exec" {
        return Ok(vec![Action::Reason]);
    }
    let cwd = match input.get("cwd").and_then(Value::as_str) {
        Some(dir) => {
            canon(&cwd.join(dir)).map_err(|reason| refuse("invalid_tool_input", reason))?
        }
        None => layout_paths().workspace(),
    };
    let wall = input
        .get("timeout_seconds")
        .and_then(Value::as_u64)
        .map_or(DEFAULT_EXEC_WALL_SECONDS, |seconds| {
            u32::try_from(seconds).unwrap_or(u32::MAX)
        });
    let network = match input.get("network").and_then(Value::as_str) {
        None | Some("allowlist") => NetworkNeed::Allowlist,
        Some("none") => NetworkNeed::None,
        Some(other) => {
            return Err(refuse(
                "invalid_tool_input",
                format!("network {other:?} is not offered"),
            ));
        }
    };
    let env = match input.get("env").and_then(Value::as_object) {
        Some(vars) if !vars.is_empty() => EnvPolicy::Explicit {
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
        _ => EnvPolicy::Minimal,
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

/// Third-party MCP tools: `mcp__<server>__<tool>` becomes
/// `ExternalCall{service: "mcp.<server>", operation: <category>}`. The
/// category follows the tool name, like Warden's name-based inference
/// (`classify.ts`; the exact word list is to be verified, T11-14).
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
        operation: if read_like(tool) { "read" } else { "write" }.to_owned(),
    }])
}

fn read_like(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "get", "list", "read", "search", "fetch", "query", "describe", "show", "find", "view",
        "status",
    ]
    .iter()
    .any(|verb| {
        name == *verb
            || name.starts_with(&format!("{verb}_"))
            || name.starts_with(verb) && name[verb.len()..].starts_with(char::is_uppercase)
    })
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
    if assignment {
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

fn path(input: &Value, field: &str, cwd: &Path) -> Result<PathBuf, Refusal> {
    resolve(string(input, field)?, cwd)
}

fn optional_path(input: &Value, field: &str, cwd: &Path) -> Result<PathBuf, Refusal> {
    match input.get(field) {
        None | Some(Value::Null) => Ok(cwd.to_path_buf()),
        Some(_) => path(input, field, cwd),
    }
}

fn resolve(text: &str, cwd: &Path) -> Result<PathBuf, Refusal> {
    if text.is_empty() || text.contains('\0') {
        return Err(refuse(
            "invalid_tool_input",
            "an empty path or one with NUL",
        ));
    }
    let raw = Path::new(text);
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        cwd.join(raw)
    };
    canon(&lexical(&joined)).map_err(|reason| refuse("invalid_tool_input", reason))
}

/// Removes `.` and folds `..` lexically before resolving links, so a path
/// through a component that does not exist yet still resolves.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// `*** Add File: <path>`, `*** Update File: <path>`, `*** Delete File:`
/// and `*** Move to:` headers of the `apply_patch` format (the exact format
/// LISA accepts is to be verified against LISA's tool, T11-14).
fn apply_patch(patch: &str, cwd: &Path) -> Result<Vec<Action>, Refusal> {
    let mut actions = Vec::new();
    for line in patch.lines() {
        let line = line.trim_end();
        let (delete, target) = if let Some(rest) = line.strip_prefix("*** Delete File: ") {
            (true, rest)
        } else if let Some(rest) = line
            .strip_prefix("*** Add File: ")
            .or_else(|| line.strip_prefix("*** Update File: "))
            .or_else(|| line.strip_prefix("*** Move to: "))
        {
            (false, rest)
        } else {
            continue;
        };
        let resolved = resolve(target.trim(), cwd)?;
        actions.push(if delete {
            Action::DeleteFile { path: resolved }
        } else {
            Action::WriteFile { path: resolved }
        });
    }
    if actions.is_empty() {
        return Err(refuse(
            "invalid_tool_input",
            "the patch names no file (*** Add/Update/Delete File: <path>)",
        ));
    }
    Ok(actions)
}

/// `NetworkRequest{host, port}` from `scheme://host[:port]/…`.
fn network_url(url: &str) -> Result<Action, Refusal> {
    let invalid = || {
        refuse(
            "invalid_tool_input",
            format!("{url:?} is not an http(s) URL"),
        )
    };
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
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
    let port = port
        .map(|text| text.parse::<u16>().map_err(|_| invalid()))
        .transpose()?;
    Ok(Action::NetworkRequest {
        host: host.trim_end_matches('.').to_ascii_lowercase(),
        port,
    })
}

fn layout_paths() -> Paths {
    let layout = install_layout().unwrap_or(InstallLayout::LinuxFhs);
    Paths::for_layout(&layout).expect("the Linux and FreeBSD layouts need no configuration")
}

fn lisa_home() -> PathBuf {
    std::env::var_os("LISA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| layout_paths().lisa_home())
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
            assert!(
                [
                    "read", "write", "delete", "exec", "self", "draft", "network", "publish"
                ]
                .contains(&row.warden.as_str()),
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
            &json!({"command": "make && make test", "timeout": 120_500}),
            &cwd,
        )
        .unwrap();
        let shell = json_of(&shell);
        assert_eq!(shell[0]["program"], "/bin/bash");
        assert_eq!(shell[0]["args"], json!(["-lc", "make && make test"]));
        assert_eq!(shell[0]["limits"]["wall_seconds"], 126);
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

    #[test]
    fn apply_patch_lists_every_file() {
        let (_temp, cwd) = cwd();
        let patch = "*** Begin Patch\n*** Add File: a.txt\n+x\n*** Update File: src/b.rs\n@@\n*** Delete File: old.txt\n*** End Patch\n";
        let result = json_of(&actions("apply_patch", &json!({"patch": patch}), &cwd).unwrap());
        assert_eq!(
            result,
            json!([{"kind": "write_file", "path": cwd.join("a.txt")},
                   {"kind": "write_file", "path": cwd.join("src/b.rs")},
                   {"kind": "delete_file", "path": cwd.join("old.txt")}])
        );
        assert!(actions("apply_patch", &json!({"patch": "no headers"}), &cwd).is_err());
    }

    #[test]
    fn network_tools_name_host_and_port() {
        let (_temp, cwd) = cwd();
        for (url, host, port) in [
            ("https://Example.COM/post/1", "example.com", None),
            ("http://example.com:8080/x?y=1", "example.com", Some(8080)),
            ("https://user:pw@api.example.com/", "api.example.com", None),
            ("https://[2001:db8::1]:8443/", "2001:db8::1", Some(8443)),
        ] {
            let result = json_of(&actions("web_fetch", &json!({"url": url}), &cwd).unwrap());
            assert_eq!(
                result,
                json!([{"kind": "network_request", "host": host, "port": port}]),
                "{url}"
            );
        }
        for url in ["ftp://x", "https://", "https://host:99999/", "not a url"] {
            assert!(
                actions("web_fetch", &json!({"url": url}), &cwd).is_err(),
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

        assert_eq!(
            json_of(&actions("mcp__files__read_file", &json!({}), &cwd).unwrap()),
            json!([{"kind": "external_call", "service": "mcp.files", "operation": "read"}])
        );
        assert_eq!(
            json_of(&actions("mcp__slack__post_message", &json!({}), &cwd).unwrap()),
            json!([{"kind": "external_call", "service": "mcp.slack", "operation": "write"}])
        );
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
            json!([{"kind": "external_call", "service": "lisa", "operation": "brand_new_tool"}])
        );
        let mcp_list = json_of(&actions("mcp", &json!({"action": "list"}), &cwd).unwrap());
        assert_eq!(mcp_list[0]["kind"], "inspect");
        assert!(mcp_list[0]["path"].as_str().unwrap().ends_with("mcp.json"));
        assert_eq!(
            json_of(&actions("mcp", &json!({"action": "add"}), &cwd).unwrap())[0]["kind"],
            "write_file"
        );
    }
}
