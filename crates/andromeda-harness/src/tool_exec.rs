//! The command tools a generation exposes to the harness (T08 §4.3
//! `tool_by_program`, T02 §4.5, T02-15): read from that generation, the
//! factory layer with its Andromeda-domain overlay, never from a call.
//!
//! - [`tool_by_program`]: the facts of the tool whose entry is `program`,
//!   for T06's egress snapshot of an `allowlist` execution. One manifest is
//!   read per call, the one the `<name>` path segment names; `program` is
//!   compared lexically (absolute, no `..`, no link followed) and byte for
//!   byte with `$ANDROMEDA_HOME/harness/tools/<name>/<argv[0]>`.
//! - [`exposed_command_tools`]: every such tool of the generation, for the
//!   envelope's tool grants (T02 §4.5).
//! - [`exposed_program`]: the program path of one manifest, the one both
//!   of those use; the daemon shows it in a tool change's approval details
//!   (`tool_program_exposed`), so what a person approves is byte for byte
//!   the path the grant names.
//!
//! A tool counts when its manifest says `expose_to_harness = true` and
//! `entry.type = "command"`. A manifest that cannot be read or does not
//! parse is an error: the callers fail closed.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};

use andromeda_core::{GenerationId, HostPattern};

use crate::apply::ApplyError;
use crate::manifest::tool::{EntryType, ToolLimits, ToolManifest};
use crate::store::{Domain, EntryOp, GenerationStore, Manifest, StoreError};
use crate::view::Layout;

/// What a caller needs of one exposed command tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolExecFacts {
    pub name: String,
    /// `$ANDROMEDA_HOME/harness/tools/<name>/<argv[0]>`, lexically
    /// normalized.
    pub program: PathBuf,
    /// The manifest's `requires.network`, as written (validated), sorted
    /// and deduplicated. Not capped: callers intersect it with the
    /// posture's `exec_max_network` and Ring 0's `deny_host`.
    pub network: Vec<HostPattern>,
    pub profile: Option<String>,
    pub limits: ToolLimits,
    /// The manifest's `requires.secrets` is not empty.
    pub requires_secrets: bool,
}

fn corrupt(what: String, message: &impl ToString) -> ApplyError {
    ApplyError::Store(StoreError::Corrupt {
        what,
        message: message.to_string(),
    })
}

/// `path` with `.` and repeated separators dropped; `None` when it is not
/// absolute or has a `..`. Nothing on disk is looked at.
fn lexical(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return None;
    }
    Some(path.components().collect())
}

/// The text of `tools/<name>/tool.toml` in `generation`: an overlay put
/// wins (manifest entries are sorted, so it comes after any whiteout above
/// it), a whiteout of it or of a directory above it removes it, otherwise
/// the factory layer's file.
fn manifest_text(
    store: &GenerationStore,
    layout: &Layout,
    manifest: &Manifest,
    name: &str,
) -> Result<Option<String>, ApplyError> {
    let path = format!("tools/{name}/tool.toml");
    let overlay = |p: &str| {
        manifest
            .entries
            .iter()
            .find(|e| e.domain == Domain::Andromeda && e.path == p)
    };
    match overlay(&path).map(|e| &e.op) {
        Some(EntryOp::Put { sha256, .. }) => {
            let bytes = store.objects().get(sha256)?;
            return String::from_utf8(bytes)
                .map(Some)
                .map_err(|e| corrupt(path, &e));
        }
        Some(EntryOp::Whiteout) => return Ok(None),
        None => {}
    }
    let removed = ["tools".to_owned(), format!("tools/{name}")]
        .iter()
        .any(|p| matches!(overlay(p).map(|e| &e.op), Some(EntryOp::Whiteout)));
    if removed {
        return Ok(None);
    }
    let file = layout.factory_harness.join(&path);
    match std::fs::read_to_string(&file) {
        Ok(text) => Ok(Some(text)),
        // No such tool; `NotADirectory`: `tools/<name>` is a stray file.
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(source) => Err(ApplyError::Io { path: file, source }),
    }
}

/// `$ANDROMEDA_HOME/harness/tools/<name>/<argv[0]>`, lexically
/// normalized, when `tool` (the manifest of directory `name`) is an exposed
/// command tool; `None` otherwise (not exposed, an MCP tool, no `argv[0]`,
/// a path with `..`).
#[must_use]
pub fn exposed_program(layout: &Layout, name: &str, tool: &ToolManifest) -> Option<PathBuf> {
    if !tool.expose_to_harness || tool.entry.kind != EntryType::Command {
        return None;
    }
    let argv0 = tool.entry.argv.first()?;
    lexical(&layout.link.join("tools").join(name).join(argv0))
}

/// The facts of tool `name` from its manifest text, when it is an exposed
/// command tool.
fn facts(layout: &Layout, name: &str, text: &str) -> Result<Option<ToolExecFacts>, ApplyError> {
    let tool = ToolManifest::parse(name, text).map_err(|e| corrupt(format!("tools/{name}"), &e))?;
    let Some(program) = exposed_program(layout, name, &tool) else {
        return Ok(None);
    };
    let written: BTreeSet<&str> = tool.requires.network.iter().map(String::as_str).collect();
    let network = written
        .into_iter()
        .map(|h| {
            if h.starts_with('.') {
                HostPattern::suffix(h)
            } else {
                HostPattern::exact(h)
            }
            .map_err(|e| corrupt(format!("tools/{name}"), &e))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(ToolExecFacts {
        name: name.to_owned(),
        program,
        network,
        profile: tool.requires.profile.clone(),
        limits: tool.limits.clone(),
        requires_secrets: !tool.requires.secrets.is_empty(),
    }))
}

/// The exposed command tool whose entry is `program` in `generation`, or
/// `None` (not absolute, a `..`, outside `harness/tools/`, no such tool,
/// not exposed, not a command, another `argv[0]`). One manifest is read,
/// the one the `<name>` segment names.
///
/// # Errors
/// The generation's manifest, or the tool's, cannot be read or parsed.
pub fn tool_by_program(
    store: &GenerationStore,
    layout: &Layout,
    generation: GenerationId,
    program: &Path,
) -> Result<Option<ToolExecFacts>, ApplyError> {
    let Some(program) = lexical(program) else {
        return Ok(None);
    };
    let Some(tools) = lexical(&layout.link.join("tools")) else {
        return Ok(None);
    };
    let Some(Component::Normal(name)) = program
        .strip_prefix(&tools)
        .ok()
        .and_then(|rest| rest.components().next())
    else {
        return Ok(None);
    };
    let Some(name) = name.to_str() else {
        return Ok(None);
    };
    let manifest = store.manifest(generation)?;
    let Some(text) = manifest_text(store, layout, &manifest, name)? else {
        return Ok(None);
    };
    Ok(facts(layout, name, &text)?
        .filter(|f| OsStr::as_bytes(f.program.as_os_str()) == OsStr::as_bytes(program.as_os_str())))
}

/// Every exposed command tool of `generation`, by name.
///
/// # Errors
/// The generation's manifest, the factory layer, or a tool's manifest
/// cannot be read or parsed.
pub fn exposed_command_tools(
    store: &GenerationStore,
    layout: &Layout,
    generation: GenerationId,
) -> Result<Vec<ToolExecFacts>, ApplyError> {
    let manifest = store.manifest(generation)?;
    let mut names = BTreeSet::new();
    let factory = layout.factory_harness.join("tools");
    match std::fs::read_dir(&factory) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|source| ApplyError::Io {
                    path: factory.clone(),
                    source,
                })?;
                // A tool is a directory; a stray file (`README`,
                // `.DS_Store`) is not one (#386 review).
                let is_dir = entry
                    .file_type()
                    .map_err(|source| ApplyError::Io {
                        path: entry.path(),
                        source,
                    })?
                    .is_dir();
                if is_dir && let Some(name) = entry.file_name().to_str() {
                    names.insert(name.to_owned());
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ApplyError::Io {
                path: factory,
                source,
            });
        }
    }
    for entry in manifest
        .entries
        .iter()
        .filter(|e| e.domain == Domain::Andromeda)
    {
        if let Some(name) = entry
            .path
            .strip_prefix("tools/")
            .and_then(|rest| rest.strip_suffix("/tool.toml"))
            .filter(|n| !n.contains('/'))
        {
            names.insert(name.to_owned());
        }
    }
    let mut out = Vec::new();
    for name in names {
        if let Some(text) = manifest_text(store, layout, &manifest, &name)?
            && let Some(f) = facts(layout, &name, &text)?
        {
            out.push(f);
        }
    }
    Ok(out)
}
