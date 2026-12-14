//! The command tools a generation exposes to the harness (T08 §4.3
//! `tool_by_program`, T02 §4.5, T02-15): read from that generation's own
//! sealed view (the factory layer with its Andromeda-domain overlay, as
//! `materialize` made it), never from a call.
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
//!
//! The `harness` link may name another generation by the time the program
//! runs, and the installed factory layer may be replaced under a running
//! daemon. So the manifest is read from the generation's own sealed view
//! (`harness.d/<view>/tools/<name>/tool.toml`, `view_of`), and the facts
//! carry `sealed_program`, the program in that same view: whoever runs the
//! tool under these facts runs that file, never the link path (#386 review,
//! Track B). Facts and file come from one place. A generation with no view
//! kept (neither linked nor the previous one, T08 §4.4) is an error for one
//! of its tools: it cannot be run as itself.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};

use andromeda_core::{GenerationId, HostPattern};

use crate::apply::ApplyError;
use crate::manifest::tool::{EntryType, ToolLimits, ToolManifest};
use crate::store::{Domain, EntryOp, GenerationStore, Manifest, StoreError};
use crate::view::{Layout, ViewError, view_of};

/// What a caller needs of one exposed command tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolExecFacts {
    pub name: String,
    /// `$ANDROMEDA_HOME/harness/tools/<name>/<argv[0]>`, lexically
    /// normalized: the path the envelope grant and the gate match on.
    pub program: PathBuf,
    /// The same file in this generation's sealed view,
    /// `$ANDROMEDA_HOME/harness.d/<view>/tools/<name>/<argv[0]>`: what to
    /// run under these facts, whatever the link names by then.
    pub sealed_program: PathBuf,
    /// The manifest's `entry.argv` as written (`argv[0]` first, relative to
    /// the tool directory).
    pub argv: Vec<String>,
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

/// The view directory of `generation` (see [`view_of`]), or an error when
/// none is kept.
fn view_dir(layout: &Layout, generation: GenerationId) -> Result<PathBuf, ApplyError> {
    let name = view_of(layout, generation)?.ok_or_else(|| no_view(generation))?;
    Ok(layout.views.join(name))
}

fn no_view(generation: GenerationId) -> ApplyError {
    ApplyError::View(ViewError::Invalid(format!(
        "generation {generation} has no materialized view: its tools cannot be run as its own"
    )))
}

/// Tool `name`'s manifest from its text.
fn parsed(name: &str, text: &str) -> Result<ToolManifest, ApplyError> {
    ToolManifest::parse(name, text).map_err(|e| corrupt(format!("tools/{name}"), &e))
}

/// The facts of tool `name` (its parsed manifest `tool`), when it is an
/// exposed command tool; `view` is its generation's view directory.
fn facts(
    layout: &Layout,
    view: &Path,
    name: &str,
    tool: &ToolManifest,
) -> Result<Option<ToolExecFacts>, ApplyError> {
    let Some(program) = exposed_program(layout, name, tool) else {
        return Ok(None);
    };
    let Some(sealed_program) = tool
        .entry
        .argv
        .first()
        .and_then(|argv0| lexical(&view.join("tools").join(name).join(argv0)))
    else {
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
        sealed_program,
        argv: tool.entry.argv.clone(),
        network,
        profile: tool.requires.profile.clone(),
        limits: tool.limits.clone(),
        requires_secrets: !tool.requires.secrets.is_empty(),
    }))
}

/// The text of `tools/<name>/tool.toml` in the sealed view `view`, or
/// `None` when the view has no such file (`NotADirectory`: `tools/<name>`
/// is a stray file). A link there is an error: `materialize` writes none.
fn view_manifest(view: &Path, name: &str) -> Result<Option<String>, ApplyError> {
    let file = view.join("tools").join(name).join("tool.toml");
    let io = |source| ApplyError::Io {
        path: file.clone(),
        source,
    };
    match std::fs::symlink_metadata(&file) {
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(io(e)),
        Ok(meta) if !meta.is_file() => {
            return Err(corrupt(
                file.display().to_string(),
                &"not a file in the sealed view",
            ));
        }
        Ok(_) => {}
    }
    std::fs::read_to_string(&file).map(Some).map_err(io)
}

fn same_path(a: &Path, b: &Path) -> bool {
    OsStr::as_bytes(a.as_os_str()) == OsStr::as_bytes(b.as_os_str())
}

/// The exposed command tool whose entry is `program` in `generation`, or
/// `None` (not absolute, a `..`, outside `harness/tools/`, no such tool,
/// not exposed, not a command, another `argv[0]`). The manifest is read
/// from the generation's own sealed view, the one `sealed_program` is in,
/// so the facts and the file to run come from one place, whatever the
/// installed factory layer or the link say by now (#386 round 4). One
/// manifest is read and parsed, the one the `<name>` segment names.
///
/// # Errors
/// The tool's manifest cannot be read or parsed; or `program` is one of
/// the generation's tools but the generation has no view kept, so there is
/// nothing to run as it (fail closed). Only that case reads the store.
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
    let Some(view) = view_of(layout, generation)?.map(|v| layout.views.join(v)) else {
        // No view kept: an error for one of its tools, `None` otherwise.
        let manifest = store.manifest(generation)?;
        let named = match manifest_text(store, layout, &manifest, name)? {
            Some(text) => exposed_program(layout, name, &parsed(name, &text)?)
                .is_some_and(|p| same_path(&p, &program)),
            None => false,
        };
        return if named {
            Err(no_view(generation))
        } else {
            Ok(None)
        };
    };
    let Some(text) = view_manifest(&view, name)? else {
        return Ok(None);
    };
    let tool = parsed(name, &text)?;
    if !exposed_program(layout, name, &tool).is_some_and(|p| same_path(&p, &program)) {
        return Ok(None);
    }
    facts(layout, &view, name, &tool)
}

/// The manifest of tool `name` in `generation`, or `None` when it has no
/// such tool: from its sealed view when one is kept, otherwise as the
/// store and the factory layer give it (a generation a change is based on
/// is normally the current one, whose view is kept). For judging a change
/// that touches the tool's files but not its manifest (#386).
///
/// # Errors
/// The manifest or the generation cannot be read, or the manifest does not
/// parse.
pub fn generation_tool(
    store: &GenerationStore,
    layout: &Layout,
    generation: GenerationId,
    name: &str,
) -> Result<Option<ToolManifest>, ApplyError> {
    let text = match view_of(layout, generation)? {
        Some(view) => view_manifest(&layout.views.join(view), name)?,
        None => manifest_text(store, layout, &store.manifest(generation)?, name)?,
    };
    text.map(|t| parsed(name, &t)).transpose()
}

/// Every exposed command tool of `generation`, by name, read from its
/// sealed view like [`tool_by_program`].
///
/// # Errors
/// The generation has no view kept, or the view or a tool's manifest in it
/// cannot be read or parsed.
pub fn exposed_command_tools(
    layout: &Layout,
    generation: GenerationId,
) -> Result<Vec<ToolExecFacts>, ApplyError> {
    let view = view_dir(layout, generation)?;
    let dir = view.join("tools");
    let io = |path: PathBuf| move |source| ApplyError::Io { path, source };
    let mut names = BTreeSet::new();
    match std::fs::read_dir(&dir) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(io(dir.clone()))?;
                // A tool is a directory; a stray file (`README`,
                // `.DS_Store`) is not one (#386 review). `view_manifest`
                // also reads one as no tool: two guards on purpose.
                let is_dir = entry.file_type().map_err(io(entry.path()))?.is_dir();
                if is_dir && let Some(name) = entry.file_name().to_str() {
                    names.insert(name.to_owned());
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => return Err(io(dir)(source)),
    }
    let mut out = Vec::new();
    for name in names {
        if let Some(text) = view_manifest(&view, &name)?
            && let Some(f) = facts(layout, &view, &name, &parsed(&name, &text)?)?
        {
            out.push(f);
        }
    }
    Ok(out)
}
