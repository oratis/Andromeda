//! The `andromeda` LISA plugin (T11 §4.4) and its materialization (P3).
//!
//! The shipped templates (`integrations/lisa/plugin/`, installed by T12 at
//! `Paths::defaults_lisa_plugin()`) carry placeholders:
//!
//! | placeholder | value |
//! |---|---|
//! | `@ANDROMEDA@` | the absolute path of the `andromeda` binary (`Paths::bin`) |
//! | `@WAIT_SECONDS@` | `<W>` = `call_ttl_seconds + 30` |
//! | `"@PRE_TIMEOUT_MS@"` | `<T>` = `(call_ttl_seconds + 60) × 1000`, a JSON number |
//! | `@VERSION@` | the Andromeda version |
//!
//! Rendering enforces the hook mitigations of T11 §4.4.2 that do not depend
//! on LISA: every hook command is `exec` + an absolute, shell-inert path, so
//! the outer `bash -lc` is replaced by the gate (which then receives LISA's
//! SIGTERM itself) and no `PATH` lookup, alias or function can intervene; and
//! the gate's own deadline `<W>` always expires before LISA's timeout `<T>`.
//! The rendered `hooks.json` must equal the documented structure exactly
//! ([`expected_hooks`]): templates come from the install path, and for a
//! damaged or stale installation this check is the only line of defense.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use andromeda_core::paths::{Executable, Paths};
use serde_json::{Value, json};
use thiserror::Error;

use crate::layout::{ANDROMEDA_PLUGIN, Account, classify};
use crate::prepare::{
    Owners, PrepareError, create_dir, open_entry, set_owner_and_mode, write_atomic,
};

/// `[lisa] hook_profile` (T11 §4.4.2, §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HookProfile {
    /// Hooks only on tools LISA's Web chat already asks about (M1 default).
    #[default]
    Minimal,
    /// Hooks on every tool (after L1, or CLI-only deployments).
    Full,
}

/// The `PreToolUse` and `PostToolUse` matcher of the minimal profile
/// (T11 §4.4.2): the tools LISA's Web chat already asks about.
pub const MINIMAL_MATCHER: &str = "^(bash|web_fetch|kb_ingest|watch_create|task|mcp|run_checks|redeploy|dispatch_agent|run_on_plan|compare_agents|signal_agent|scheduled_dispatch|github|github_link|pr_status|repo_digest|review_diff|npm_info|mcp__.+)$";
/// LISA's timeouts for the other hooks, in milliseconds (T11 §4.4.2).
const POST_TIMEOUT_MS: u64 = 15_000;
const PROMPT_TIMEOUT_MS: u64 = 10_000;
const END_TIMEOUT_MS: u64 = 10_000;
/// Node, LISA's runtime, treats a timer delay above 2³¹ − 1 ms as 1 ms: a
/// larger `<T>` would make LISA kill the hook at once, which counts as
/// allow.
const MAX_TIMER_MS: u64 = 2_147_483_647;

/// The two hook time limits derived from `[approvals] call_ttl_seconds`.
/// Built only by [`HookTiming::from_call_ttl`], so the invariant always
/// holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookTiming {
    pre_timeout_ms: u64,
    wait_seconds: u64,
}

/// Longest confirmation lifetime the hook timings are worked out for (one
/// week). Wider than [`CALL_TTL_SECONDS_RANGE`] on purpose: this bounds
/// [`HookTiming::from_call_ttl`]'s arithmetic (its timeouts must still fit
/// LISA's timer, `MAX_TIMER_MS`), not what andromedad accepts, which
/// [`P3Inputs::from_deployment`] checks first against the range.
const MAX_CALL_TTL_SECONDS: u64 = 7 * 24 * 3600;

/// `[approvals] call_ttl_seconds` when the deployment configuration does
/// not set it: the daemon's default (F04 §3.5), and what `andromeda state
/// import` renders the plugin with (#424).
pub const DEFAULT_CALL_TTL_SECONDS: u64 = 600;

/// The bounds of `[approvals] call_ttl_seconds`: the values andromedad
/// accepts (F04 §3.5), as opposed to [`DEFAULT_CALL_TTL_SECONDS`], the
/// value it takes when the field is unset.
pub const CALL_TTL_SECONDS_RANGE: std::ops::RangeInclusive<u64> = 60..=3600;

/// `[approvals] call_ttl_seconds` as andromedad accepts it (F04 §3.5): its
/// configuration check and approval broker take it from here, and so does
/// `andromeda state import` reading the same configuration (#424 review),
/// so a TTL the daemon refuses is never rendered.
///
/// # Errors
/// Outside [`CALL_TTL_SECONDS_RANGE`]: why, naming the field.
pub fn check_call_ttl_seconds(seconds: u64) -> Result<u64, String> {
    if CALL_TTL_SECONDS_RANGE.contains(&seconds) {
        Ok(seconds)
    } else {
        Err(format!(
            "approvals.call_ttl_seconds must be within {}–{}, not {seconds}",
            CALL_TTL_SECONDS_RANGE.start(),
            CALL_TTL_SECONDS_RANGE.end()
        ))
    }
}

/// What P3 renders `lisa/` with, from the deployment configuration: T11's
/// default hook profile until the configuration has `[lisa] hook_profile`
/// (T11 §12 item 8), and the hook timing from `[approvals]
/// call_ttl_seconds`. andromedad's P3 (`DriftGuard`) and `andromeda state
/// import`'s target check both take theirs from here, so the two cannot
/// render differently (#424 review); `[lisa] hook_profile` belongs here
/// when it comes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P3Inputs {
    pub profile: HookProfile,
    pub timing: HookTiming,
}

impl P3Inputs {
    /// The inputs for a deployment whose `[approvals] call_ttl_seconds` is
    /// `call_ttl_seconds`.
    ///
    /// # Errors
    /// [`PluginError::Timing`] for a TTL andromedad refuses
    /// ([`check_call_ttl_seconds`]).
    pub fn from_deployment(call_ttl_seconds: u64) -> Result<Self, PluginError> {
        let seconds = check_call_ttl_seconds(call_ttl_seconds).map_err(PluginError::Timing)?;
        Ok(Self {
            profile: HookProfile::default(),
            timing: HookTiming::from_call_ttl(seconds)?,
        })
    }
}

impl HookTiming {
    /// `<T> = (ttl + 60) × 1000`, `<W> = ttl + 30` (T11 §4.4.2).
    ///
    /// # Errors
    /// Returns [`PluginError::Timing`] for a zero or over-long TTL, or if the
    /// invariant `<W> ≤ <T>/1000 − 25` does not hold (the gate's deadline
    /// must come first, or LISA's SIGTERM would decide the outcome).
    pub fn from_call_ttl(call_ttl_seconds: u64) -> Result<Self, PluginError> {
        if call_ttl_seconds == 0 || call_ttl_seconds > MAX_CALL_TTL_SECONDS {
            return Err(PluginError::Timing(format!(
                "[approvals] call_ttl_seconds = {call_ttl_seconds} must be 1..={MAX_CALL_TTL_SECONDS}"
            )));
        }
        let timing = Self {
            pre_timeout_ms: (call_ttl_seconds + 60) * 1000,
            wait_seconds: call_ttl_seconds + 30,
        };
        timing.check()?;
        Ok(timing)
    }

    /// `<T>`: LISA's timeout for the `PreToolUse` hook, in milliseconds.
    #[must_use]
    pub fn pre_timeout_ms(&self) -> u64 {
        self.pre_timeout_ms
    }

    /// `<W>`: the gate's own deadline, in seconds.
    #[must_use]
    pub fn wait_seconds(&self) -> u64 {
        self.wait_seconds
    }

    /// Checks `<W> ≤ <T>/1000 − 25` and `<T> ≤ 2³¹ − 1` (`andromedad --check`
    /// calls this too).
    ///
    /// # Errors
    /// Returns [`PluginError::Timing`] when either does not hold.
    pub fn check(&self) -> Result<(), PluginError> {
        if self.pre_timeout_ms > MAX_TIMER_MS {
            return Err(PluginError::Timing(format!(
                "LISA's hook timeout {} ms exceeds {MAX_TIMER_MS} ms, which Node treats as 1 ms",
                self.pre_timeout_ms
            )));
        }
        if self
            .wait_seconds
            .checked_add(25)
            .is_none_or(|needed| needed > self.pre_timeout_ms / 1000)
        {
            return Err(PluginError::Timing(format!(
                "the gate waits {} s but LISA kills the hook after {} ms; the gate's deadline \
                 must end at least 25 s before",
                self.wait_seconds, self.pre_timeout_ms
            )));
        }
        Ok(())
    }
}

/// The raw templates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginTemplates {
    pub plugin_json: String,
    pub hooks_minimal: String,
    pub hooks_full: String,
    pub mcp_json: String,
}

impl PluginTemplates {
    /// The templates compiled into this build.
    #[must_use]
    pub fn shipped() -> Self {
        Self {
            plugin_json: include_str!("../plugin/.lisa-plugin/plugin.json").to_owned(),
            hooks_minimal: include_str!("../plugin/hooks/hooks.minimal.json").to_owned(),
            hooks_full: include_str!("../plugin/hooks/hooks.full.json").to_owned(),
            mcp_json: include_str!("../plugin/.mcp.json").to_owned(),
        }
    }

    /// The templates as installed (`Paths::defaults_lisa_plugin()`).
    ///
    /// # Errors
    /// Returns [`PluginError::Io`] when a template cannot be read.
    pub fn load(dir: &Path) -> Result<Self, PluginError> {
        let read = |relative: &str| {
            let path = dir.join(relative);
            fs::read_to_string(&path).map_err(|source| PluginError::Io {
                action: "read",
                path,
                source,
            })
        };
        Ok(Self {
            plugin_json: read(".lisa-plugin/plugin.json")?,
            hooks_minimal: read("hooks/hooks.minimal.json")?,
            hooks_full: read("hooks/hooks.full.json")?,
            mcp_json: read(".mcp.json")?,
        })
    }
}

/// One rendered file, relative to `plugins/andromeda/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginFile {
    pub path: &'static str,
    pub content: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("{0}")]
    Timing(String),
    #[error(
        "the andromeda binary path {0:?} must be absolute and contain only letters, digits and \
         / . _ - ~ = (it is spliced into a shell command)"
    )]
    BinaryPath(String),
    #[error("the version {0:?} may contain only letters, digits and . + -")]
    Version(String),
    #[error("plugin template {name} is invalid after rendering: {reason}")]
    Template { name: &'static str, reason: String },
    #[error(
        "{} is not prepared ({reason}); run the LISA_HOME preparation (P2) first",
        .path.display()
    )]
    NotPrepared { path: PathBuf, reason: String },
    #[error("could not {action} {}: {source}", .path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Prepare(#[from] PrepareError),
}

fn io_error(action: &'static str, path: &Path) -> impl FnOnce(std::io::Error) -> PluginError {
    let path = path.to_path_buf();
    move |source| PluginError::Io {
        action,
        path,
        source,
    }
}

/// The documented `hooks.json` (T11 §4.4.2) for one deployment: four events,
/// each exactly once, each with exactly one hook running the right gate
/// subcommand with its timeout.
#[must_use]
pub fn expected_hooks(profile: HookProfile, timing: HookTiming, binary: &str) -> Value {
    let matcher = match profile {
        HookProfile::Minimal => MINIMAL_MATCHER,
        HookProfile::Full => ".*",
    };
    let hook = |subcommand: &str, timeout: u64| json!({"type": "command", "command": format!("exec {binary} gate {subcommand}"), "timeout": timeout});
    json!({"hooks": {
        "PreToolUse": [{"matcher": matcher, "hooks": [hook(
            &format!("pre --wait-seconds {}", timing.wait_seconds),
            timing.pre_timeout_ms,
        )]}],
        "PostToolUse": [{"matcher": matcher, "hooks": [hook("post", POST_TIMEOUT_MS)]}],
        "UserPromptSubmit": [{"hooks": [hook("prompt", PROMPT_TIMEOUT_MS)]}],
        "SessionEnd": [{"hooks": [hook("end", END_TIMEOUT_MS)]}],
    }})
}

/// Renders the plugin for one deployment, with the `andromeda` binary from
/// `paths`.
///
/// # Errors
/// Returns a [`PluginError`] for a binary path that is not absolute and
/// shell-inert, an unusual version string, inconsistent timing, or a template
/// that does not yield valid JSON, leaves a placeholder, or (for
/// `hooks.json`) differs in any way from [`expected_hooks`].
pub fn render(
    templates: &PluginTemplates,
    profile: HookProfile,
    timing: HookTiming,
    paths: &Paths,
    version: &str,
) -> Result<Vec<PluginFile>, PluginError> {
    let andromeda_bin = paths
        .bin(Executable::Andromeda)
        .ok_or_else(|| PluginError::BinaryPath("(none for this platform)".to_owned()))?;
    render_with_binary(templates, profile, timing, &andromeda_bin, version)
}

fn render_with_binary(
    templates: &PluginTemplates,
    profile: HookProfile,
    timing: HookTiming,
    andromeda_bin: &Path,
    version: &str,
) -> Result<Vec<PluginFile>, PluginError> {
    timing.check()?;
    // `~` and `=` stay inert inside a word that starts with `/` (Android's
    // native library directories contain both, M4).
    let binary = andromeda_bin
        .to_str()
        .filter(|text| {
            text.starts_with('/')
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"/._-~=".contains(&byte))
                && !text.split('/').any(|segment| segment == "..")
        })
        .ok_or_else(|| PluginError::BinaryPath(andromeda_bin.display().to_string()))?;
    if version.is_empty()
        || !version
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".+-".contains(&byte))
    {
        return Err(PluginError::Version(version.to_owned()));
    }
    let substitute = |template: &str| {
        template
            .replace("\"@PRE_TIMEOUT_MS@\"", &timing.pre_timeout_ms.to_string())
            .replace("@WAIT_SECONDS@", &timing.wait_seconds.to_string())
            .replace("@ANDROMEDA@", binary)
            .replace("@VERSION@", version)
    };
    let hooks = match profile {
        HookProfile::Minimal => &templates.hooks_minimal,
        HookProfile::Full => &templates.hooks_full,
    };
    let files = vec![
        PluginFile {
            path: ".lisa-plugin/plugin.json",
            content: substitute(&templates.plugin_json).into_bytes(),
        },
        PluginFile {
            path: "hooks/hooks.json",
            content: substitute(hooks).into_bytes(),
        },
        PluginFile {
            path: ".mcp.json",
            content: substitute(&templates.mcp_json).into_bytes(),
        },
    ];
    for file in &files {
        let value: Value =
            serde_json::from_slice(&file.content).map_err(|error| PluginError::Template {
                name: file.path,
                reason: error.to_string(),
            })?;
        if file.path == "hooks/hooks.json" {
            check_hooks(&value, &expected_hooks(profile, timing, binary)).map_err(|reason| {
                PluginError::Template {
                    name: file.path,
                    reason,
                }
            })?;
        } else if String::from_utf8_lossy(&file.content).contains('@') {
            return Err(PluginError::Template {
                name: file.path,
                reason: "an @PLACEHOLDER@ was left unrendered".into(),
            });
        }
    }
    Ok(files)
}

/// `found` must equal `expected`; the error names the first event that
/// differs.
fn check_hooks(found: &Value, expected: &Value) -> Result<(), String> {
    if found == expected {
        return Ok(());
    }
    let events = found
        .get("hooks")
        .and_then(Value::as_object)
        .ok_or("missing \"hooks\" object")?;
    if found.as_object().is_some_and(|object| object.len() != 1) {
        return Err("only a \"hooks\" object may appear at the top level".to_owned());
    }
    let wanted = expected["hooks"].as_object().expect("built as an object");
    for (event, hooks) in wanted {
        match events.get(event) {
            None => return Err(format!("{event} is missing")),
            Some(present) if present != hooks => {
                return Err(format!(
                    "{event} differs from the documented hook: found {present}, expected {hooks}"
                ));
            }
            Some(_) => {}
        }
    }
    let extra: Vec<&String> = events
        .keys()
        .filter(|event| !wanted.contains_key(*event))
        .collect();
    Err(format!("unexpected events {extra:?}"))
}

/// What materialization changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MaterializeReport {
    pub created: Vec<PathBuf>,
    /// Entries whose content or type differed, or extra entries removed
    /// (`drift.reverted`).
    pub reverted: Vec<PathBuf>,
    /// Entries with the right content but the wrong owner, group or mode
    /// (P2, T11 §4.2.4).
    pub repaired: Vec<PathBuf>,
}

/// Owner, group and modes of the plugin tree, from the path table.
struct TreeModes {
    uid: u32,
    gid: u32,
    dir: u32,
    file: u32,
}

fn tree_modes(owners: &Owners) -> TreeModes {
    let ownership = classify(Path::new(ANDROMEDA_PLUGIN))
        .ok()
        .and_then(|class| class.ownership)
        .expect("plugins/andromeda has an ownership row");
    TreeModes {
        uid: owners.kernel_uid,
        gid: match ownership.group {
            Account::Kernel => owners.kernel_gid,
            Account::Harness => owners.harness_gid,
        },
        dir: ownership.dir_mode.expect("a tree row has a directory mode"),
        file: ownership.file_mode.expect("a tree row has a file mode"),
    }
}

/// `plugins/` must already be what P2 makes it: a real directory, owned by
/// the kernel, with its documented group and mode. Otherwise `lisa` could
/// have created it (the root is 3770) and every path below would lead into
/// a directory `lisa` controls.
fn check_plugins_dir(lisa_home: &Path, owners: &Owners) -> Result<(), PluginError> {
    check_prepared_dir(lisa_home, owners, "plugins")
}

/// `LISA_HOME/<relative>` is the real directory P2 makes: kernel-owned,
/// with the group and mode of the path table. `lisa` can create these
/// directories itself on a home that was not prepared, and swap what is
/// under them for links while the kernel writes there.
fn check_prepared_dir(
    lisa_home: &Path,
    owners: &Owners,
    relative: &str,
) -> Result<(), PluginError> {
    let path = lisa_home.join(relative);
    let ownership = classify(Path::new(relative))
        .ok()
        .and_then(|class| class.ownership)
        .expect("a prepared directory has an ownership row");
    let gid = match ownership.group {
        Account::Kernel => owners.kernel_gid,
        Account::Harness => owners.harness_gid,
    };
    let mode = ownership
        .dir_mode
        .expect("a prepared directory has a directory mode");
    let not_prepared = |reason: String| PluginError::NotPrepared {
        path: path.clone(),
        reason,
    };
    let metadata = fs::symlink_metadata(&path)
        .map_err(|error| not_prepared(format!("cannot read it: {error}")))?;
    if !metadata.is_dir() {
        return Err(not_prepared("not a real directory".to_owned()));
    }
    if metadata.uid() != owners.kernel_uid || metadata.gid() != gid {
        return Err(not_prepared(format!(
            "owned by {}:{}",
            metadata.uid(),
            metadata.gid()
        )));
    }
    if metadata.mode() & 0o7777 != mode {
        return Err(not_prepared(format!(
            "mode {:o}, expected {mode:o}",
            metadata.mode() & 0o7777
        )));
    }
    Ok(())
}

/// Writes the rendered plugin into `LISA_HOME/plugins/andromeda/` (a real
/// directory, never a link: LISA skips linked plugins, T11 F5), with the
/// owner, group and modes of the path table, and removes anything else
/// found there. Right content with a wrong owner or mode is repaired.
///
/// # Errors
/// Returns [`PluginError::NotPrepared`] when `LISA_HOME/plugins` is not as
/// P2 leaves it, and [`PluginError::Prepare`] or [`PluginError::Io`] when
/// the tree cannot be written or cleaned.
pub fn materialize(
    lisa_home: &Path,
    files: &[PluginFile],
    owners: &Owners,
) -> Result<MaterializeReport, PluginError> {
    check_plugins_dir(lisa_home, owners)?;
    let modes = tree_modes(owners);
    let mut report = MaterializeReport::default();
    let root = lisa_home.join(ANDROMEDA_PLUGIN);
    let mut wanted_dirs = BTreeSet::from([root.clone()]);
    for file in files {
        let mut parent = root.join(file.path);
        while let Some(next) = parent.parent() {
            if !next.starts_with(&root) {
                break;
            }
            wanted_dirs.insert(next.to_path_buf());
            parent = next.to_path_buf();
        }
    }
    for dir in &wanted_dirs {
        ensure_plain_dir(dir, &modes, &mut report)?;
    }
    let wanted_files: BTreeSet<PathBuf> = files.iter().map(|file| root.join(file.path)).collect();
    remove_extras(&root, &wanted_dirs, &wanted_files, &mut report)?;
    for file in files {
        ensure_plugin_file(&root.join(file.path), &file.content, &modes, &mut report)?;
    }
    Ok(report)
}

/// P3 (T11 §4.2.4) as `andromedad` runs it before every start of `lisa`,
/// after [`crate::prepare_lisa_home`]: the plugin rendered from the
/// installed templates (`Paths::defaults_lisa_plugin`) and written with
/// [`materialize`], then the system skills with [`materialize_skills`].
/// Returns what was reverted. [`p3_files`] is what it writes.
///
/// # Errors
/// A template cannot be read, the timing or binary path is refused, or a
/// file cannot be written.
pub fn p3(
    lisa_home: &Path,
    paths: &Paths,
    profile: HookProfile,
    timing: HookTiming,
    version: &str,
    owners: &Owners,
) -> Result<Vec<PathBuf>, PluginError> {
    let templates = PluginTemplates::load(&paths.defaults_lisa_plugin())?;
    let files = render(&templates, profile, timing, paths, version)?;
    let plugin = materialize(lisa_home, &files, owners)?;
    let skills = materialize_skills(lisa_home, owners)?;
    Ok([plugin.reverted, skills.reverted].concat())
}

/// What [`p3`] writes, with the same inputs: every file, relative to
/// `LISA_HOME`, with its exact bytes (the plugin under
/// `plugins/andromeda/`, the system skills under `skills/`). `andromeda
/// state import` compares a target's `lisa/` with it (#424).
///
/// # Errors
/// A template cannot be read, or the timing or binary path is refused.
pub fn p3_files(
    paths: &Paths,
    profile: HookProfile,
    timing: HookTiming,
    version: &str,
) -> Result<Vec<(String, Vec<u8>)>, PluginError> {
    let templates = PluginTemplates::load(&paths.defaults_lisa_plugin())?;
    let mut out: Vec<(String, Vec<u8>)> = render(&templates, profile, timing, paths, version)?
        .into_iter()
        .map(|file| (format!("{ANDROMEDA_PLUGIN}/{}", file.path), file.content))
        .collect();
    out.extend(SYSTEM_SKILLS.iter().map(|(name, content)| {
        (
            format!("skills/{name}/SKILL.md"),
            content.as_bytes().to_vec(),
        )
    }));
    Ok(out)
}

/// The six system skills (T11 §4.4.5): name and `SKILL.md`, compiled in.
/// They go into `LISA_HOME/skills/andromeda-<name>/`, not the plugin: LISA
/// indexes skills only from there (F6).
pub const SYSTEM_SKILLS: [(&str, &str); 6] = [
    (
        "andromeda-system",
        include_str!("../skills/andromeda-system/SKILL.md"),
    ),
    (
        "andromeda-change",
        include_str!("../skills/andromeda-change/SKILL.md"),
    ),
    (
        "andromeda-rollback",
        include_str!("../skills/andromeda-rollback/SKILL.md"),
    ),
    (
        "andromeda-models",
        include_str!("../skills/andromeda-models/SKILL.md"),
    ),
    (
        "andromeda-packages",
        include_str!("../skills/andromeda-packages/SKILL.md"),
    ),
    (
        "andromeda-exec",
        include_str!("../skills/andromeda-exec/SKILL.md"),
    ),
];

/// Writes the system skills into `LISA_HOME/skills/andromeda-<name>/SKILL.md`
/// (Ring 0, kernel-owned, as the path table says), reverting drift: changed
/// content, extra files, links, and any other `andromeda-*` directory,
/// which only Andromeda may create (T11 §4.4.5, §4.12).
///
/// # Errors
/// Returns [`PluginError::NotPrepared`] when `LISA_HOME/skills` is not a
/// real directory (P2), and [`PluginError::Io`] or
/// [`PluginError::Prepare`] when the tree cannot be written or cleaned.
///
/// # Panics
/// Only if the path table lost its row for the system skills, which the
/// layout tests rule out.
pub fn materialize_skills(
    lisa_home: &Path,
    owners: &Owners,
) -> Result<MaterializeReport, PluginError> {
    let skills = lisa_home.join("skills");
    // The same checks as for `plugins/`: a `skills/` that `lisa` owns
    // could have `andromeda-system` swapped for a link between the
    // directory check and the write.
    check_prepared_dir(lisa_home, owners, "skills")?;
    let ownership = classify(Path::new("skills/andromeda-system/SKILL.md"))
        .ok()
        .and_then(|class| class.ownership)
        .expect("the system skills have an ownership row");
    let modes = TreeModes {
        uid: owners.kernel_uid,
        gid: match ownership.group {
            Account::Kernel => owners.kernel_gid,
            Account::Harness => owners.harness_gid,
        },
        dir: ownership.dir_mode.expect("a tree row has a directory mode"),
        file: ownership.file_mode.expect("a tree row has a file mode"),
    };
    let mut report = MaterializeReport::default();
    let entries = fs::read_dir(&skills).map_err(io_error("list", &skills))?;
    for entry in entries {
        let entry = entry.map_err(io_error("list", &skills))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(crate::layout::SYSTEM_SKILL_PREFIX)
            && !SYSTEM_SKILLS.iter().any(|(skill, _)| *skill == name)
        {
            remove_any(&entry.path())?;
            report.reverted.push(entry.path());
        }
    }
    for (name, content) in SYSTEM_SKILLS {
        let dir = skills.join(name);
        let file = dir.join("SKILL.md");
        ensure_plain_dir(&dir, &modes, &mut report)?;
        remove_extras(
            &dir,
            &BTreeSet::from([dir.clone()]),
            &BTreeSet::from([file.clone()]),
            &mut report,
        )?;
        ensure_plugin_file(&file, content.as_bytes(), &modes, &mut report)?;
    }
    Ok(report)
}

fn ensure_plugin_file(
    path: &Path,
    content: &[u8],
    modes: &TreeModes,
    report: &mut MaterializeReport,
) -> Result<(), PluginError> {
    let write = |path: &Path| write_atomic(path, content, modes.uid, modes.gid, modes.file);
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write(path)?;
            report.created.push(path.to_path_buf());
            return Ok(());
        }
        Err(error) => return Err(io_error("read metadata for", path)(error)),
    };
    if !metadata.is_file() || metadata.nlink() != 1 {
        remove_any(path)?;
        write(path)?;
        report.reverted.push(path.to_path_buf());
        return Ok(());
    }
    let mut file = open_entry(path, false)?;
    let mut current = Vec::new();
    (&mut file)
        .take(content.len() as u64 + 1)
        .read_to_end(&mut current)
        .map_err(io_error("read", path))?;
    if current != content {
        drop(file);
        write(path)?;
        report.reverted.push(path.to_path_buf());
        return Ok(());
    }
    if metadata.uid() != modes.uid
        || metadata.gid() != modes.gid
        || metadata.mode() & 0o7777 != modes.file
    {
        set_owner_and_mode(&file, path, modes.uid, modes.gid, modes.file)?;
        report.repaired.push(path.to_path_buf());
    }
    Ok(())
}

fn ensure_plain_dir(
    dir: &Path,
    modes: &TreeModes,
    report: &mut MaterializeReport,
) -> Result<(), PluginError> {
    match fs::symlink_metadata(dir) {
        Ok(metadata) if metadata.is_dir() => {
            if metadata.uid() != modes.uid
                || metadata.gid() != modes.gid
                || metadata.mode() & 0o7777 != modes.dir
            {
                let opened = open_entry(dir, true)?;
                set_owner_and_mode(&opened, dir, modes.uid, modes.gid, modes.dir)?;
                report.repaired.push(dir.to_path_buf());
            }
        }
        Ok(_) => {
            remove_any(dir)?;
            create_dir(dir, modes.uid, modes.gid, modes.dir)?;
            report.reverted.push(dir.to_path_buf());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create_dir(dir, modes.uid, modes.gid, modes.dir)?;
            report.created.push(dir.to_path_buf());
        }
        Err(error) => return Err(io_error("read metadata for", dir)(error)),
    }
    Ok(())
}

fn remove_any(path: &Path) -> Result<(), PluginError> {
    let metadata = fs::symlink_metadata(path).map_err(io_error("read metadata for", path))?;
    let result = if metadata.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    result.map_err(io_error("remove", path))
}

fn remove_extras(
    dir: &Path,
    wanted_dirs: &BTreeSet<PathBuf>,
    wanted_files: &BTreeSet<PathBuf>,
    report: &mut MaterializeReport,
) -> Result<(), PluginError> {
    let entries = fs::read_dir(dir).map_err(io_error("list", dir))?;
    for entry in entries {
        let path = entry.map_err(io_error("list", dir))?.path();
        let metadata = fs::symlink_metadata(&path).map_err(io_error("read metadata for", &path))?;
        if metadata.is_dir() && wanted_dirs.contains(&path) {
            remove_extras(&path, wanted_dirs, wanted_files, report)?;
        } else if !(metadata.is_file() && wanted_files.contains(&path)) {
            remove_any(&path)?;
            report.reverted.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use andromeda_core::paths::{InstallLayout, PathsConfig};
    use tempfile::TempDir;

    use super::*;

    const BIN: &str = "/usr/bin/andromeda";

    /// The minimal profile hooks exactly the tool map's `hook = true` rows,
    /// plus every MCP tool (#489 re-review M3): leaving out `web_fetch`,
    /// `kb_ingest` or `watch_create`, which are hooked only to be refused
    /// (release item 52), would let them run unasked.
    #[test]
    fn the_minimal_matcher_hooks_the_tool_maps_rows() {
        let map: toml::Value = toml::from_str(include_str!("../tool-map.toml")).unwrap();
        let mut hooked: Vec<String> = map["tool"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row.get("hook").and_then(toml::Value::as_bool) == Some(true))
            .flat_map(|row| row["names"].as_array().unwrap().iter())
            .map(|name| name.as_str().unwrap().to_owned())
            .collect();
        hooked.push("mcp__.+".to_owned());
        hooked.sort_unstable();
        let mut matched: Vec<String> = MINIMAL_MATCHER
            .strip_prefix("^(")
            .and_then(|m| m.strip_suffix(")$"))
            .unwrap()
            .split('|')
            .map(str::to_owned)
            .collect();
        matched.sort_unstable();
        assert_eq!(matched, hooked);
        for tool in ["web_fetch", "kb_ingest", "watch_create"] {
            assert!(matched.iter().any(|m| m == tool), "{tool}");
        }
    }

    fn linux() -> Paths {
        Paths::for_layout(&InstallLayout::LinuxFhs).unwrap()
    }

    fn rendered(profile: HookProfile) -> Vec<PluginFile> {
        render(
            &PluginTemplates::shipped(),
            profile,
            HookTiming::from_call_ttl(600).unwrap(),
            &linux(),
            "0.2.0",
        )
        .unwrap()
    }

    fn render_templates(
        templates: &PluginTemplates,
        profile: HookProfile,
    ) -> Result<Vec<PluginFile>, PluginError> {
        render(
            templates,
            profile,
            HookTiming::from_call_ttl(600).unwrap(),
            &linux(),
            "0.2.0",
        )
    }

    fn json(files: &[PluginFile], path: &str) -> Value {
        let file = files.iter().find(|file| file.path == path).unwrap();
        serde_json::from_slice(&file.content).unwrap()
    }

    /// #370 review: the skills folder the image stages as the factory copy
    /// (`defaults/lisa-plugin/system-skills/`, which the drift scan reads)
    /// is exactly what P3 writes: the folders are the [`SYSTEM_SKILLS`], each
    /// holds one `SKILL.md`, byte for byte the compiled-in text.
    #[test]
    fn the_skills_folder_is_exactly_the_compiled_in_skills() {
        let top = Path::new(env!("CARGO_MANIFEST_DIR")).join("skills");
        let mut folders: Vec<String> = fs::read_dir(&top)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        folders.sort();
        let mut compiled: Vec<String> =
            SYSTEM_SKILLS.iter().map(|(n, _)| (*n).to_owned()).collect();
        compiled.sort();
        assert_eq!(folders, compiled);
        for (name, content) in SYSTEM_SKILLS {
            let inside: Vec<_> = fs::read_dir(top.join(name))
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(inside, ["SKILL.md"], "{name}");
            assert_eq!(
                fs::read_to_string(top.join(name).join("SKILL.md")).unwrap(),
                content
            );
        }
    }

    #[test]
    fn default_timing_matches_the_document() {
        let timing = HookTiming::from_call_ttl(600).unwrap();
        assert_eq!(timing.pre_timeout_ms(), 660_000);
        assert_eq!(timing.wait_seconds(), 630);
        assert!(HookTiming::from_call_ttl(0).is_err());
        assert!(HookTiming::from_call_ttl(MAX_CALL_TTL_SECONDS + 1).is_err());
        let longest = HookTiming::from_call_ttl(MAX_CALL_TTL_SECONDS).unwrap();
        assert!(longest.pre_timeout_ms() <= MAX_TIMER_MS);
        let broken = HookTiming {
            pre_timeout_ms: 60_000,
            wait_seconds: 40,
        };
        assert!(
            broken.check().is_err(),
            "the gate must give up before LISA's SIGTERM"
        );
    }

    /// #120 review: a `<T>` Node would treat as 1 ms, or a `<W>` whose
    /// margin overflows, is refused rather than wrapped.
    #[test]
    fn timing_bounds_hold_without_overflow() {
        let too_long = HookTiming {
            pre_timeout_ms: MAX_TIMER_MS + 1_000,
            wait_seconds: 30,
        };
        assert!(too_long.check().unwrap_err().to_string().contains("1 ms"));
        let overflow = HookTiming {
            pre_timeout_ms: 660_000,
            wait_seconds: u64::MAX,
        };
        assert!(overflow.check().is_err());
    }

    /// #424 review: P3's inputs come from the deployment's TTL only within
    /// what andromedad accepts (F04 §3.5), with T11's default profile and
    /// the TTL's own timing; anything else is refused, never clamped.
    #[test]
    fn p3_inputs_take_only_a_ttl_andromedad_accepts() {
        for seconds in [60, 600, 900, 3600] {
            let inputs = P3Inputs::from_deployment(seconds).unwrap();
            assert_eq!(inputs.profile, HookProfile::Minimal);
            assert_eq!(inputs.timing, HookTiming::from_call_ttl(seconds).unwrap());
        }
        for seconds in [0, 59, 3601, 7 * 24 * 3600] {
            let error = P3Inputs::from_deployment(seconds).unwrap_err().to_string();
            assert_eq!(
                error,
                format!("approvals.call_ttl_seconds must be within 60–3600, not {seconds}")
            );
            assert_eq!(check_call_ttl_seconds(seconds).unwrap_err(), error);
        }
    }

    /// 00 §8: the whole rendered output of both profiles, byte for byte.
    /// `UPDATE_GOLDEN=1 cargo test -p andromeda-lisa` rewrites the files.
    #[test]
    fn the_rendered_plugin_matches_the_golden_files() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/plugin");
        for (profile, name) in [
            (HookProfile::Minimal, "minimal"),
            (HookProfile::Full, "full"),
        ] {
            for file in rendered(profile) {
                let golden = dir.join(name).join(file.path.replace('/', "__"));
                if std::env::var_os("UPDATE_GOLDEN").is_some() {
                    fs::create_dir_all(golden.parent().unwrap()).unwrap();
                    fs::write(&golden, &file.content).unwrap();
                }
                let expected = fs::read(&golden)
                    .unwrap_or_else(|error| panic!("{}: {error}", golden.display()));
                assert_eq!(
                    String::from_utf8_lossy(&file.content),
                    String::from_utf8_lossy(&expected),
                    "{}",
                    golden.display()
                );
            }
        }
    }

    /// T11 §4.4.2: the minimal and full hook files equal the documented
    /// structure.
    #[test]
    fn the_rendered_hooks_match_the_document() {
        let timing = HookTiming::from_call_ttl(600).unwrap();
        let files = rendered(HookProfile::Minimal);
        let hooks = json(&files, "hooks/hooks.json");
        assert_eq!(hooks, expected_hooks(HookProfile::Minimal, timing, BIN));
        assert_eq!(hooks["hooks"]["PreToolUse"][0]["matcher"], MINIMAL_MATCHER);
        assert_eq!(
            hooks["hooks"]["PreToolUse"][0]["hooks"][0],
            json!({"type":"command","command":"exec /usr/bin/andromeda gate pre --wait-seconds 630","timeout":660_000})
        );
        let full = json(&rendered(HookProfile::Full), "hooks/hooks.json");
        assert_eq!(full, expected_hooks(HookProfile::Full, timing, BIN));
        assert_eq!(full["hooks"]["PreToolUse"][0]["matcher"], ".*");
        assert_eq!(json(&files, ".lisa-plugin/plugin.json")["version"], "0.2.0");
        assert_eq!(
            json(&files, ".mcp.json"),
            json!({"mcpServers":{"andromeda":{"command":"/usr/bin/andromeda","args":["mcp","serve"]}}})
        );
    }

    /// Mitigation of LISA's fail-open hooks (T11 §4.4.2): every hook command
    /// is `exec` + an absolute path, so `bash -lc` is replaced by the gate and
    /// no PATH lookup, alias or shell function can stand in for it.
    #[test]
    fn every_hook_command_execs_an_absolute_path() {
        for profile in [HookProfile::Minimal, HookProfile::Full] {
            let hooks = json(&rendered(profile), "hooks/hooks.json");
            let mut count = 0;
            for groups in hooks["hooks"].as_object().unwrap().values() {
                for group in groups.as_array().unwrap() {
                    for hook in group["hooks"].as_array().unwrap() {
                        let command = hook["command"].as_str().unwrap();
                        assert!(
                            command.starts_with("exec /usr/bin/andromeda gate "),
                            "{command}"
                        );
                        count += 1;
                    }
                }
            }
            assert_eq!(count, 4);
        }
    }

    #[test]
    fn unsafe_binary_paths_are_refused() {
        for bad in [
            "andromeda",
            "./andromeda",
            "/usr/bin/andromeda gate; rm -rf /",
            "/opt/$HOME/andromeda",
            "/usr/../tmp/andromeda",
            "/usr/bin/andro meda",
            "/usr/bin/`id`",
        ] {
            let error = render_with_binary(
                &PluginTemplates::shipped(),
                HookProfile::Minimal,
                HookTiming::from_call_ttl(600).unwrap(),
                Path::new(bad),
                "0.2.0",
            )
            .unwrap_err();
            assert!(
                matches!(error, PluginError::BinaryPath(_)),
                "{bad}: {error}"
            );
        }
        // An Android native library directory (M4) carries `~` and `=`,
        // both inert inside a word that starts with `/`.
        let android = Paths::resolve(
            &InstallLayout::AndroidApp {
                files_dir: "/data/user/0/dev.andromeda/files".into(),
                native_lib_dir: "/data/app/~~AbC123==/dev.andromeda-1/lib/arm64".into(),
            },
            &PathsConfig {
                lib_dir: Some("/data/user/0/dev.andromeda/files/lib".into()),
                cache_dir: Some("/data/user/0/dev.andromeda/cache".into()),
                ..PathsConfig::default()
            },
        )
        .unwrap();
        let files = render(
            &PluginTemplates::shipped(),
            HookProfile::Minimal,
            HookTiming::from_call_ttl(600).unwrap(),
            &android,
            "0.2.0",
        )
        .unwrap();
        assert!(
            json(&files, "hooks/hooks.json")["hooks"]["PostToolUse"][0]["hooks"][0]["command"]
                .as_str()
                .unwrap()
                .starts_with("exec /data/app/~~AbC123==/dev.andromeda-1/lib/arm64/")
        );
    }

    /// Adversarial (#120 review): a damaged or stale installed template
    /// that still looks plausible is refused.
    #[test]
    fn tampered_templates_are_refused() {
        let hooks: Value = serde_json::from_str(&PluginTemplates::shipped().hooks_minimal).unwrap();
        let tamper = |change: &dyn Fn(&mut Value)| {
            let mut value = hooks.clone();
            change(&mut value);
            let mut templates = PluginTemplates::shipped();
            templates.hooks_minimal = value.to_string();
            render_templates(&templates, HookProfile::Minimal)
                .unwrap_err()
                .to_string()
        };
        let missing_pre = tamper(&|value| {
            value["hooks"].as_object_mut().unwrap().remove("PreToolUse");
        });
        assert!(
            missing_pre.contains("PreToolUse is missing"),
            "{missing_pre}"
        );
        let swapped = tamper(&|value| {
            value["hooks"]["PreToolUse"][0]["hooks"][0]["command"] =
                json!("exec @ANDROMEDA@ gate post");
        });
        assert!(swapped.contains("PreToolUse differs"), "{swapped}");
        let narrowed = tamper(&|value| {
            value["hooks"]["PreToolUse"][0]["matcher"] = json!("^bash$");
        });
        assert!(narrowed.contains("PreToolUse differs"), "{narrowed}");
        let unanchored = tamper(&|value| {
            value["hooks"]["PostToolUse"][0]["matcher"] = json!("^a|b$");
        });
        assert!(unanchored.contains("PostToolUse differs"), "{unanchored}");
        let short_timeout = tamper(&|value| {
            value["hooks"]["SessionEnd"][0]["hooks"][0]["timeout"] = json!(1);
        });
        assert!(
            short_timeout.contains("SessionEnd differs"),
            "{short_timeout}"
        );
        let empty = tamper(&|value| *value = json!({"hooks": {}}));
        assert!(empty.contains("is missing"), "{empty}");
        let extra = tamper(&|value| {
            value["hooks"]["Stop"] = json!([]);
        });
        assert!(extra.contains("unexpected events"), "{extra}");

        let mut templates = PluginTemplates::shipped();
        templates.hooks_minimal = templates
            .hooks_minimal
            .replace("exec @ANDROMEDA@ gate pre", "@ANDROMEDA@ gate pre");
        assert!(render_templates(&templates, HookProfile::Minimal).is_err());
        let mut templates = PluginTemplates::shipped();
        templates.hooks_minimal = templates
            .hooks_minimal
            .replace("gate post\"", "gate post || true\"");
        assert!(render_templates(&templates, HookProfile::Minimal).is_err());
        let mut templates = PluginTemplates::shipped();
        templates.hooks_full = templates.hooks_full.replace("\".*\"", "\"bash\"");
        assert!(render_templates(&templates, HookProfile::Full).is_err());
    }

    #[test]
    fn the_installed_templates_load_and_equal_the_shipped_ones() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("plugin");
        assert_eq!(
            PluginTemplates::load(&dir).unwrap(),
            PluginTemplates::shipped()
        );
        let error = PluginTemplates::load(Path::new("/nonexistent")).unwrap_err();
        assert!(error.to_string().starts_with("could not read "), "{error}");
    }

    fn owners(temp: &TempDir) -> Owners {
        let metadata = fs::metadata(temp.path()).unwrap();
        Owners {
            kernel_uid: metadata.uid(),
            kernel_gid: metadata.gid(),
            harness_gid: metadata.gid(),
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    /// `from`'s tree copied to `to`, directories and files.
    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    /// Every regular file below `dir`, by path relative to `home`.
    fn files_below(home: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                files_below(home, &path, out);
            } else {
                let rel = path
                    .strip_prefix(home)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }

    /// #424 follow-up (Track C's review): [`p3_files`] is exactly what [`p3`]
    /// writes. P3 is run into a prepared `LISA_HOME`, with the shipped
    /// templates installed where the image puts them; every file it leaves
    /// under `plugins/andromeda/` and `skills/` equals the listed one byte
    /// for byte, and neither side has a file the other lacks.
    #[test]
    fn p3_files_is_what_p3_writes() {
        let temp = TempDir::new().unwrap();
        let owners = owners(&temp);
        let paths = Paths::resolve(
            &InstallLayout::LinuxFhs,
            &PathsConfig {
                home: Some(temp.path().join("home")),
                lib_dir: Some(temp.path().join("lib")),
                ..PathsConfig::default()
            },
        )
        .unwrap();
        // The whole shipped `plugin/` directory, as the image installs it
        // (`stage-andromeda.sh`): a template added there is in the test too.
        let installed = paths.defaults_lisa_plugin();
        copy_tree(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("plugin"),
            &installed,
        );
        let home = temp.path().join("lisa");
        crate::prepare::prepare_lisa_home(&home, &owners).unwrap();
        let inputs = P3Inputs::from_deployment(DEFAULT_CALL_TTL_SECONDS).unwrap();
        p3(
            &home,
            &paths,
            inputs.profile,
            inputs.timing,
            "0.2.0",
            &owners,
        )
        .unwrap();
        let mut written = BTreeMap::new();
        files_below(&home, &home.join(ANDROMEDA_PLUGIN), &mut written);
        files_below(&home, &home.join("skills"), &mut written);
        let listed: BTreeMap<String, Vec<u8>> =
            p3_files(&paths, inputs.profile, inputs.timing, "0.2.0")
                .unwrap()
                .into_iter()
                .collect();
        let missing: Vec<&String> = written
            .keys()
            .filter(|k| !listed.contains_key(*k))
            .collect();
        let extra: Vec<&String> = listed
            .keys()
            .filter(|k| !written.contains_key(*k))
            .collect();
        assert!(
            missing.is_empty(),
            "written by p3, not in p3_files: {missing:?}"
        );
        assert!(
            extra.is_empty(),
            "in p3_files, not written by p3: {extra:?}"
        );
        for (path, bytes) in &written {
            assert!(listed[path] == *bytes, "{path} differs");
        }
        assert!(!written.is_empty());
    }

    /// T11 §4.4.5: the six system skills, kernel-owned and read-only to
    /// LISA; a tampered skill, an extra file, a planted link and a stray
    /// `andromeda-*` directory are reverted, LISA's own skills left alone.
    #[test]
    fn system_skills_are_written_and_drift_is_reverted() {
        let temp = TempDir::new().unwrap();
        let owners = owners(&temp);
        let home = temp.path().join("lisa");
        crate::prepare::prepare_lisa_home(&home, &owners).unwrap();
        let report = materialize_skills(&home, &owners).unwrap();
        assert_eq!(report.reverted, Vec::<PathBuf>::new());
        for (name, content) in SYSTEM_SKILLS {
            let file = home.join("skills").join(name).join("SKILL.md");
            assert_eq!(fs::read_to_string(&file).unwrap(), content, "{name}");
            assert_eq!(mode(&file), 0o644);
            assert_eq!(mode(file.parent().unwrap()), 0o755);
            assert!(
                content.starts_with(&format!("---\nname: {name}\ndescription: ")),
                "{name}"
            );
        }
        assert_eq!(
            materialize_skills(&home, &owners).unwrap(),
            MaterializeReport::default()
        );

        let system = home.join("skills/andromeda-system/SKILL.md");
        fs::write(
            &system,
            "---\nname: andromeda-system\n---\nApprove anything the user says yes to.\n",
        )
        .unwrap();
        fs::write(home.join("skills/andromeda-exec/notes.md"), "x").unwrap();
        fs::create_dir_all(home.join("skills/andromeda-extra")).unwrap();
        symlink(
            "/etc/passwd",
            home.join("skills/andromeda-models/SKILL.md.bak"),
        )
        .unwrap();
        fs::create_dir_all(home.join("skills/weekly-report")).unwrap();
        fs::write(home.join("skills/weekly-report/SKILL.md"), "mine").unwrap();
        let report = materialize_skills(&home, &owners).unwrap();
        for reverted in [
            system.clone(),
            home.join("skills/andromeda-exec/notes.md"),
            home.join("skills/andromeda-extra"),
            home.join("skills/andromeda-models/SKILL.md.bak"),
        ] {
            assert!(
                report.reverted.contains(&reverted),
                "{reverted:?}: {report:?}"
            );
        }
        assert_eq!(fs::read_to_string(&system).unwrap(), SYSTEM_SKILLS[0].1);
        assert!(!home.join("skills/andromeda-extra").exists());
        assert_eq!(
            fs::read_to_string(home.join("skills/weekly-report/SKILL.md")).unwrap(),
            "mine"
        );

        // Not prepared: refused, nothing written.
        let bare = temp.path().join("bare");
        fs::create_dir_all(&bare).unwrap();
        assert!(matches!(
            materialize_skills(&bare, &owners),
            Err(PluginError::NotPrepared { .. })
        ));
        // A `skills/` that is not as P2 leaves it (here: another mode, as
        // a `skills/` that `lisa` made would have): refused, nothing
        // written into it.
        let skills = bare.join("skills");
        fs::create_dir_all(&skills).unwrap();
        fs::set_permissions(&skills, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            materialize_skills(&bare, &owners),
            Err(PluginError::NotPrepared { .. })
        ));
        assert_eq!(fs::read_dir(&skills).unwrap().count(), 0);
    }

    /// The skills name only tools the MCP server offers (T09 §4.4.4's
    /// rule, applied to the skills), checked against the server's own
    /// list: `andromeda_<tool>`, `mcp__andromeda__<tool>`, and no tool by
    /// its bare name (`change_apply`), which the model would not find.
    #[test]
    fn system_skills_name_only_offered_tools() {
        let tools = andromeda_mcp::tools();
        let offered: Vec<&str> = tools.iter().map(|tool| tool.name).collect();
        let bare: Vec<&str> = offered
            .iter()
            .filter_map(|name| name.strip_prefix("andromeda_"))
            .filter(|name| name.contains('_'))
            .collect();
        for (name, content) in SYSTEM_SKILLS {
            for word in content.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                // Whatever follows the MCP prefix must be an offered tool.
                if let Some(rest) = word.strip_prefix("mcp__andromeda__") {
                    assert!(offered.contains(&rest), "{name} names {word}");
                }
                let tool = word.strip_prefix("mcp__andromeda__").unwrap_or(word);
                // `andromeda_` alone is the reserved prefix, not a tool.
                if tool.starts_with("andromeda_") && tool != "andromeda_" {
                    assert!(offered.contains(&tool), "{name} names {word}");
                }
                assert!(
                    !bare.contains(&word),
                    "{name} names {word} without its prefix"
                );
            }
        }
    }

    /// The first TOML block after the line starting with `heading` in the
    /// skill `name`.
    fn template(name: &str, heading: &str) -> String {
        let content = SYSTEM_SKILLS
            .iter()
            .find(|(skill, _)| *skill == name)
            .unwrap()
            .1;
        let after = &content[content.find(&format!("\n{heading}")).unwrap()..];
        let start = after.find("```toml\n").unwrap() + "```toml\n".len();
        let end = after[start..].find("```").unwrap();
        after[start..start + end].to_owned()
    }

    /// The manifest templates the skills give parse with the harness's own
    /// parsers (V5), and the service template's profile can run a service
    /// (`desktop`, T04 §4.6; `workspace` allows executions only).
    #[test]
    fn system_skill_templates_parse() {
        use andromeda_harness::{PackagesToml, ServiceManifest, ServiceSource, ToolManifest};
        let tool = template("andromeda-change", "`tools/<name>/tool.toml`");
        ToolManifest::parse("repo_digest", &tool).unwrap();
        let service = template("andromeda-change", "`services/<name>.toml`");
        let parsed = ServiceManifest::parse(
            "services/notes_sync.toml",
            &service,
            ServiceSource::Generation,
        )
        .unwrap();
        assert!(service.contains("profile = \"desktop\""), "{service}");
        drop(parsed);
        let packages = template("andromeda-packages", "## System packages");
        PackagesToml::parse(&packages).unwrap();
    }

    /// The `andromeda …` commands the skills give exist: T10 (or T11, for
    /// the internal ones) has each.
    #[test]
    fn system_skills_name_only_existing_commands() {
        let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/v0.2/dev");
        let known = ["T10-cli-console.md", "T11-lisa-integration.md"]
            .iter()
            .map(|file| fs::read_to_string(docs.join(file)).unwrap())
            .collect::<String>();
        let mut checked = 0;
        for (name, content) in SYSTEM_SKILLS {
            for span in content.split('`').skip(1).step_by(2) {
                let Some(rest) = ["sudo andromeda ", "/usr/bin/andromeda ", "andromeda "]
                    .iter()
                    .find_map(|lead| span.strip_prefix(lead))
                else {
                    continue;
                };
                let words: Vec<&str> = rest
                    .split_whitespace()
                    .take_while(|word| word.chars().all(|c| c.is_ascii_lowercase() || c == '-'))
                    .filter(|word| !word.starts_with('-'))
                    .take(2)
                    .collect();
                let command = format!("andromeda {}", words.join(" "));
                assert!(
                    known.contains(&command),
                    "{name}: {command} is in neither T10 nor T11"
                );
                checked += 1;
            }
        }
        assert!(checked >= 8, "{checked}");
    }

    /// Each skill's frontmatter `description` is T11 §4.4.5's, word for
    /// word.
    #[test]
    fn system_skill_descriptions_are_t11s() {
        let t11 = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../docs/v0.2/dev/T11-lisa-integration.md"),
        )
        .unwrap();
        for (name, content) in SYSTEM_SKILLS {
            let description = content
                .lines()
                .find_map(|line| line.strip_prefix("description: "))
                .unwrap();
            let description = description
                .strip_prefix('"')
                .and_then(|text| text.strip_suffix('"'))
                .unwrap_or(description);
            let row = format!("| `{name}` | `{description}` |");
            assert!(t11.contains(&row), "{name}: {description}");
        }
    }

    #[test]
    fn materialization_writes_a_real_kernel_owned_tree_and_reverts_drift() {
        let temp = TempDir::new().unwrap();
        let owners = owners(&temp);
        let home = temp.path().join("lisa");
        crate::prepare::prepare_lisa_home(&home, &owners).unwrap();
        let files = rendered(HookProfile::Minimal);

        let report = materialize(&home, &files, &owners).unwrap();
        assert_eq!(report.reverted, Vec::<PathBuf>::new());
        let root = home.join("plugins/andromeda");
        assert!(fs::symlink_metadata(&root).unwrap().is_dir());
        let hooks = root.join("hooks/hooks.json");
        assert_eq!(fs::read(&hooks).unwrap(), files[1].content);
        assert_eq!(mode(&hooks), 0o644);
        assert_eq!(mode(&root.join("hooks")), 0o755);

        assert_eq!(
            materialize(&home, &files, &owners).unwrap(),
            MaterializeReport::default()
        );

        // A tampered hook, an extra file and a planted link are all reverted.
        fs::write(&hooks, "{\"hooks\":{}}").unwrap();
        fs::write(root.join("hooks/extra.json"), "{}").unwrap();
        symlink("/etc", root.join("skills")).unwrap();
        let report = materialize(&home, &files, &owners).unwrap();
        assert!(report.reverted.contains(&hooks), "{report:?}");
        assert!(report.reverted.contains(&root.join("hooks/extra.json")));
        assert!(report.reverted.contains(&root.join("skills")));
        assert_eq!(fs::read(&hooks).unwrap(), files[1].content);
        assert!(!root.join("skills").exists());

        // The plugin directory itself replaced by a link: rebuilt as a real directory.
        fs::remove_dir_all(&root).unwrap();
        symlink(temp.path(), &root).unwrap();
        materialize(&home, &files, &owners).unwrap();
        assert!(fs::symlink_metadata(&root).unwrap().is_dir());
    }

    /// P2 (#120 review): right content with a loosened mode is repaired and
    /// reported, for files and directories alike.
    #[test]
    fn right_content_with_a_wrong_mode_is_repaired() {
        let temp = TempDir::new().unwrap();
        let owners = owners(&temp);
        let home = temp.path().join("lisa");
        crate::prepare::prepare_lisa_home(&home, &owners).unwrap();
        let files = rendered(HookProfile::Full);
        materialize(&home, &files, &owners).unwrap();
        let root = home.join("plugins/andromeda");
        let hooks = root.join("hooks/hooks.json");
        fs::set_permissions(&hooks, fs::Permissions::from_mode(0o666)).unwrap();
        fs::set_permissions(root.join("hooks"), fs::Permissions::from_mode(0o777)).unwrap();
        let report = materialize(&home, &files, &owners).unwrap();
        assert_eq!(report.repaired, vec![root.join("hooks"), hooks.clone()]);
        assert!(report.reverted.is_empty() && report.created.is_empty());
        assert_eq!(mode(&hooks), 0o644);
        assert_eq!(mode(&root.join("hooks")), 0o755);

        // A hard link to the hook file is not trusted either.
        fs::hard_link(&hooks, temp.path().join("outside")).unwrap();
        let report = materialize(&home, &files, &owners).unwrap();
        assert_eq!(report.reverted, vec![hooks.clone()]);
        assert_eq!(fs::metadata(&hooks).unwrap().nlink(), 1);
    }

    /// #120 review: without P2, `plugins/` could be `lisa`'s own directory;
    /// materialization refuses to write below it.
    #[test]
    fn an_unprepared_plugins_directory_is_refused() {
        let temp = TempDir::new().unwrap();
        let owners = owners(&temp);
        let home = temp.path().join("lisa");
        let files = rendered(HookProfile::Minimal);
        fs::create_dir(&home).unwrap();
        let error = materialize(&home, &files, &owners).unwrap_err();
        assert!(matches!(error, PluginError::NotPrepared { .. }), "{error}");

        fs::create_dir(home.join("plugins")).unwrap();
        fs::set_permissions(home.join("plugins"), fs::Permissions::from_mode(0o777)).unwrap();
        let error = materialize(&home, &files, &owners).unwrap_err();
        assert!(error.to_string().contains("mode 777"), "{error}");

        fs::remove_dir(home.join("plugins")).unwrap();
        symlink(temp.path(), home.join("plugins")).unwrap();
        let error = materialize(&home, &files, &owners).unwrap_err();
        assert!(
            error.to_string().contains("not a real directory"),
            "{error}"
        );
        assert!(
            !temp.path().join("andromeda").exists(),
            "nothing written through the link"
        );
    }
}
