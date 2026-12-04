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

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use thiserror::Error;

use crate::layout::ANDROMEDA_PLUGIN;
use crate::prepare::{Owners, PrepareError, write_atomic};

/// `[lisa] hook_profile` (T11 §4.4.2, §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HookProfile {
    /// Hooks only on tools LISA's Web chat already asks about (M1 default).
    #[default]
    Minimal,
    /// Hooks on every tool (after L1, or CLI-only deployments).
    Full,
}

/// The two hook time limits derived from `[approvals] call_ttl_seconds`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookTiming {
    /// `<T>`: LISA's timeout for the `PreToolUse` hook, in milliseconds.
    pub pre_timeout_ms: u64,
    /// `<W>`: the gate's own deadline, in seconds.
    pub wait_seconds: u64,
}

/// Longest supported confirmation lifetime (one week).
const MAX_CALL_TTL_SECONDS: u64 = 7 * 24 * 3600;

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

    /// Checks `<W> ≤ <T>/1000 − 25` (`andromedad --check` calls this too).
    ///
    /// # Errors
    /// Returns [`PluginError::Timing`] when the invariant does not hold.
    pub fn check(&self) -> Result<(), PluginError> {
        if self.wait_seconds + 25 > self.pre_timeout_ms / 1000 {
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
            fs::read_to_string(&path).map_err(|source| PluginError::Io { path, source })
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
         / . _ - (it is spliced into a shell command)"
    )]
    BinaryPath(String),
    #[error("the version {0:?} may contain only letters, digits and . + -")]
    Version(String),
    #[error("plugin template {name} is invalid after rendering: {reason}")]
    Template { name: &'static str, reason: String },
    #[error("could not read {}: {source}", .path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Prepare(#[from] PrepareError),
}

/// Renders the plugin for one deployment.
///
/// # Errors
/// Returns a [`PluginError`] for a binary path that is not absolute and
/// shell-inert, an unusual version string, inconsistent timing, or a template
/// that does not yield valid JSON in which every hook command starts with
/// `exec <binary>`.
pub fn render(
    templates: &PluginTemplates,
    profile: HookProfile,
    timing: HookTiming,
    andromeda_bin: &Path,
    version: &str,
) -> Result<Vec<PluginFile>, PluginError> {
    timing.check()?;
    let binary = andromeda_bin
        .to_str()
        .filter(|text| {
            text.starts_with('/')
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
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
        if String::from_utf8_lossy(&file.content).contains('@') && file.path != "hooks/hooks.json" {
            return Err(PluginError::Template {
                name: file.path,
                reason: "an @PLACEHOLDER@ was left unrendered".into(),
            });
        }
        if file.path == "hooks/hooks.json" {
            check_hooks(&value, binary).map_err(|reason| PluginError::Template {
                name: file.path,
                reason,
            })?;
        }
    }
    Ok(files)
}

/// Every hook is a `command` that starts with `exec <binary> gate ` and has a
/// numeric timeout; nothing else may appear.
fn check_hooks(value: &Value, binary: &str) -> Result<(), String> {
    let events = value
        .get("hooks")
        .and_then(Value::as_object)
        .ok_or("missing \"hooks\" object")?;
    let prefix = format!("exec {binary} gate ");
    for (event, groups) in events {
        for group in groups.as_array().ok_or(format!("{event} is not a list"))? {
            if let Some(matcher) = group.get("matcher") {
                let matcher = matcher.as_str().ok_or("matcher is not a string")?;
                if !(matcher.starts_with('^') && matcher.ends_with('$')) && matcher != ".*" {
                    return Err(format!("{event} matcher {matcher:?} is not anchored"));
                }
            }
            for hook in group
                .get("hooks")
                .and_then(Value::as_array)
                .ok_or(format!("{event} has no hooks list"))?
            {
                let command = hook.get("command").and_then(Value::as_str).unwrap_or("");
                if hook.get("type").and_then(Value::as_str) != Some("command")
                    || !command.starts_with(&prefix)
                    || command.contains('@')
                    || command.contains(['`', '$', ';', '|', '&', '\n'])
                {
                    return Err(format!(
                        "{event} hook {command:?} must be `{prefix}<subcommand>` with nothing \
                         else in the shell"
                    ));
                }
                if !hook.get("timeout").is_some_and(Value::is_u64) {
                    return Err(format!("{event} hook has no numeric timeout"));
                }
            }
        }
    }
    Ok(())
}

/// What materialization changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MaterializeReport {
    pub created: Vec<PathBuf>,
    /// Files whose content differed, or extra files removed (`drift.reverted`).
    pub reverted: Vec<PathBuf>,
}

/// Writes the rendered plugin into `LISA_HOME/plugins/andromeda/` (a real
/// directory, never a link: LISA skips linked plugins, T11 F5), kernel-owned,
/// directories 0755 and files 0644, and removes anything else found there.
///
/// # Errors
/// Returns [`PluginError::Prepare`] when the tree cannot be written or
/// cleaned.
pub fn materialize(
    lisa_home: &Path,
    files: &[PluginFile],
    owners: &Owners,
) -> Result<MaterializeReport, PluginError> {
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
        ensure_plain_dir(dir, owners, &mut report)?;
    }
    let wanted_files: BTreeSet<PathBuf> = files.iter().map(|file| root.join(file.path)).collect();
    remove_extras(&root, &wanted_dirs, &wanted_files, &mut report)?;
    for file in files {
        let path = root.join(file.path);
        let current = match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() => fs::read(&path).ok(),
            _ => None,
        };
        let existed = fs::symlink_metadata(&path).is_ok();
        if current.as_deref() != Some(file.content.as_slice()) {
            if existed && current.is_none() {
                remove_any(&path)?;
            }
            write_atomic(
                &path,
                &file.content,
                owners.kernel_uid,
                owners.kernel_gid,
                0o644,
            )?;
            if existed {
                report.reverted.push(path);
            } else {
                report.created.push(path);
            }
        }
    }
    Ok(report)
}

fn ensure_plain_dir(
    dir: &Path,
    owners: &Owners,
    report: &mut MaterializeReport,
) -> Result<(), PluginError> {
    match fs::symlink_metadata(dir) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            remove_any(dir)?;
            make_dir(dir, owners)?;
            report.reverted.push(dir.to_path_buf());
        }
        Err(_) => {
            make_dir(dir, owners)?;
            report.created.push(dir.to_path_buf());
        }
    }
    std::os::unix::fs::chown(dir, Some(owners.kernel_uid), Some(owners.kernel_gid))
        .and_then(|()| {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
        })
        .map_err(|source| PluginError::Io {
            path: dir.to_path_buf(),
            source,
        })
}

fn make_dir(dir: &Path, owners: &Owners) -> Result<(), PluginError> {
    fs::create_dir(dir)
        .and_then(|()| {
            std::os::unix::fs::chown(dir, Some(owners.kernel_uid), Some(owners.kernel_gid))
        })
        .map_err(|source| PluginError::Io {
            path: dir.to_path_buf(),
            source,
        })
}

fn remove_any(path: &Path) -> Result<(), PluginError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| PluginError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let result = if metadata.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    result.map_err(|source| PluginError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn remove_extras(
    dir: &Path,
    wanted_dirs: &BTreeSet<PathBuf>,
    wanted_files: &BTreeSet<PathBuf>,
    report: &mut MaterializeReport,
) -> Result<(), PluginError> {
    let entries = fs::read_dir(dir).map_err(|source| PluginError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries {
        let path = entry
            .map_err(|source| PluginError::Io {
                path: dir.to_path_buf(),
                source,
            })?
            .path();
        let metadata = fs::symlink_metadata(&path).map_err(|source| PluginError::Io {
            path: path.clone(),
            source,
        })?;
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
    use std::os::unix::fs::{MetadataExt as _, symlink};

    use tempfile::TempDir;

    use super::*;

    const BIN: &str = "/usr/bin/andromeda";
    const MINIMAL_MATCHER: &str = "^(bash|task|mcp|run_checks|redeploy|dispatch_agent|run_on_plan|compare_agents|signal_agent|scheduled_dispatch|github|github_link|pr_status|repo_digest|review_diff|npm_info|mcp__.+)$";

    fn rendered(profile: HookProfile) -> Vec<PluginFile> {
        render(
            &PluginTemplates::shipped(),
            profile,
            HookTiming::from_call_ttl(600).unwrap(),
            Path::new(BIN),
            "0.2.0",
        )
        .unwrap()
    }

    fn json(files: &[PluginFile], path: &str) -> Value {
        let file = files.iter().find(|file| file.path == path).unwrap();
        serde_json::from_slice(&file.content).unwrap()
    }

    #[test]
    fn default_timing_matches_the_document() {
        let timing = HookTiming::from_call_ttl(600).unwrap();
        assert_eq!(timing.pre_timeout_ms, 660_000);
        assert_eq!(timing.wait_seconds, 630);
        assert!(HookTiming::from_call_ttl(0).is_err());
        assert!(HookTiming::from_call_ttl(MAX_CALL_TTL_SECONDS + 1).is_err());
        let broken = HookTiming {
            pre_timeout_ms: 60_000,
            wait_seconds: 40,
        };
        assert!(
            broken.check().is_err(),
            "the gate must give up before LISA's SIGTERM"
        );
    }

    /// T11 §4.4.2: the minimal and full hook files, rendered.
    #[test]
    fn the_rendered_hooks_match_the_document() {
        let files = rendered(HookProfile::Minimal);
        let hooks = json(&files, "hooks/hooks.json");
        assert_eq!(hooks["hooks"]["PreToolUse"][0]["matcher"], MINIMAL_MATCHER);
        assert_eq!(
            hooks["hooks"]["PreToolUse"][0]["hooks"][0],
            serde_json::json!({"type":"command","command":"exec /usr/bin/andromeda gate pre --wait-seconds 630","timeout":660_000})
        );
        assert_eq!(hooks["hooks"]["PostToolUse"][0]["matcher"], MINIMAL_MATCHER);
        assert_eq!(
            hooks["hooks"]["PostToolUse"][0]["hooks"][0]["command"],
            "exec /usr/bin/andromeda gate post"
        );
        assert_eq!(
            hooks["hooks"]["UserPromptSubmit"][0]["hooks"][0]["command"],
            "exec /usr/bin/andromeda gate prompt"
        );
        assert_eq!(
            hooks["hooks"]["SessionEnd"][0]["hooks"][0]["command"],
            "exec /usr/bin/andromeda gate end"
        );

        let full = json(&rendered(HookProfile::Full), "hooks/hooks.json");
        assert_eq!(full["hooks"]["PreToolUse"][0]["matcher"], ".*");

        assert_eq!(json(&files, ".lisa-plugin/plugin.json")["version"], "0.2.0");
        assert_eq!(
            json(&files, ".mcp.json"),
            serde_json::json!({"mcpServers":{"andromeda":{"command":"/usr/bin/andromeda","args":["mcp","serve"]}}})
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
        ] {
            let error = render(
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
    }

    #[test]
    fn tampered_templates_are_refused() {
        let mut templates = PluginTemplates::shipped();
        templates.hooks_minimal = templates
            .hooks_minimal
            .replace("exec @ANDROMEDA@ gate pre", "@ANDROMEDA@ gate pre");
        let error = render(
            &templates,
            HookProfile::Minimal,
            HookTiming::from_call_ttl(600).unwrap(),
            Path::new(BIN),
            "0.2.0",
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("must be `exec /usr/bin/andromeda gate"),
            "{error}"
        );

        let mut templates = PluginTemplates::shipped();
        templates.hooks_minimal = templates
            .hooks_minimal
            .replace("gate post\"", "gate post || true\"");
        assert!(
            render(
                &templates,
                HookProfile::Minimal,
                HookTiming::from_call_ttl(600).unwrap(),
                Path::new(BIN),
                "0.2.0"
            )
            .is_err()
        );

        let mut templates = PluginTemplates::shipped();
        templates.hooks_full = templates.hooks_full.replace("\".*\"", "\"bash\"");
        assert!(
            render(
                &templates,
                HookProfile::Full,
                HookTiming::from_call_ttl(600).unwrap(),
                Path::new(BIN),
                "0.2.0"
            )
            .unwrap_err()
            .to_string()
            .contains("not anchored")
        );
    }

    #[test]
    fn the_installed_templates_load_and_equal_the_shipped_ones() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("plugin");
        assert_eq!(
            PluginTemplates::load(&dir).unwrap(),
            PluginTemplates::shipped()
        );
    }

    fn owners(temp: &TempDir) -> Owners {
        let metadata = fs::metadata(temp.path()).unwrap();
        Owners {
            kernel_uid: metadata.uid(),
            kernel_gid: metadata.gid(),
            harness_gid: metadata.gid(),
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
        assert_eq!(fs::metadata(&hooks).unwrap().mode() & 0o7777, 0o644);
        assert_eq!(
            fs::metadata(root.join("hooks")).unwrap().mode() & 0o7777,
            0o755
        );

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
}
