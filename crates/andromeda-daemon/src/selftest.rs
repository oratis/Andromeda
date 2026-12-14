//! T08 §4.8's `tool.selftest:<name>` check (T04-11): a changed tool that
//! declares a selftest runs it after the activation, and the check passes
//! only on exit 0 within its time.
//!
//! The run goes through the kernel's own exec path (`Booted.executor`,
//! `ExecService::start` as `ExecOrigin::KernelTool`: the kernel's origin,
//! as T08's package step uses, with a tool run's environment), never a
//! second one: as the tool account, in the sandbox, under
//! the tool's own manifest, as it runs when the harness calls it (T09
//! §4.6): the program inside the new generation's tool directory, `cwd`
//! the workspace, the minimal environment, the write roots its
//! `requires.files` grants, its profile, its memory and output limits, and
//! the selftest's `timeout_seconds` as the wall clock. Its environment is
//! a tool run's (coordinator 2026-12-13, #402): a private, empty,
//! read-only HOME, no Python user site, none of `TOOL_RUN_UNSET`; so a
//! tool that needs a writable HOME fails here, at its Tool change, not
//! later. Without an executor the check fails (the change rolls back),
//! saying so.
//!
//! **No network** (#387 review): a kernel-origin execution cannot name
//! hosts (`ExecOrigin::KernelTool` carries none), so an `allowlist` run would
//! get T06's `Live` egress grant, which the gateway refuses today
//! (`live_grant_pending`) and which, once it is decided, would reach beyond
//! the tool's `requires.network`. The selftest runs offline instead: one
//! that needs its hosts fails until the executor can carry them (a T06
//! follow-up); it never gets more than its manifest.

use std::path::{Component, Path, PathBuf};
use std::pin::Pin;

use andromeda_core::{Action, EnvPolicy, ExecLimits, NetworkNeed, Paths};
use andromeda_executor::api::{ExecEvent, ExecRequest, ExitReason, StdinMode};
use andromeda_executor::proto::ProfileName;
use andromeda_executor::{ExecOrigin, ExecService};
use andromeda_harness::ToolManifest;
use andromeda_harness::manifest::tool::Access;

/// How much of the selftest's stderr a failure quotes.
const STDERR_TAIL: usize = 2048;

/// How a selftest run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    pub reason: ExitReason,
    pub exit_code: Option<i32>,
    /// The end of what it wrote to stderr.
    pub stderr: String,
}

/// Where a selftest runs: the executor in andromedad, a fake in tests.
pub trait SelftestRunner: Send + Sync {
    /// Run `request` to its end; why not, when it could not start.
    fn run(
        &self,
        request: ExecRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Ended, String>> + Send + '_>>;
}

impl SelftestRunner for ExecService {
    fn run(
        &self,
        request: ExecRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Ended, String>> + Send + '_>> {
        Box::pin(async move {
            let mut stream = self
                .start(ExecOrigin::KernelTool, request)
                .await
                .map_err(|e| format!("the executor refused it: {e}"))?;
            let mut stderr = String::new();
            while let Some(event) = stream.events.recv().await {
                match event {
                    ExecEvent::Stderr(line) => {
                        stderr.push_str(line.data.as_deref().unwrap_or("\u{fffd}"));
                        if stderr.len() > STDERR_TAIL * 2 {
                            let cut = stderr.len() - STDERR_TAIL;
                            let cut = (cut..stderr.len())
                                .find(|i| stderr.is_char_boundary(*i))
                                .unwrap_or(stderr.len());
                            stderr.drain(..cut);
                        }
                    }
                    ExecEvent::Exit(exit) => {
                        return Ok(Ended {
                            reason: exit.reason,
                            exit_code: exit.exit_code,
                            stderr,
                        });
                    }
                    _ => {}
                }
            }
            Err("the execution ended without an exit".to_owned())
        })
    }
}

/// The selftest of tool `name` in the generation `view` holds, as one
/// `Execute` (see the module).
///
/// # Errors
/// The manifest cannot be read, declares no selftest, or names a program
/// outside the tool directory.
pub fn request(paths: &Paths, view: &Path, name: &str) -> Result<ExecRequest, String> {
    let dir = view.join("tools").join(name);
    let text = std::fs::read_to_string(dir.join("tool.toml"))
        .map_err(|e| format!("tools/{name}/tool.toml: {e}"))?;
    let manifest = ToolManifest::parse(name, &text).map_err(|e| e.to_string())?;
    let selftest = manifest
        .selftest
        .as_ref()
        .ok_or_else(|| format!("tools/{name} declares no selftest"))?;
    let (program, args) = selftest
        .argv
        .split_first()
        .ok_or_else(|| format!("tools/{name}: an empty selftest"))?;
    let program = inside(&dir, program).ok_or_else(|| {
        format!("tools/{name}: the selftest's program is not inside the tool directory")
    })?;
    let workspace = paths.workspace();
    let workspace_text = workspace.display().to_string();
    let write_roots = manifest
        .requires
        .files
        .iter()
        .filter(|need| matches!(need.access, Access::Write | Access::ReadWrite))
        .map(|need| PathBuf::from(need.root.replace("${workspace}", &workspace_text)))
        .collect();
    // Offline, whatever `requires.network` names (module doc).
    let network = NetworkNeed::None;
    let profile = manifest
        .requires
        .profile
        .as_deref()
        .map(ProfileName::new)
        .transpose()
        .map_err(|e| format!("tools/{name}: profile: {e}"))?;
    Ok(ExecRequest {
        session: None,
        call: None,
        action: Action::Execute {
            program: program.display().to_string(),
            args: args.to_vec(),
            cwd: workspace,
            env: EnvPolicy::Minimal,
            network,
            write_roots,
            limits: ExecLimits {
                wall_seconds: selftest.timeout_seconds,
                cpu_seconds: None,
                memory_bytes: Some(manifest.limits.memory_bytes),
                max_processes: None,
                output_bytes: manifest.limits.output_bytes,
            },
        },
        profile,
        stdin: StdinMode::None,
        tty: false,
        tty_size: None,
    })
}

/// `relative` (validated by T08: inside the directory, no `..`) under
/// `dir`, `./` dropped; `None` for anything else.
fn inside(dir: &Path, relative: &str) -> Option<PathBuf> {
    let mut out = dir.to_path_buf();
    for component in Path::new(relative).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            _ => return None,
        }
    }
    (out != dir).then_some(out)
}

/// `tool.selftest:<name>`: the selftest of the new generation's tool, run
/// to its end; exit 0 passes.
///
/// # Errors
/// No executor, the request cannot be built, it could not start, or it
/// ended otherwise than exit 0; why, with the end of its stderr.
pub async fn check(
    runner: Option<&dyn SelftestRunner>,
    paths: &Paths,
    name: &str,
) -> Result<(), String> {
    let runner = runner.ok_or("no executor is open: the selftest cannot run")?;
    // The view the `harness` link names now, resolved once: the program
    // path does not follow the link if it moves while the run starts.
    let link = paths.harness_view();
    let view = std::fs::canonicalize(&link).map_err(|e| format!("{}: {e}", link.display()))?;
    let ended = runner.run(request(paths, &view, name)?).await?;
    if ended.reason == ExitReason::Exited && ended.exit_code == Some(0) {
        return Ok(());
    }
    let how = match (ended.reason, ended.exit_code) {
        (ExitReason::Exited, Some(code)) => format!("exited {code}"),
        (reason, _) => format!("ended: {reason:?}"),
    };
    let tail = ended.stderr.trim();
    Err(if tail.is_empty() {
        format!("the selftest {how}")
    } else {
        format!("the selftest {how}: {tail}")
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use andromeda_core::{InstallLayout, PathsConfig};

    use super::*;

    const TOOL: &str = r#"
schema = 1
name = "repo_digest"
description = "a digest of a repository"
expose_to_harness = true

[entry]
type = "command"
argv = ["./repo-digest", "--json"]

[requires]
files = [{ root = "${workspace}", access = "read" }, { root = "${workspace}/out", access = "read_write" }]
network = [".example.org"]
secrets = []
profile = "workspace"

[limits]
wall_seconds = 60
memory_bytes = 268435456
output_bytes = 1048576

[selftest]
argv = ["./repo-digest", "--selftest", "quick"]
timeout_seconds = 10
"#;

    /// A volume whose `harness` link names a view with `tools/repo_digest`
    /// (`tool` its manifest).
    fn volume(tool: &str) -> (tempfile::TempDir, Paths, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::resolve(
            &InstallLayout::LinuxFhs,
            &PathsConfig {
                home: Some(dir.path().join("home")),
                workspace: Some(dir.path().join("workspace")),
                ..PathsConfig::default()
            },
        )
        .unwrap();
        let view = dir.path().join("home/harness.d/7");
        std::fs::create_dir_all(view.join("tools/repo_digest")).unwrap();
        std::fs::write(view.join("tools/repo_digest/tool.toml"), tool).unwrap();
        std::os::unix::fs::symlink(&view, paths.harness_view()).unwrap();
        let view = std::fs::canonicalize(&view).unwrap();
        (dir, paths, view)
    }

    /// The selftest runs as the tool runs (T09 §4.6): its program in the
    /// tool directory, `cwd` the workspace, minimal environment, the write
    /// roots `requires.files` grants (not the read ones), its profile and
    /// limits, the selftest's timeout as the wall clock; no session, no
    /// terminal; and no network even when `requires.network` names hosts
    /// (#387 review: a kernel-origin run cannot carry them).
    #[test]
    fn the_selftest_runs_under_the_tools_own_manifest() {
        let (_dir, paths, view) = volume(TOOL);
        let built = request(&paths, &view, "repo_digest").unwrap();
        let Action::Execute {
            program,
            args,
            cwd,
            env,
            network,
            write_roots,
            limits,
        } = &built.action
        else {
            panic!("{:?}", built.action);
        };
        assert_eq!(
            program,
            &view
                .join("tools/repo_digest/repo-digest")
                .display()
                .to_string()
        );
        assert_eq!(args, &["--selftest", "quick"]);
        assert_eq!(cwd, &paths.workspace());
        assert_eq!(*env, EnvPolicy::Minimal);
        assert_eq!(*network, NetworkNeed::None, "offline despite .example.org");
        assert_eq!(write_roots, &[paths.workspace().join("out")]);
        assert_eq!(limits.wall_seconds, 10);
        assert_eq!(limits.memory_bytes, Some(268_435_456));
        assert_eq!(limits.output_bytes, 1_048_576);
        assert_eq!(
            built.profile.as_ref().map(ProfileName::as_str),
            Some("workspace")
        );
        assert_eq!((built.session, built.call, built.tty), (None, None, false));
        // No hosts: no network.
        let offline = TOOL.replace("network = [\".example.org\"]", "network = []");
        let (_dir, paths, view) = volume(&offline);
        let built = request(&paths, &view, "repo_digest").unwrap();
        assert!(matches!(
            built.action,
            Action::Execute {
                network: NetworkNeed::None,
                ..
            }
        ));
        assert_eq!(inside(&view, "../escape"), None);
        assert_eq!(inside(&view, "/etc/passwd"), None);
    }

    /// What the fake executor was asked, and how its run ends.
    struct Fake {
        ended: Result<Ended, String>,
        asked: Mutex<Vec<ExecRequest>>,
    }

    impl SelftestRunner for Fake {
        fn run(
            &self,
            request: ExecRequest,
        ) -> Pin<Box<dyn Future<Output = Result<Ended, String>> + Send + '_>> {
            self.asked.lock().unwrap().push(request);
            let ended = self.ended.clone();
            Box::pin(async move { ended })
        }
    }

    fn fake(ended: Result<Ended, String>) -> Fake {
        Fake {
            ended,
            asked: Mutex::new(Vec::new()),
        }
    }

    fn ended(reason: ExitReason, exit_code: Option<i32>, stderr: &str) -> Ended {
        Ended {
            reason,
            exit_code,
            stderr: stderr.to_owned(),
        }
    }

    /// Exit 0 passes; any other end fails, quoting its stderr; a run that
    /// could not start fails with why; without an executor nothing runs and
    /// the check fails.
    #[tokio::test]
    async fn only_exit_zero_passes() {
        let (_dir, paths, _view) = volume(TOOL);
        let passed = fake(Ok(ended(ExitReason::Exited, Some(0), "")));
        assert_eq!(check(Some(&passed), &paths, "repo_digest").await, Ok(()));
        assert_eq!(passed.asked.lock().unwrap().len(), 1);
        let failed = fake(Ok(ended(ExitReason::Exited, Some(3), "digest mismatch\n")));
        let why = check(Some(&failed), &paths, "repo_digest")
            .await
            .unwrap_err();
        assert!(
            why.contains("exited 3") && why.contains("digest mismatch"),
            "{why}"
        );
        let slow = fake(Ok(ended(ExitReason::Timeout, None, "")));
        let why = check(Some(&slow), &paths, "repo_digest").await.unwrap_err();
        assert!(why.contains("Timeout"), "{why}");
        let refused = fake(Err("the executor refused it: sandbox_unavailable".into()));
        let why = check(Some(&refused), &paths, "repo_digest")
            .await
            .unwrap_err();
        assert!(why.contains("sandbox_unavailable"), "{why}");
        let why = check(None, &paths, "repo_digest").await.unwrap_err();
        assert!(why.contains("no executor"), "{why}");
        // A tool without a selftest (or none at all) is not run.
        let none = fake(Ok(ended(ExitReason::Exited, Some(0), "")));
        let why = check(Some(&none), &paths, "missing").await.unwrap_err();
        assert!(why.contains("tools/missing"), "{why}");
        assert!(none.asked.lock().unwrap().is_empty());
    }
}
