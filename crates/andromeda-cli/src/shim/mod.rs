//! `andromeda lisa-shim`: the execution shim (T11 §4.8.1).
//!
//! LISA runs `bash` through `bwrap` (found on `PATH`) whenever a session is
//! sandboxed, and some tools spawn `git`, `gh` or `npm` directly. Neither
//! path triggers a hook on every surface (sub-agents, the task engine,
//! heartbeats, channels; T11 F3), so a hook that never ran — or was killed —
//! must not mean an unchecked command. The shim directory comes first on
//! LISA's `PATH`; every program found there routes the command through the
//! kernel: a call the gate already authorized is *claimed*, anything else is
//! authorized by the shim itself, and the command then runs as `agent`
//! through the executor (`POST /v2/exec`). Every failure exits 126; there is
//! no "run it directly" fallback, except three narrow pass-throughs: `grep`
//! with LISA's fixed argv, `git` inside `$LISA_HOME/soul` and
//! `$LISA_HOME/kb` (LISA's own repositories), and `--version` probes (run
//! in `/`, so no project configuration is read).

pub(crate) mod run;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::client::Client;
use crate::gate::{self, hook};

/// Exit code of a refused or failed shim invocation (bash: "cannot execute").
pub(crate) const REFUSED: i32 = 126;

/// Programs the shim directory provides.
pub(crate) const SHIMS: [&str; 7] = ["bwrap", "git", "gh", "npm", "npx", "pnpm", "yarn"];

#[derive(Debug, clap::Args)]
pub(crate) struct ShimArgs {
    /// Which shim was invoked (`bwrap`, `git`, …).
    #[arg(required_unless_present = "install")]
    name: Option<String>,
    /// Write the shim scripts into this directory instead (image build).
    #[arg(long, value_name = "DIR", conflicts_with = "name")]
    install: Option<PathBuf>,
    /// The `andromeda` binary the installed scripts call (default: this one).
    #[arg(long, value_name = "PATH", requires = "install")]
    andromeda: Option<PathBuf>,
    /// The arguments the program was called with.
    #[arg(last = true, allow_hyphen_values = true)]
    args: Vec<OsString>,
}

pub(crate) fn main(args: ShimArgs, socket: PathBuf) -> ! {
    // A panic anywhere (Paths, a bug) refuses: Rust's own exit status 101
    // would only mean "the program failed", never that it was not run.
    std::panic::set_hook(Box::new(|_| {
        gate::fail(REFUSED, "[andromeda] lisa-shim refused: internal error");
    }));
    if let Some(dir) = args.install {
        match install(&dir, args.andromeda) {
            Ok(()) => std::process::exit(0),
            Err(error) => gate::fail(1, &format!("andromeda lisa-shim --install: {error}")),
        }
    }
    let name = args.name.unwrap_or_default();
    let words: Vec<String> = args
        .args
        .into_iter()
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
        .unwrap_or_else(|_| refuse("an argument is not valid UTF-8"));
    let client = Client::unix(socket);
    match name.as_str() {
        "bwrap" => bwrap(&client, &words),
        program if SHIMS.contains(&program) => program_shim(&client, program, &words),
        other => refuse(&format!("unknown shim {other:?}")),
    }
}

fn refuse(reason: &str) -> ! {
    gate::fail(REFUSED, &format!("[andromeda] lisa-shim refused: {reason}"))
}

/// Writes `#!/bin/sh` + `exec <andromeda> lisa-shim <name> -- "$@"` scripts,
/// 0755. The image build (T12) runs this once into the shim directory.
fn install(dir: &Path, andromeda: Option<PathBuf>) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let binary = match andromeda {
        Some(path) => path,
        None => std::env::current_exe()?,
    };
    let binary = binary.to_str().filter(|text| {
        text.starts_with('/')
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
    });
    let Some(binary) = binary else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the andromeda path must be absolute and shell-inert",
        ));
    };
    std::fs::create_dir_all(dir)?;
    for name in SHIMS {
        let path = dir.join(name);
        std::fs::write(
            &path,
            format!("#!/bin/sh\nexec {binary} lisa-shim {name} -- \"$@\"\n"),
        )?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// What a `bwrap` invocation from LISA asks for (`src/sandbox/sandbox.ts`,
/// T11 F9/F10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BwrapCall {
    /// `bwrap --version`: LISA's probe for a sandbox.
    Version,
    /// `/bin/bash -lc <command>` in the `--chdir` directory.
    Shell { cwd: String, command: String },
    /// LISA's own `grep`, from the `--chdir` directory.
    Grep {
        args: Vec<String>,
        chdir: Option<String>,
    },
}

/// Reads LISA's `bwrap` argv: only LISA's own options (the mounts are the
/// executor's business, not LISA's), then a program the shim runs; the
/// reason otherwise. `--unshare-net` is not among them: LISA adds it only
/// when `LISA_SANDBOX_NETWORK=0`, which Andromeda never sets (T11 §4.2.3),
/// so meeting it means the environment is not the one the kernel built.
/// Checked against the argv the pinned LISA builds
/// (`integrations/lisa/conformance/upgrade/bwrap.json`, T11-11).
pub(crate) fn bwrap_call(argv: &[String]) -> Result<BwrapCall, String> {
    if argv == ["--version"] {
        return Ok(BwrapCall::Version);
    }
    let mut chdir: Option<String> = None;
    let mut index = 0;
    while index < argv.len() {
        let option = argv[index].as_str();
        let operands = match option {
            "--ro-bind" | "--bind" => 2,
            "--dev" | "--proc" | "--tmpfs" | "--chdir" => 1,
            "--die-with-parent" => 0,
            _ if option.starts_with('-') => {
                return Err(format!(
                    "bwrap option {option} is not supported (only LISA's own set)"
                ));
            }
            _ => break,
        };
        if operands > 0 && index + operands >= argv.len() {
            return Err(format!("bwrap option {option} is missing its operand"));
        }
        if option == "--chdir" {
            chdir = Some(argv[index + 1].clone());
        }
        index += 1 + operands;
    }
    match &argv[index..] {
        [bash, flag, command] if bash == "/bin/bash" && flag == "-lc" => Ok(BwrapCall::Shell {
            cwd: chdir.ok_or_else(|| "bwrap was called without --chdir".to_owned())?,
            command: command.clone(),
        }),
        // A relative target is resolved where bwrap would have run it.
        [grep, rest @ ..] if grep == "grep" && lisa_grep(rest) => Ok(BwrapCall::Grep {
            args: rest.to_vec(),
            chdir,
        }),
        _ => Err("bwrap may only run /bin/bash -lc <command> or LISA's grep".to_owned()),
    }
}

/// `bwrap` as LISA calls it ([`bwrap_call`]).
fn bwrap(client: &Client, argv: &[String]) -> ! {
    match bwrap_call(argv) {
        Ok(BwrapCall::Version) => {
            println!("bubblewrap 0.11.0 (andromeda-lisa-shim)");
            std::process::exit(0);
        }
        Ok(BwrapCall::Shell { cwd, command }) => {
            let cwd = hook::physical(Path::new(&cwd)).unwrap_or_else(|reason| refuse(&reason));
            refuse_lisa_home(&cwd);
            run::through_executor(client, &run::Command::Shell(command), &cwd, true)
        }
        Ok(BwrapCall::Grep { args, chdir }) => {
            run::exec_real("grep", &args, chdir.as_deref().map(Path::new))
        }
        Err(reason) => refuse(&reason),
    }
}

/// LISA's `grep` tool argv (`src/tools/grep.ts`, T11 F10):
/// `-RnE --exclude-dir=node_modules --exclude-dir=.git [-i] [--include=G] -e P <target>`.
fn lisa_grep(args: &[String]) -> bool {
    let mut rest = args;
    for fixed in ["-RnE", "--exclude-dir=node_modules", "--exclude-dir=.git"] {
        match rest.split_first() {
            Some((first, tail)) if first == fixed => rest = tail,
            _ => return false,
        }
    }
    if rest.first().is_some_and(|arg| arg == "-i") {
        rest = &rest[1..];
    }
    if rest
        .first()
        .is_some_and(|arg| arg.starts_with("--include="))
    {
        rest = &rest[1..];
    }
    matches!(rest, [e, _pattern, target] if e == "-e" && !target.starts_with('-'))
}

/// Commands may not run in `LISA_HOME`: `agent` cannot read it, and the task
/// engine's work directories live there (T11 F18).
fn refuse_lisa_home(cwd: &Path) {
    if cwd.starts_with(lisa_home()) {
        refuse(
            "the working directory is inside LISA_HOME (the task engine's directory); commands \
             run as agent in /workspace — this needs LISA's configurable task root (upstream L9)",
        );
    }
}

/// `LISA_HOME` from the install layout (00 §3), resolved physically like the
/// working directory it is compared with; never from the environment.
fn lisa_home() -> PathBuf {
    let home = hook::lisa_home();
    hook::physical(&home).unwrap_or(home)
}

/// `git`, `gh`, `npm`, `npx`, `pnpm`, `yarn` (T11 §4.8.1 program shims).
///
/// These only run on surfaces no hook sees, so they never claim a call (a
/// claimed call would belong to someone else's hooked call) and always
/// authorize themselves. Inside `LISA_HOME` only `git` in LISA's own
/// repositories (`soul/`, `kb/`: `src/soul/git.ts`, `src/kb/git.ts`) runs
/// directly; anything else there, the task engine's `task-workspaces/`
/// included, is refused like the `bwrap` path. `--version` of git and gh
/// runs directly in `/`, before any other check.
fn program_shim(client: &Client, program: &str, args: &[String]) -> ! {
    let cwd = std::env::current_dir()
        .map_err(|error| error.to_string())
        .and_then(|dir| hook::physical(&dir))
        .unwrap_or_else(|reason| refuse(&reason));
    // Version probes first, wherever LISA runs them (its own cwd may be
    // LISA_HOME), and only for git and gh: npm, pnpm and yarn read user
    // configuration (`~/.npmrc`, `~/.yarnrc` with `yarnPath`) even for
    // `--version`, so theirs go through the executor like any command.
    if args == ["--version"] && matches!(program, "git" | "gh") {
        run::exec_real(program, args, Some(Path::new("/")));
    }
    let home = lisa_home();
    if cwd.starts_with(&home) {
        let own_repository = cwd.starts_with(home.join("soul")) || cwd.starts_with(home.join("kb"));
        if program == "git" && own_repository {
            run::exec_real(program, args, None);
        }
        refuse(&format!(
            "{program} inside LISA_HOME: only git in LISA's own repositories (soul/, kb/) runs \
             there; the task engine's directories need LISA's configurable task root (upstream L9)"
        ));
    }
    let mut command = vec![program.to_owned()];
    command.extend(args.iter().cloned());
    run::through_executor(client, &run::Command::Argv(command), &cwd, false)
}

/// `ANDROMEDA_SESSION`, when set and not empty.
pub(super) fn andromeda_session() -> Option<String> {
    std::env::var("ANDROMEDA_SESSION")
        .ok()
        .filter(|id| !id.is_empty())
}

/// `LISA_SESSION_ID`, when set and not empty.
pub(super) fn lisa_session_id() -> Option<String> {
    std::env::var("LISA_SESSION_ID")
        .ok()
        .filter(|id| !id.is_empty())
}

/// The session for a command no hook saw: `ANDROMEDA_SESSION`, else a
/// sub-agent session under the LISA conversation, else an unattributed one.
/// The conversation's own session is opened exactly as the gate opens it
/// (surface, origin, initial taint); the fallback session itself is tainted
/// on every call, since the shim cannot see where the conversation's
/// content came from (T11 §4.7).
fn fallback_session(client: &Client) -> Result<andromeda_core::SessionId, String> {
    if let Some(id) = andromeda_session() {
        return id
            .parse()
            .map_err(|_| format!("ANDROMEDA_SESSION {id:?} is not a session id"));
    }
    let failure = |failure: hook::SessionFailure| match failure {
        hook::SessionFailure::Missing => "no session".to_owned(),
        hook::SessionFailure::Invalid(reason) => reason,
        hook::SessionFailure::Daemon(error) => gate::client_failure(&error),
    };
    match lisa_session_id() {
        Some(lisa_id) => {
            let env = hook::HookEnv {
                session_id: Some(lisa_id.clone()),
                surface: std::env::var("ANDROMEDA_LISA_SURFACE").ok(),
                ..hook::HookEnv::default()
            };
            let parent = hook::resolve_session(client, None, &env).map_err(failure)?;
            hook::open_session(
                client,
                &json!({"origin": "subagent", "parent": parent}),
                &format!("lisa:{lisa_id}:subagent"),
                Some("taint-untracked:subagent"),
            )
            .map_err(failure)
        }
        None => hook::open_session(
            client,
            &json!({"origin": "heartbeat"}),
            &format!(
                "lisa:unattributed:{}",
                rustix::process::getppid().map_or(0, |pid| pid.as_raw_nonzero().get())
            ),
            Some("taint-untracked:unattributed"),
        )
        .map_err(failure),
    }
}

#[cfg(test)]
mod tests {

    /// The argv the pinned LISA builds for the deployed configuration
    /// (T11-11's snapshot, refreshed by the upgrade check): the shim reads
    /// each shape, and refuses the one Andromeda's environment rules out.
    #[test]
    fn the_pinned_lisas_bwrap_argv_is_read() {
        use super::{BwrapCall, bwrap_call};
        let snapshot: std::collections::BTreeMap<String, Vec<String>> = serde_json::from_str(
            include_str!("../../../../integrations/lisa/conformance/upgrade/bwrap.json"),
        )
        .unwrap();
        let call = |case: &str| {
            let argv = &snapshot[case];
            assert_eq!(argv[0], "bwrap", "{case}");
            bwrap_call(&argv[1..])
        };
        assert_eq!(
            call("chat_bash"),
            Ok(BwrapCall::Shell {
                cwd: "/workspace/repo".into(),
                command: "cargo test".into()
            })
        );
        assert_eq!(
            call("read_only_bash"),
            Ok(BwrapCall::Shell {
                cwd: "/workspace/repo".into(),
                command: "ls".into()
            })
        );
        // LISA's grep tool's own argv: its target resolved against the cwd.
        assert_eq!(
            call("grep"),
            Ok(BwrapCall::Grep {
                args: [
                    "-RnE",
                    "--exclude-dir=node_modules",
                    "--exclude-dir=.git",
                    "-e",
                    "TODO",
                    "/workspace/repo/src",
                ]
                .map(str::to_owned)
                .to_vec(),
                chdir: Some("/workspace/repo".into()),
            })
        );
        assert_eq!(
            call("no_network_bash"),
            Err("bwrap option --unshare-net is not supported (only LISA's own set)".to_owned())
        );
        assert_eq!(snapshot.len(), 4, "a new shape needs a case here");
        assert_eq!(
            bwrap_call(&["--version".to_owned()]),
            Ok(BwrapCall::Version)
        );
    }

    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn only_lisas_grep_shape_passes_through() {
        for ok in [
            &[
                "-RnE",
                "--exclude-dir=node_modules",
                "--exclude-dir=.git",
                "-e",
                "fn main",
                "src",
            ][..],
            &[
                "-RnE",
                "--exclude-dir=node_modules",
                "--exclude-dir=.git",
                "-i",
                "--include=*.rs",
                "-e",
                "x",
                ".",
            ],
        ] {
            assert!(lisa_grep(&strings(ok)), "{ok:?}");
        }
        for bad in [
            &["-RnE", "-e", "x", "."][..],
            &[
                "-RnE",
                "--exclude-dir=node_modules",
                "--exclude-dir=.git",
                "-e",
                "x",
            ],
            &[
                "-RnE",
                "--exclude-dir=node_modules",
                "--exclude-dir=.git",
                "-e",
                "x",
                "--",
                "-f",
            ],
            &[
                "-RnE",
                "--exclude-dir=node_modules",
                "--exclude-dir=.git",
                "-f",
                "/etc/passwd",
                "x",
            ],
            &[
                "--exclude-dir=node_modules",
                "--exclude-dir=.git",
                "-RnE",
                "-e",
                "x",
                ".",
            ],
        ] {
            assert!(!lisa_grep(&strings(bad)), "{bad:?}");
        }
    }

    #[test]
    fn install_writes_exec_scripts_for_every_shim() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::TempDir::new().unwrap();
        install(dir.path(), Some(PathBuf::from("/usr/bin/andromeda"))).unwrap();
        for name in SHIMS {
            let path = dir.path().join(name);
            let text = std::fs::read_to_string(&path).unwrap();
            assert_eq!(
                text,
                format!("#!/bin/sh\nexec /usr/bin/andromeda lisa-shim {name} -- \"$@\"\n")
            );
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }
        assert!(install(dir.path(), Some(PathBuf::from("andromeda"))).is_err());
        assert!(install(dir.path(), Some(PathBuf::from("/opt/x y/andromeda"))).is_err());
    }
}
