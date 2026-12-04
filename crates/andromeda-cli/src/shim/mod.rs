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
//! no "run it directly" fallback, except two narrow pass-throughs that never
//! reach the executor's tasks: `grep` with LISA's fixed argv, and the
//! program shims inside `LISA_HOME` (LISA's own git repositories).

mod run;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::client::{Client, Method};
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

/// `bwrap` as LISA calls it (`src/sandbox/sandbox.ts`, T11 F9/F10).
fn bwrap(client: &Client, argv: &[String]) -> ! {
    if argv == ["--version"] {
        println!("bubblewrap 0.11.0 (andromeda-lisa-shim)");
        std::process::exit(0);
    }
    let mut chdir: Option<String> = None;
    let mut index = 0;
    while index < argv.len() {
        let option = argv[index].as_str();
        let operands = match option {
            "--ro-bind" | "--bind" => 2,
            "--dev" | "--proc" | "--tmpfs" | "--chdir" => 1,
            "--die-with-parent" => 0,
            _ if option.starts_with('-') => refuse(&format!(
                "bwrap option {option} is not supported (only LISA's own set)"
            )),
            _ => break,
        };
        if operands > 0 && index + operands >= argv.len() {
            refuse(&format!("bwrap option {option} is missing its operand"));
        }
        if option == "--chdir" {
            chdir = Some(argv[index + 1].clone());
        }
        index += 1 + operands;
    }
    let program = &argv[index..];
    match program {
        [bash, flag, command] if bash == "/bin/bash" && flag == "-lc" => {
            let cwd = chdir.unwrap_or_else(|| refuse("bwrap was called without --chdir"));
            let cwd = hook::physical(Path::new(&cwd)).unwrap_or_else(|reason| refuse(&reason));
            refuse_lisa_home(&cwd);
            run::through_executor(client, &run::Command::Shell(command.clone()), &cwd)
        }
        [grep, rest @ ..] if grep == "grep" && lisa_grep(rest) => run::exec_real("grep", rest),
        _ => refuse("bwrap may only run /bin/bash -lc <command> or LISA's grep"),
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
fn program_shim(client: &Client, program: &str, args: &[String]) -> ! {
    let cwd = std::env::current_dir()
        .map_err(|error| error.to_string())
        .and_then(|dir| hook::physical(&dir))
        .unwrap_or_else(|reason| refuse(&reason));
    if args == ["--version"] || cwd.starts_with(lisa_home()) {
        // LISA's own repositories (SOUL, knowledge base) and version probes.
        run::exec_real(program, args);
    }
    let mut command = vec![program.to_owned()];
    command.extend(args.iter().cloned());
    run::through_executor(client, &run::Command::Argv(command), &cwd)
}

/// The session for a command no hook saw: `ANDROMEDA_SESSION`, else a
/// sub-agent session under the LISA conversation, else an unattributed one.
/// Sessions created here are tainted: the shim cannot see where the
/// conversation's content came from (T11 §4.7).
fn fallback_session(client: &Client) -> Result<andromeda_core::SessionId, String> {
    if let Some(id) = std::env::var("ANDROMEDA_SESSION")
        .ok()
        .filter(|id| !id.is_empty())
    {
        return id
            .parse()
            .map_err(|_| format!("ANDROMEDA_SESSION {id:?} is not a session id"));
    }
    let lisa_id = std::env::var("LISA_SESSION_ID")
        .ok()
        .filter(|id| !id.is_empty());
    let (origin, client_ref, label) = match &lisa_id {
        Some(lisa_id) => {
            let (parent, _) = open_session(
                client,
                &json!({"origin": "interactive"}),
                &format!("lisa:{lisa_id}"),
            )?;
            (
                json!({"origin": "subagent", "parent": parent}),
                format!("lisa:{lisa_id}:subagent"),
                "subagent",
            )
        }
        None => (
            json!({"origin": "heartbeat"}),
            format!(
                "lisa:unattributed:{}",
                rustix::process::getppid().map_or(0, |pid| pid.as_raw_nonzero().get())
            ),
            "unattributed",
        ),
    };
    let (session, created) = open_session(client, &origin, &client_ref)?;
    if created {
        client
            .send(
                Method::Post,
                &format!("/v2/sessions/{session}/taint"),
                Some(&json!({"sources": [{"kind": "unknown", "reference": format!("taint-untracked:{label}")}]})),
            )
            .map_err(|error| gate::client_failure(&error))?;
    }
    Ok(session)
}

fn open_session(
    client: &Client,
    origin: &Value,
    client_ref: &str,
) -> Result<(andromeda_core::SessionId, bool), String> {
    if client_ref.len() > 128
        || !client_ref
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
    {
        return Err(format!("{client_ref:?} cannot be a client_ref"));
    }
    let body = json!({"origin": origin, "client_ref": client_ref});
    let response = client
        .exchange(
            Method::Post,
            "/v2/sessions",
            Some(&body),
            crate::client::IO_TIMEOUT,
        )
        .map_err(|error| gate::client_failure(&error))?;
    let created = response.status == 201;
    let value = client
        .interpret(Method::Post, "/v2/sessions", &response)
        .map_err(|error| gate::client_failure(&error))?;
    value
        .pointer("/session/id")
        .and_then(Value::as_str)
        .and_then(|id| id.parse().ok())
        .map(|id| (id, created))
        .ok_or_else(|| "the session response has no id".to_owned())
}

#[cfg(test)]
mod tests {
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
