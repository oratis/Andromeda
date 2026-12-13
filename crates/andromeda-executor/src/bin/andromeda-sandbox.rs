//! `andromeda-sandbox`: privileged helper and sandbox launcher (T06).
//!
//! Subcommands: `spawner [--config <path>]` (privileged helper), `run --spawn
//! <id>` (launcher), `killall <uid> <gid>`, `selfcheck` (run by the helper
//! inside the sandbox, T06 §4.5.4) and `version`.

use std::process::ExitCode;

use andromeda_core::{Paths, install_layout};
use andromeda_executor::launcher;
use andromeda_executor::proto::{PROTOCOL_VERSION, SpawnId};

const USAGE: &str = "usage: andromeda-sandbox spawner [--config <path>] | run --spawn <id> | run --apt <id> | run --apt-init <id> | apt-worker --config <path> | killall <uid> <gid> | selfcheck [--json] --kernel-dir <path> --spawner-sock <path> [--lisa-home <path>] [--probe-dir <path>] [--seccomp <filters>] [--egress] | version";

fn main() -> ExitCode {
    let args: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect()
    {
        Ok(args) => args,
        Err(_) => return usage(),
    };
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["version"] => {
            println!(
                "andromeda-sandbox {} (protocol {PROTOCOL_VERSION})",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        ["run", "--apt-init", id] => match id.parse::<SpawnId>() {
            Ok(id) => launcher::run_apt_init(&id),
            Err(_) => usage(),
        },
        ["run", mode @ ("--spawn" | "--apt"), id] => {
            let Ok(id) = id.parse::<SpawnId>() else {
                return usage();
            };
            let Some(dir) = install_layout()
                .and_then(|layout| Paths::for_layout(&layout).ok())
                .and_then(|paths| paths.spawner_private_dir().map(ToOwned::to_owned))
            else {
                eprintln!("andromeda-sandbox: no spawner directory on this platform");
                return ExitCode::from(launcher::spec::EXIT_LAUNCH_FAILED);
            };
            if *mode == "--apt" {
                launcher::run_apt(&dir, &id)
            } else {
                launcher::run(&dir, &id)
            }
        }
        ["killall", uid, gid] => match (uid.parse(), gid.parse()) {
            (Ok(uid), Ok(gid)) => launcher::killall(uid, gid),
            _ => usage(),
        },
        ["selfcheck", rest @ ..] => match launcher::selfcheck::SelfcheckArgs::parse(rest) {
            Some((args, json)) => selfcheck(&args, json),
            None => usage(),
        },
        ["apt-worker", "--config", path] => apt_worker(std::path::Path::new(path)),
        ["spawner"] => spawner(None),
        ["spawner", "--config", path] => spawner(Some(std::path::Path::new(path))),
        _ => usage(),
    }
}

#[cfg(target_os = "linux")]
fn spawner(config: Option<&std::path::Path>) -> ExitCode {
    let default = install_layout()
        .and_then(|layout| Paths::for_layout(&layout).ok())
        .map(|paths| paths.config_file());
    match config.map(ToOwned::to_owned).or(default) {
        Some(path) => andromeda_executor::spawner::server::main(&path),
        None => usage(),
    }
}

#[cfg(target_os = "linux")]
fn apt_worker(config: &std::path::Path) -> ExitCode {
    andromeda_executor::spawner::apt_worker::main(config)
}

#[cfg(not(target_os = "linux"))]
fn apt_worker(_config: &std::path::Path) -> ExitCode {
    eprintln!("andromeda-sandbox: the apt worker is only available on Linux");
    ExitCode::from(1)
}

#[cfg(not(target_os = "linux"))]
fn spawner(_config: Option<&std::path::Path>) -> ExitCode {
    eprintln!("andromeda-sandbox: the privileged helper is only available on Linux");
    ExitCode::from(1)
}

fn selfcheck(args: &launcher::selfcheck::SelfcheckArgs, json: bool) -> ExitCode {
    let report = launcher::selfcheck::run(args);
    if json {
        match serde_json::to_string(&report) {
            Ok(line) => println!("{line}"),
            Err(err) => {
                eprintln!("andromeda-sandbox selfcheck: {err}");
                return ExitCode::from(1);
            }
        }
    } else {
        for check in &report.checks {
            let mark = if check.ok { "ok  " } else { "FAIL" };
            println!("{mark} {}: {}", check.name, check.detail);
        }
    }
    if report.ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(64)
}
