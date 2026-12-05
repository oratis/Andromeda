//! `andromeda-sandbox`: privileged helper and sandbox launcher (T06).
//!
//! Subcommands: `spawner [--config <path>]` (privileged helper), `run --spawn
//! <id>` (launcher) and `version`. `selfcheck` arrives with T06-9.

use std::process::ExitCode;

use andromeda_core::{Paths, install_layout};
use andromeda_executor::launcher;
use andromeda_executor::proto::{PROTOCOL_VERSION, SpawnId};

const USAGE: &str = "usage: andromeda-sandbox spawner [--config <path>] | run --spawn <id> | killall <uid> <gid> | version";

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
        ["run", "--spawn", id] => {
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
            launcher::run(&dir, &id)
        }
        ["killall", uid, gid] => match (uid.parse(), gid.parse()) {
            (Ok(uid), Ok(gid)) => launcher::killall(uid, gid),
            _ => usage(),
        },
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

#[cfg(not(target_os = "linux"))]
fn spawner(_config: Option<&std::path::Path>) -> ExitCode {
    eprintln!("andromeda-sandbox: the privileged helper is only available on Linux");
    ExitCode::from(1)
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(64)
}
