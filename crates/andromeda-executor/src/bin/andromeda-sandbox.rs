//! `andromeda-sandbox`: privileged helper and sandbox launcher (T06).
//!
//! Subcommands: `run --spawn <id>` (launcher) and `version`. The helper
//! (`spawner`) and `selfcheck` arrive with T06-6 and T06-9.

use std::process::ExitCode;

use andromeda_core::{Paths, install_layout};
use andromeda_executor::launcher;
use andromeda_executor::proto::{PROTOCOL_VERSION, SpawnId};

const USAGE: &str = "usage: andromeda-sandbox run --spawn <id> | version";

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
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(64)
}
