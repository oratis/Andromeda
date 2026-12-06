//! The sandbox launcher `andromeda-sandbox run` (T06 §4.5).
//!
//! The helper starts the launcher as root with a cleared environment. The
//! launcher reads its spec, applies the restrictions to itself in a fixed
//! order and then replaces itself with the target program. There is no
//! `pre_exec` hook anywhere: the workspace forbids `unsafe`.

pub mod expand;
pub mod resolve;
pub mod selfcheck;
pub mod spec;

#[cfg(target_os = "linux")]
mod apt;
#[cfg(target_os = "linux")]
mod apt_ns;
#[cfg(target_os = "linux")]
pub mod landlock;
#[cfg(target_os = "linux")]
pub mod seccomp;

#[cfg(target_os = "linux")]
mod linux;

use std::path::Path;
use std::process::ExitCode;

use crate::proto::SpawnId;

/// `andromeda-sandbox killall <uid> <gid>`: as `uid`, kill every process
/// that identity may signal. Linux only.
pub fn killall(uid: u32, gid: u32) -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        linux::killall(uid, gid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (uid, gid);
        eprintln!("andromeda-sandbox: killall is only available on Linux");
        ExitCode::from(spec::EXIT_LAUNCH_FAILED)
    }
}

/// Run the launcher's root mode for the apt channel (T06 §4.4.3): the
/// spec `<id>.apt.json` in `dir`. Returns only when launching failed.
pub fn run_apt(dir: &Path, id: &SpawnId) -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        apt::run(dir, id)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (dir, id);
        eprintln!("andromeda-sandbox: the launcher is only available on Linux");
        ExitCode::from(spec::EXIT_LAUNCH_FAILED)
    }
}

/// The apt channel's namespace init (T06-18): `andromeda-sandbox run
/// --apt-init <id>`, started by the launcher's root mode as pid 1 of a new
/// PID namespace, with the spec on standard input.
pub fn run_apt_init(id: &SpawnId) -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        apt::run_init(id)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = id;
        eprintln!("andromeda-sandbox: the launcher is only available on Linux");
        ExitCode::from(spec::EXIT_LAUNCH_FAILED)
    }
}

/// Run the launcher for `id` with the spec and status files in `dir`.
/// Returns only when launching failed; the exit code is 125, 126 or 127.
pub fn run(dir: &Path, id: &SpawnId) -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        linux::run(dir, id)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (dir, id);
        eprintln!("andromeda-sandbox: the launcher is only available on Linux");
        ExitCode::from(spec::EXIT_LAUNCH_FAILED)
    }
}
