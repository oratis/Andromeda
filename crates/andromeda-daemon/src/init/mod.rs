//! `andromeda-init` (T04 §4.11): PID 1 of the container form, and two
//! subcommands the VM form reuses, `--prepare` (steps 2 and 3, T12 §4.10)
//! and `--apply-apt` (T12 §4.12).
//!
//! | Step | Where |
//! |---|---|
//! | 1 PID 1; root or not | [`main`] |
//! | 2 accounts, 3 directories | [`prepare`] |
//! | apt at the next start | [`apt`] |
//! | 4 helper, 5 `andromedad`, 6 reap and forward, 7 restart, 8 stop | [`pid1`], [`restart`] |
//!
//! Step 5 as root goes through the launcher with the `kernel-daemon`
//! profile (T06 §4.5.2), whose launch spec needs T06-15 (an optional
//! `oom_score_adj` and a kernel account). Until then the real starter
//! refuses that path, init holds, and the container stays up for the
//! operator; without root, `andromedad` is started directly.

pub mod apt;
pub mod pid1;
pub mod prepare;
pub mod restart;

use std::io;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

use andromeda_core::{Executable, InstallLayout, Paths};

use crate::config::{self, Profile, TrustedOwner};
use crate::startup::exit;

/// The real processes.
#[derive(Debug, Clone)]
pub struct BinStarter {
    pub sandbox: PathBuf,
    pub andromedad: PathBuf,
    pub config: PathBuf,
    pub privileged: bool,
}

impl BinStarter {
    /// `None` on a platform that ships no container init.
    #[must_use]
    pub fn new(paths: &Paths, config: PathBuf, privileged: bool) -> Option<Self> {
        Some(Self {
            sandbox: paths.bin(Executable::Sandbox)?,
            andromedad: paths.bin(Executable::Andromedad)?,
            config,
            privileged,
        })
    }
}

fn spawn(cmd: &mut Command) -> io::Result<u32> {
    // Output goes to the container's log; the child is reaped by `pid1`.
    let child = cmd.stdin(Stdio::null()).spawn()?;
    Ok(child.id())
}

impl pid1::Starter for BinStarter {
    fn helper(&self) -> io::Result<u32> {
        spawn(Command::new(&self.sandbox).arg("spawner").env_clear())
    }

    fn daemon(&self) -> io::Result<u32> {
        if self.privileged {
            // T04 §4.11 step 5: never a plain setuid here (supplementary
            // groups need the launcher), and the launcher cannot take the
            // kernel account before T06-15.
            return Err(io::Error::other(
                "starting andromedad as the kernel account goes through `andromeda-sandbox run` with \
                 the kernel-daemon profile, whose launch spec needs T06-15 (not available in this build)",
            ));
        }
        let mut cmd = Command::new(&self.andromedad);
        cmd.arg("--config").arg(&self.config).env_clear();
        for key in ["RUST_LOG", "PATH"] {
            if let Some(v) = std::env::var_os(key) {
                cmd.env(key, v);
            }
        }
        spawn(&mut cmd)
    }
}

fn layout() -> InstallLayout {
    andromeda_core::install_layout().unwrap_or(InstallLayout::LinuxFhs)
}

/// `ANDROMEDA_CONFIG`, else the layout's `andromedad.toml` (00 §6).
fn load() -> Result<config::LoadedConfig, ExitCode> {
    let layout = layout();
    let path = match std::env::var_os("ANDROMEDA_CONFIG") {
        Some(p) => PathBuf::from(p),
        None => match Paths::for_layout(&layout) {
            Ok(paths) => paths.config_file(),
            Err(e) => {
                eprintln!("andromeda-init: {e}");
                return Err(ExitCode::from(exit::CONFIG));
            }
        },
    };
    config::load(&path, TrustedOwner::ROOT, &layout).map_err(|failure| {
        eprintln!("andromeda-init: {failure}");
        ExitCode::from(failure.exit_code)
    })
}

fn prepare_step(loaded: &config::LoadedConfig, container: bool) -> Result<(), ExitCode> {
    let owners = prepare::resolve_owners(
        &loaded.config.accounts,
        &crate::accounts::FileAccountDb::system(),
    )
    .map_err(|e| {
        eprintln!("{e}");
        ExitCode::from(exit::CONFIG)
    })?;
    let layout = prepare::Layout::from_paths(
        &loaded.paths,
        loaded.config.profile == Profile::Gui,
        container,
    );
    match prepare::prepare(&layout, &owners, (0, 0)) {
        Ok(done) => {
            for p in &done.created {
                eprintln!("andromeda-init: created {}", p.display());
            }
            for p in &done.adopted {
                eprintln!(
                    "andromeda-init: took over the empty volume root {}",
                    p.display()
                );
            }
            for p in &done.linked {
                eprintln!("andromeda-init: linked {}", p.display());
            }
            Ok(())
        }
        Err(e) => {
            eprintln!("{e}");
            Err(ExitCode::from(exit::CONFIG))
        }
    }
}

fn apply_apt(paths: &Paths) -> ExitCode {
    match apt::apply(&apt::AptEnv::from_paths(paths)) {
        Ok(report) => {
            if !report.installed.is_empty() {
                eprintln!("andromeda-init: installed {}", report.installed.join(" "));
            }
            for f in &report.failed {
                eprintln!("andromeda-init: could not install {}: {}", f.name, f.error);
            }
            // A failed package never stops the start (T12 §4.12).
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("andromeda-init: --apply-apt: {e}");
            ExitCode::from(exit::DATA)
        }
    }
}

/// The program: `andromeda-init`, `--prepare` or `--apply-apt`.
pub fn main(args: &[String]) -> ExitCode {
    match args {
        [flag] if flag == "--prepare" => {
            let loaded = match load() {
                Ok(l) => l,
                Err(code) => return code,
            };
            match prepare_step(&loaded, false) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => code,
            }
        }
        [flag] if flag == "--apply-apt" => match load() {
            Ok(l) => apply_apt(&l.paths),
            Err(code) => code,
        },
        [] => as_pid1(),
        _ => {
            eprintln!("usage: andromeda-init [--prepare | --apply-apt]");
            ExitCode::from(exit::USAGE)
        }
    }
}

/// Steps 1–8.
fn as_pid1() -> ExitCode {
    if rustix::process::getpid().as_raw_nonzero().get() != 1 {
        eprintln!(
            "andromeda-init: not PID 1; in a VM use `--prepare` and `--apply-apt` from systemd (T12)"
        );
        return ExitCode::from(exit::USAGE);
    }
    let root = rustix::process::geteuid().is_root();
    let loaded = match load() {
        Ok(l) => l,
        Err(code) => return code,
    };
    if root {
        if let Err(code) = prepare_step(&loaded, true) {
            return code;
        }
        // Before the helper and its apt channel (T06 §4.4.3).
        let _ = apply_apt(&loaded.paths);
    } else {
        eprintln!(
            "andromeda-init: not root: no privileged helper, the three principals share one uid \
             (principal_separation = degraded, T04 §4.11)"
        );
    }
    let cfg = pid1::Pid1Config::new(root, loaded.paths.spawner_socket());
    let Some(starter) = BinStarter::new(&loaded.paths, loaded.path.clone(), root) else {
        eprintln!("andromeda-init: this platform has no container init");
        return ExitCode::from(exit::CONFIG);
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("andromeda-init: {e}");
            return ExitCode::from(exit::UNAVAILABLE);
        }
    };
    let code = runtime.block_on(async {
        let stop = async {
            use tokio::signal::unix::{SignalKind, signal};
            let (Ok(mut term), Ok(mut int)) = (
                signal(SignalKind::terminate()),
                signal(SignalKind::interrupt()),
            ) else {
                return std::future::pending().await;
            };
            tokio::select! {
                _ = term.recv() => rustix::process::Signal::TERM,
                _ = int.recv() => rustix::process::Signal::INT,
            }
        };
        let mut log = |event: pid1::Event| eprintln!("andromeda-init: {event:?}");
        pid1::run(&cfg, &starter, stop, &mut log).await
    });
    match code {
        Ok(c) => ExitCode::from(c),
        Err(e) => {
            eprintln!("andromeda-init: {e}");
            ExitCode::from(exit::UNAVAILABLE)
        }
    }
}
