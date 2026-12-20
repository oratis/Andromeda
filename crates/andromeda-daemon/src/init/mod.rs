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
pub mod launch;
pub mod pid1;
pub mod prepare;
pub mod restart;

use std::io;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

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
    /// As root: how `andromedad` is started (step 5 through the launcher);
    /// `None` when the kernel account or the launcher's directory could not
    /// be resolved, and then `andromedad` is never started.
    pub launch: Option<launch::Launch>,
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
            launch: None,
        })
    }

    /// Step 5 as root through the launcher (T06-15), as the kernel
    /// `account`, with the spec and the status FIFO in `dir`
    /// (`Paths::spawner_private_dir`).
    #[must_use]
    pub fn with_launch(mut self, dir: PathBuf, account: launch::KernelAccount) -> Self {
        let mut env = std::collections::BTreeMap::new();
        env.insert("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned());
        if let Some(v) = std::env::var_os("RUST_LOG").and_then(|v| v.into_string().ok()) {
            env.insert("RUST_LOG".to_owned(), v);
        }
        self.launch = Some(launch::Launch {
            sandbox: self.sandbox.clone(),
            dir,
            program: self.andromedad.clone(),
            args: vec!["--config".into(), self.config.clone().into_os_string()],
            env,
            account,
            timeout: launch::LAUNCH_TIMEOUT,
        });
        self
    }
}

fn spawn(cmd: &mut Command) -> io::Result<u32> {
    // Output goes to the container's log; the child is reaped by `pid1`.
    let child = cmd.stdin(Stdio::null()).spawn()?;
    Ok(child.id())
}

impl pid1::Starter for BinStarter {
    fn helper(&self) -> io::Result<u32> {
        // The same deployment file as `andromedad`, so both agree on the
        // socket and the state directory.
        spawn(
            Command::new(&self.sandbox)
                .arg("spawner")
                .arg("--config")
                .arg(&self.config)
                .env_clear(),
        )
    }

    fn daemon(&self) -> io::Result<u32> {
        if self.privileged {
            // T04 §4.11 step 5: never a plain setuid here; the launcher sets
            // the groups, drops every capability and checks the identity.
            return match &self.launch {
                Some(l) => l.run(),
                None => Err(io::Error::other(
                    "the kernel account or the launcher's directory is not known: \
                     andromedad is not started (see the earlier error)",
                )),
            };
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

fn owners(loaded: &config::LoadedConfig) -> Result<prepare::Owners, ExitCode> {
    prepare::resolve_owners(
        &loaded.config.accounts,
        &crate::accounts::FileAccountDb::system(),
    )
    .map_err(|e| {
        eprintln!("{e}");
        ExitCode::from(exit::CONFIG)
    })
}

/// Steps 2–3 with these owners; `root` owns the root-only directories.
fn prepare_step(
    loaded: &config::LoadedConfig,
    owners: &prepare::Owners,
    root: (u32, u32),
    container: bool,
) -> Result<(), ExitCode> {
    let layout = prepare::Layout::from_paths(
        &loaded.paths,
        loaded.config.profile == Profile::Gui,
        container,
    );
    match prepare::prepare(&layout, owners, root) {
        Ok(done) => {
            for p in &done.created {
                eprintln!("andromeda-init: created {}", p.display());
            }
            for p in &done.adopted {
                // A volume root or the tool account's home: both only when empty.
                eprintln!(
                    "andromeda-init: took over the empty directory {}",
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

fn apply_apt(env: &apt::AptEnv) -> ExitCode {
    match apt::apply(env) {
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
            match load().and_then(|l| {
                let o = owners(&l)?;
                prepare_step(&l, &o, (0, 0), false)
            }) {
                Ok(()) => ExitCode::SUCCESS,
                Err(code) => code,
            }
        }
        [flag] if flag == "--apply-apt" => match load().and_then(|l| Ok((owners(&l)?, l))) {
            Ok((o, l)) => apply_apt(&apt::AptEnv::new(&l.paths, &l.config, Some(o.kernel.0))),
            Err(code) => code,
        },
        [] => as_pid1(),
        _ => {
            eprintln!("usage: andromeda-init [--prepare | --apply-apt]");
            ExitCode::from(exit::USAGE)
        }
    }
}

/// Linux: nothing init starts inherits a capability through `exec` or a
/// UID change. A runtime that fills the inheritable set (Docker and
/// containerd before CVE-2022-24769's fix) would otherwise hand it to
/// `andromedad`, whose identity check then fails; the ambient set too.
///
/// # Errors
/// The sets cannot be changed.
pub fn clear_inherited_capabilities() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use rustix::thread::{
            CapabilitySet, capabilities, clear_ambient_capability_set, set_capabilities,
        };
        let mut sets = capabilities(None)?;
        sets.inheritable = CapabilitySet::empty();
        set_capabilities(None, sets)?;
        clear_ambient_capability_set()?;
    }
    Ok(())
}

/// Steps 1–8.
fn as_pid1() -> ExitCode {
    if rustix::process::getpid().as_raw_nonzero().get() != 1 {
        eprintln!(
            "andromeda-init: not PID 1; in a VM use `--prepare` and `--apply-apt` from systemd (T12)"
        );
        return ExitCode::from(exit::USAGE);
    }
    if let Err(e) = clear_inherited_capabilities() {
        eprintln!("andromeda-init: cannot clear the inheritable and ambient capabilities: {e}");
        return ExitCode::from(exit::UNAVAILABLE);
    }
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
    runtime.block_on(pid1_main())
}

async fn pid1_main() -> ExitCode {
    use rustix::process::Signal;
    use tokio::signal::unix::{SignalKind, signal};
    // First: PID 1 ignores TERM and INT unless it handles them, and
    // `docker stop` would end in KILL, maybe in the middle of dpkg.
    let (mut term, mut int) = match (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        (Ok(t), Ok(i)) => (t, i),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("andromeda-init: cannot handle TERM and INT: {e}");
            return ExitCode::from(exit::UNAVAILABLE);
        }
    };
    let root = rustix::process::geteuid().is_root();
    let loaded = match load() {
        Ok(l) => l,
        Err(code) => return code,
    };
    // Steps 2–3 and the apt replay run off the async thread; a stop ends
    // the running apt group and init with it.
    let stop = Arc::new(AtomicBool::new(false));
    let prepared = {
        let loaded = loaded.clone();
        let stop = Arc::clone(&stop);
        tokio::task::spawn_blocking(move || prepare_and_apply(&loaded, root, &stop))
    };
    tokio::pin!(prepared);
    let prepared_or_signal = tokio::select! {
        r = &mut prepared => match r {
            Ok(Ok(kernel_uid)) => Ok(kernel_uid),
            Ok(Err(code)) => return code,
            Err(_) => return ExitCode::from(exit::UNAVAILABLE),
        },
        _ = term.recv() => Err(Signal::TERM),
        _ = int.recv() => Err(Signal::INT),
    };
    let kernel_uid = match prepared_or_signal {
        Ok(uid) => uid,
        Err(sig) => {
            eprintln!("andromeda-init: stopping before the start ({sig:?})");
            stop.store(true, Ordering::SeqCst);
            let _ = prepared.await;
            return ExitCode::from(u8::try_from(128 + sig.as_raw()).unwrap_or(1));
        }
    };
    // The helper hands its socket to the kernel account (T06 §4.2 step 8).
    let cfg = pid1::Pid1Config::new(
        root,
        loaded.config.spawner_socket(&loaded.paths),
        kernel_uid,
    );
    let Some(mut starter) = BinStarter::new(&loaded.paths, loaded.path.clone(), root) else {
        eprintln!("andromeda-init: this platform has no container init");
        return ExitCode::from(exit::CONFIG);
    };
    if root {
        let account = launch::kernel_account(
            &crate::accounts::FileAccountDb::system(),
            &loaded.config.accounts.kernel,
        );
        match (loaded.paths.spawner_private_dir(), account) {
            (Some(dir), Ok(account)) => starter = starter.with_launch(dir.to_owned(), account),
            (None, _) => eprintln!("andromeda-init: no launcher directory on this platform"),
            (_, Err(e)) => eprintln!("andromeda-init: the kernel account: {e}"),
        }
    }
    let stop = async move {
        tokio::select! {
            _ = term.recv() => Signal::TERM,
            _ = int.recv() => Signal::INT,
        }
    };
    let mut log = |event: pid1::Event| eprintln!("andromeda-init: {event:?}");
    match pid1::run(&cfg, &starter, stop, &mut log).await {
        Ok(c) => ExitCode::from(c),
        Err(e) => {
            eprintln!("andromeda-init: {e}");
            ExitCode::from(exit::UNAVAILABLE)
        }
    }
}

/// Steps 2–3, then the apt replay (as root); without root, the
/// directories for one shared uid (the principals are not separated).
/// Returns the kernel account's uid.
fn prepare_and_apply(
    loaded: &config::LoadedConfig,
    root: bool,
    stop: &Arc<AtomicBool>,
) -> Result<u32, ExitCode> {
    if root {
        let o = owners(loaded)?;
        prepare_step(loaded, &o, (0, 0), true)?;
        // Before the helper and its apt channel (T06 §4.4.3).
        let mut env = apt::AptEnv::new(&loaded.paths, &loaded.config, Some(o.kernel.0));
        env.stop = Arc::clone(stop);
        let _ = apply_apt(&env);
        Ok(o.kernel.0)
    } else {
        eprintln!(
            "andromeda-init: not root: no privileged helper, the three principals share one uid \
             (principal_separation = degraded, T04 §4.11)"
        );
        let me = (
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        );
        prepare_step(loaded, &prepare::Owners::single(me), me, true)?;
        Ok(me.0)
    }
}
