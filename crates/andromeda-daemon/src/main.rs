use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use andromeda_core::CapabilityKeyring;
use andromeda_core::paths::v1::{DEV_STATE_DIR, DEV_TOKEN_PATH};
use andromeda_daemon::Authenticator;
use andromeda_policy::PolicyEngine;
use andromeda_runtime::{CapabilityAdmission, FileTaskStore, TaskService};
use clap::Parser;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "andromedad", about = "Andromeda durable task control plane")]
struct Args {
    /// v2 deployment configuration (T04 §4.2). Defaults to the platform path.
    ///
    /// Selects the v2 control plane: with `--check` only the checks run,
    /// otherwise the v2 startup sequence (T04 §4.3). Also taken from
    /// `ANDROMEDA_CONFIG` (00 §6). Without either the v0.1 task API below
    /// starts as before.
    #[arg(long, env = "ANDROMEDA_CONFIG")]
    config: Option<PathBuf>,
    /// Check the deployment configuration and the state volume, print the
    /// result and exit without starting any service.
    #[arg(long)]
    check: bool,
    #[arg(long, env = "ANDROMEDA_LISTEN", default_value = "127.0.0.1:7777")]
    listen: SocketAddr,
    #[arg(long, env = "ANDROMEDA_STATE_DIR", default_value = DEV_STATE_DIR)]
    state_dir: PathBuf,
    /// File holding the local API bearer token.
    ///
    /// Generated on first start if absent, with mode 0600 in a directory that
    /// must already grant nothing to group or other. There is no flag to serve
    /// without it: the API router cannot be built without an
    /// [`Authenticator`], so a missing or unusable token file is a startup
    /// failure, never a downgrade to anonymous access.
    ///
    /// The shipped unit points this at the token inside systemd's private runtime directory.
    #[arg(
        long,
        env = "ANDROMEDA_AUTH_TOKEN_FILE",
        default_value = DEV_TOKEN_PATH
    )]
    auth_token_file: PathBuf,
    /// JSON file mapping capability issuer key ids to ed25519 verifying keys
    /// in hex: `{"issuer-2026": "<64 hex chars>"}`.
    ///
    /// When supplied, every capability offered at task creation or grant must
    /// carry a signature that verifies against one of these keys. When absent,
    /// unsigned capabilities are accepted — the v0 posture, which the daemon
    /// warns about at startup and reports on `/healthz`, because no component
    /// in this repository issues capabilities yet.
    #[arg(long, env = "ANDROMEDA_CAPABILITY_KEYRING")]
    capability_keyring: Option<PathBuf>,
    /// Permit binding to a non-loopback address. The API has no
    /// authentication, so this exposes every task, plan, and capability to
    /// that network; only meaningful inside an already-isolated network
    /// namespace.
    ///
    /// The boolish value parser accepts the documented
    /// `ANDROMEDA_ALLOW_NON_LOOPBACK=1` (as well as `true`/`yes`/`on`);
    /// clap's default bool parser would reject everything but the literals
    /// `true`/`false` and abort startup with a usage error.
    #[arg(
        long,
        env = "ANDROMEDA_ALLOW_NON_LOOPBACK",
        default_value_t = false,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    allow_non_loopback: bool,
}

/// Runs the daemon, reporting a startup failure as a *readable* message.
///
/// `fn main() -> Result<_, _>` would print the error's `Debug`, not its
/// `Display` — so a permission refusal surfaced as
/// `TooPermissive { path: "...", mode: 488 }`: the octal mode rendered in
/// decimal, and none of the guidance the error type carefully spells out. Every
/// startup error here exists to tell an operator what to change, so `main`
/// prints `Display` and walks the `source()` chain instead.
#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args = Args::parse();
    if args.check || args.config.is_some() {
        // On the heap: the kernel's future is too large for this frame.
        return Box::pin(v2(&args)).await;
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    match run(args).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("{error}");
            let mut source = error.source();
            while let Some(cause) = source {
                tracing::error!("  caused by: {cause}");
                source = cause.source();
            }
            std::process::ExitCode::FAILURE
        }
    }
}

/// The v2 entry point. Startup failures go to stderr in the F07 §3.5 shape.
async fn v2(args: &Args) -> std::process::ExitCode {
    use andromeda_daemon::startup::exit;
    let layout = andromeda_core::install_layout()
        // Development hosts without a system layout check against the Linux defaults.
        .unwrap_or(andromeda_core::InstallLayout::LinuxFhs);
    let config = match &args.config {
        Some(path) => path.clone(),
        None => match andromeda_core::Paths::for_layout(&layout) {
            Ok(paths) => paths.config_file(),
            Err(error) => {
                eprintln!("andromedad: {error}");
                return std::process::ExitCode::from(exit::CONFIG);
            }
        },
    };
    if !args.check {
        tracing_subscriber::fmt()
            .with_env_filter(
                EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
            )
            .with_writer(std::io::stderr)
            .init();
        // Before the start counts itself (step 8): until the handlers are
        // there, a TERM ends the process as a crash would.
        let stop = StopSignal::install();
        let env = andromeda_daemon::boot::BootEnv {
            layout,
            config_owner: andromeda_daemon::config::TrustedOwner::ROOT,
            accounts: Box::new(andromeda_daemon::accounts::FileAccountDb::system()),
            uid: rustix::process::geteuid().as_raw(),
            now: chrono::Utc::now(),
        };
        let result = match andromeda_daemon::boot::boot_unless_stopped(
            &config,
            env,
            andromeda_daemon::boot::StartRollback::ask_first(),
            stop.clone().wait(),
            andromeda_daemon::boot::STOPPED_START_GRACE,
        )
        .await
        {
            Ok(Some(mut kernel)) => {
                // Step 14 tells systemd it is ready (T12: `Type=notify`).
                kernel.notify_socket = std::env::var_os("NOTIFY_SOCKET");
                kernel.serve(stop.wait()).await
            }
            Ok(None) => Ok(()),
            Err(failure) => Err(failure),
        };
        return match result {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(failure) => {
                eprintln!("{failure}");
                std::process::ExitCode::from(failure.exit_code)
            }
        };
    }
    match andromeda_daemon::check::run(
        &config,
        andromeda_daemon::config::TrustedOwner::ROOT,
        &layout,
        Box::new(andromeda_daemon::accounts::FileAccountDb::system()),
    ) {
        Ok(report) => {
            println!("{report}");
            std::process::ExitCode::SUCCESS
        }
        Err(failure) => {
            eprintln!("{failure}");
            std::process::ExitCode::from(failure.exit_code)
        }
    }
}

async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    andromeda_daemon::ensure_loopback_bind(args.listen, args.allow_non_loopback)?;
    if !args.listen.ip().to_canonical().is_loopback() {
        warn!(
            listen = %args.listen,
            "binding beyond loopback with ANDROMEDA_ALLOW_NON_LOOPBACK; the task API is \
             reachable from this network and is protected only by the local bearer token"
        );
    }
    // Built before the store and before the listener: if the token cannot be
    // established, the daemon must not reach a state where it could serve.
    let authenticator = Authenticator::from_token_file(&args.auth_token_file)?;
    let admission = load_admission(args.capability_keyring.as_deref())?;
    let store = FileTaskStore::open(&args.state_dir)?;
    let service = TaskService::new(store, PolicyEngine::default(), admission);
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    info!(
        listen = %args.listen,
        state_dir = %args.state_dir.display(),
        auth_token_file = %args.auth_token_file.display(),
        capability_admission = service.admission().mode_name(),
        "task service ready; every request requires Authorization: Bearer <token from \
         auth_token_file>"
    );
    axum::serve(listener, andromeda_daemon::app(service, authenticator))
        .with_graceful_shutdown(StopSignal::install().wait())
        .await?;
    Ok(())
}

/// Resolves the capability admission policy from an optional keyring file.
///
/// Absent file means the v0 posture: capabilities are accepted unsigned. That
/// is warned about loudly rather than silently defaulted, because it is the
/// posture in which a caller still mints its own grants (security review #3).
fn load_admission(
    keyring_path: Option<&std::path::Path>,
) -> Result<CapabilityAdmission, Box<dyn std::error::Error>> {
    let Some(path) = keyring_path else {
        warn!(
            "no capability keyring configured: capabilities are accepted UNSIGNED, so a caller \
             still issues its own grants. Pass --capability-keyring once a trusted issuer exists."
        );
        return Ok(CapabilityAdmission::unsigned_for_development());
    };
    let contents = std::fs::read_to_string(path).map_err(|error| {
        format!(
            "could not read capability keyring {}: {error}",
            path.display()
        )
    })?;
    let entries: BTreeMap<String, String> = serde_json::from_str(&contents).map_err(|error| {
        format!(
            "capability keyring {} must be a JSON object of {{\"key_id\": \"<64 hex chars>\"}}: \
             {error}",
            path.display()
        )
    })?;
    let keyring = CapabilityKeyring::from_hex_entries(entries)?;
    let key_ids: Vec<String> = keyring.key_ids().map(str::to_owned).collect();
    // `require_signed` rejects an empty keyring, so a typo that parses to `{}`
    // is a startup failure rather than a daemon that refuses every request
    // while looking hardened.
    let admission = CapabilityAdmission::require_signed(keyring)?;
    info!(
        keyring = %path.display(),
        trusted_key_ids = ?key_ids,
        "capability signatures are REQUIRED; unsigned or untrusted grants are refused"
    );
    Ok(admission)
}

/// A stop asked for with Ctrl+C or, on Unix, SIGTERM. One that arrives
/// before anyone waits for it is kept, so none is lost between the start's
/// steps.
#[derive(Clone)]
struct StopSignal(tokio::sync::watch::Receiver<bool>);

impl StopSignal {
    /// Installs the handlers now, in the runtime this runs in.
    ///
    /// A failure to install one must not shut the daemon down: it is
    /// logged, and without any the daemon runs until it is killed
    /// externally.
    fn install() -> Self {
        let (stop, stopped) = tokio::sync::watch::channel(false);
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            for (name, kind) in [
                ("SIGTERM", SignalKind::terminate()),
                ("SIGINT", SignalKind::interrupt()),
            ] {
                match signal(kind) {
                    Ok(mut signals) => {
                        let stop = stop.clone();
                        tokio::spawn(async move {
                            signals.recv().await;
                            stop.send_replace(true);
                        });
                    }
                    Err(error) => {
                        tracing::error!(%error, "failed to install the {name} handler");
                    }
                }
            }
        }
        #[cfg(not(unix))]
        tokio::spawn(async move {
            match tokio::signal::ctrl_c().await {
                Ok(()) => {
                    stop.send_replace(true);
                }
                Err(error) => tracing::error!(%error, "failed to install the Ctrl+C handler"),
            }
        });
        Self(stopped)
    }

    /// Completes once a stop was asked for; never without a handler.
    async fn wait(mut self) {
        if self.0.wait_for(|stop| *stop).await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A TERM that arrives while nobody waits yet (the start is running)
    /// is found by whoever waits next, and by everyone who does. Were the
    /// handler not installed from the start, it would end this process.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_stop_signal_during_the_start_is_kept() {
        use rustix::process::{Signal, getpid, kill_process};
        let stop = StopSignal::install();
        let early = tokio::time::timeout(std::time::Duration::from_millis(50), stop.clone().wait());
        assert!(early.await.is_err(), "nothing was asked yet");
        kill_process(getpid(), Signal::TERM).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        for _ in 0..2 {
            tokio::time::timeout(std::time::Duration::from_secs(10), stop.clone().wait())
                .await
                .expect("the signal is kept");
        }
    }

    /// Sentinel that marks the re-executed child process of the env test.
    const CHILD_SENTINEL: &str = "ANDROMEDA_TASKD_BOOLISH_ENV_CHILD";

    /// Regression guard: `ANDROMEDA_ALLOW_NON_LOOPBACK=1` (the value the
    /// startup error message documents) must parse as `true` instead of
    /// aborting with a clap usage error.
    ///
    /// clap reads environment variables from the real process environment,
    /// and `std::env::set_var` is unsafe in edition 2024 (this workspace
    /// forbids unsafe code), so the test re-executes itself as a child
    /// process with the variable set and performs the assertion there. A
    /// single test owns the variable, so there are no env races.
    #[test]
    fn allow_non_loopback_env_accepts_boolish_values() {
        if std::env::var_os(CHILD_SENTINEL).is_some() {
            // Child: ANDROMEDA_ALLOW_NON_LOOPBACK=1 is present.
            let args = Args::try_parse_from(["andromedad"])
                .expect("ANDROMEDA_ALLOW_NON_LOOPBACK=1 must parse, not abort startup");
            assert!(args.allow_non_loopback, "env value 1 must mean true");
            return;
        }

        // Parent: the variable is absent, so the flag must default to false.
        let args = Args::try_parse_from(["andromedad"]).expect("defaults must parse");
        assert!(!args.allow_non_loopback, "flag must default to false");

        let status = std::process::Command::new(std::env::current_exe().expect("test binary path"))
            .args([
                "tests::allow_non_loopback_env_accepts_boolish_values",
                "--exact",
            ])
            .env(CHILD_SENTINEL, "1")
            .env("ANDROMEDA_ALLOW_NON_LOOPBACK", "1")
            .status()
            .expect("re-run test binary");
        assert!(status.success(), "child assertion failed: {status}");
    }
}
