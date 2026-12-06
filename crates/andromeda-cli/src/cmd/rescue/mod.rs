//! `andromeda rescue` (T10 §4.8, F07; T10-17 part 1): what can be done
//! when andromedad cannot.
//!
//! The mode, in T10 §4.8's order:
//! 1. not root: only `rescue status`, read through the socket;
//! 2. `GET /v2/health` within 2 s answers: online mode, every step through
//!    the endpoints;
//! 3. no answer: `kernel/.lock` taken without waiting. Taken: direct mode,
//!    on the state volume itself. Held: andromedad is there but does not
//!    answer; rescue says so and stops (no way to force past it). Missing:
//!    andromedad never started on this volume; rescue does not create the
//!    lock file (as root it would keep andromedad from opening it).
//!
//! Part 1 has `status`, `audit-verify`, `clear-stop` and
//! `clear-safe-mode`; `rollback`, `reset-routes`, `fix-perms`,
//! `restore-backup`, `factory-reset` and the menu come later (T10-17).
//! Every step that changes the volume first appends `rescue.invoked` to
//! the audit log through T03's offline interface; when that cannot be
//! written the step is not taken, unless `--without-audit` (then the
//! record goes to `logs/rescue.log`).

mod direct;
mod online;

use std::path::{Path, PathBuf};
use std::time::Duration;

use andromeda_core::paths::{InstallLayout, Paths, PathsConfig, install_layout};

use super::Context;
use crate::client::Method;
use crate::failure::{CliError, exit};
use crate::messages::{Msg, RescueMsg};
use crate::output::{Output, sanitize_line};

/// How long the health probe may take (T10 §4.8).
const PROBE: Duration = Duration::from_secs(2);

#[derive(Debug, clap::Subcommand)]
pub(crate) enum RescueCommand {
    /// The state volume and what andromedad last said: generation, stop,
    /// safe mode, permissions, space, the last audit records.
    Status,
    /// Verify the audit log's hash chain (read-only).
    AuditVerify,
    /// Lift the emergency stop (`kernel/stopped`, `kernel/stopped.resuming`).
    ClearStop(Audited),
    /// Remove the safe-mode marker (F07 §5.1).
    ClearSafeMode(Audited),
}

#[derive(Debug, clap::Args)]
pub(crate) struct Audited {
    /// Go on even when `rescue.invoked` cannot be written to the audit
    /// log; the record goes to `logs/rescue.log` instead.
    #[arg(long)]
    without_audit: bool,
}

/// Where rescue works.
enum Mode {
    Online,
    Direct(Box<Paths>),
}

pub(crate) fn run(context: &Context, command: Option<&RescueCommand>) -> Result<(), CliError> {
    let output = context.output;
    let command = command.unwrap_or(&RescueCommand::Status);
    let root = as_root();
    let answers = context
        .client()
        .exchange(Method::Get, "/v2/health", None, PROBE)
        .is_ok();
    if !root {
        return match (command, answers) {
            (RescueCommand::Status, true) => online::status(context),
            _ => Err(failed(output, exit::PRINCIPAL, RescueMsg::NeedsRoot)),
        };
    }
    let mode = if answers {
        Mode::Online
    } else {
        let paths = volume(output)?;
        direct::probe(output, &paths)?;
        Mode::Direct(Box::new(paths))
    };
    match (mode, command) {
        (Mode::Online, RescueCommand::Status) => online::status(context),
        (Mode::Online, RescueCommand::ClearStop(_)) => super::control::resume(context),
        (Mode::Online, RescueCommand::ClearSafeMode(_)) => super::control::services(
            context,
            &super::control::ServicesCommand::Restart {
                name: "lisa".to_owned(),
            },
        ),
        (Mode::Online, RescueCommand::AuditVerify) => {
            direct::audit_verify(output, &volume(output)?)
        }
        (Mode::Direct(paths), RescueCommand::Status) => direct::status(output, &paths),
        (Mode::Direct(paths), RescueCommand::AuditVerify) => direct::audit_verify(output, &paths),
        (Mode::Direct(paths), RescueCommand::ClearStop(audited)) => {
            direct::clear(output, &paths, direct::Target::Stop, audited.without_audit)
        }
        (Mode::Direct(paths), RescueCommand::ClearSafeMode(audited)) => direct::clear(
            output,
            &paths,
            direct::Target::SafeMode,
            audited.without_audit,
        ),
    }
}

/// Whether this process is root. Debug builds let the tests stand in for
/// root on a volume they own (`ANDROMEDA_TEST_RESCUE_AS_ROOT=1`).
fn as_root() -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("ANDROMEDA_TEST_RESCUE_AS_ROOT").is_some_and(|v| v == "1") {
        return true;
    }
    rustix::process::geteuid().is_root()
}

/// The state volume's paths: the deployment configuration's `[paths]`
/// (`ANDROMEDA_CONFIG`, else the layout's `andromedad.toml`), else the
/// layout's defaults. Only `[paths]` is read.
fn volume(output: Output) -> Result<Paths, CliError> {
    let layout = install_layout().unwrap_or(InstallLayout::LinuxFhs);
    let defaults = Paths::for_layout(&layout).map_err(|e| CliError::runtime(e.to_string()))?;
    let file =
        std::env::var_os("ANDROMEDA_CONFIG").map_or_else(|| defaults.config_file(), PathBuf::from);
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(defaults),
        Err(error) => return Err(config_failed(output, &file, &error.to_string())),
    };
    let table: toml::Table =
        toml::from_str(&text).map_err(|e| config_failed(output, &file, e.message()))?;
    let config: PathsConfig = match table.get("paths") {
        Some(paths) => paths
            .clone()
            .try_into()
            .map_err(|e: toml::de::Error| config_failed(output, &file, e.message()))?,
        None => PathsConfig::default(),
    };
    Paths::resolve(&layout, &config).map_err(|e| config_failed(output, &file, &e.to_string()))
}

fn config_failed(output: Output, file: &Path, error: &str) -> CliError {
    failed(
        output,
        exit::RUNTIME,
        RescueMsg::Config {
            path: sanitize_line(&file.display().to_string()),
            error: sanitize_line(error),
        },
    )
}

fn failed(output: Output, exit: u8, message: RescueMsg) -> CliError {
    CliError {
        exit,
        code: None,
        message: output.render(&Msg::Rescue(message)),
        causes: Vec::new(),
    }
}
