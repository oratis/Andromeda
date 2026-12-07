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
//! Before it opens anything on the volume, rescue becomes the kernel
//! account (`[accounts] kernel`): the volume's directories are that
//! account's, and root working there by path could be led anywhere by a
//! link (#319 review). `andromedad --check` (status) runs as root first.
//! The lock is held until exit.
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
mod perms;
mod restore;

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
    /// Put `kernel/`'s owners and modes back to what andromedad accepts
    /// (00 §3.3): lists the changes, then asks (`--yes` skips).
    FixPerms(FixPerms),
    /// Undo committed migrations down to schema NAME (default VERSION − 1),
    /// from the pre-migration backup (F07 §4.5; direct mode only).
    RestoreBackup(RestoreBackup),
}

#[derive(Debug, clap::Args)]
pub(crate) struct RestoreBackup {
    /// The schema to go back to.
    #[arg(value_name = "NAME")]
    target: Option<u32>,
    #[command(flatten)]
    audited: Audited,
}

#[derive(Debug, clap::Args)]
pub(crate) struct FixPerms {
    /// List the changes only.
    #[arg(long)]
    dry_run: bool,
    #[command(flatten)]
    audited: Audited,
}

#[derive(Debug, clap::Args)]
pub(crate) struct Audited {
    /// Go on even when `rescue.invoked` cannot be written to the audit
    /// log; the record goes to `logs/rescue.log` instead.
    #[arg(long)]
    without_audit: bool,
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
    if answers {
        return match command {
            RescueCommand::Status => online::status(context),
            RescueCommand::ClearStop(_) => super::control::resume(context),
            RescueCommand::ClearSafeMode(_) => online::clear_safe_mode(context),
            // andromedad running means its own check passed (T10 §4.8).
            RescueCommand::FixPerms(_) => output.line(&Msg::Rescue(RescueMsg::PermsOnline)),
            RescueCommand::RestoreBackup(_) => {
                Err(failed(output, exit::CONFLICT, RescueMsg::RestoreOnline))
            }
            RescueCommand::AuditVerify => {
                let volume = volume(output)?;
                become_kernel(output, &volume.account)?;
                direct::audit_verify(output, &volume.paths)
            }
        };
    }
    let volume = volume(output)?;
    // The one step that stays root: it changes owners, by descriptor only.
    if let RescueCommand::FixPerms(fix) = command {
        return perms::fix(
            output,
            &volume.paths,
            &volume.account,
            fix.dry_run,
            fix.audited.without_audit,
            context.yes,
        );
    }
    // As root, before rescue becomes the kernel account.
    let check = matches!(command, RescueCommand::Status)
        .then(|| crate::cmd::doctor::andromedad_check(&volume.paths))
        .flatten();
    become_kernel(output, &volume.account)?;
    let paths = &volume.paths;
    // Held until exit; a step that changes the volume hands it to its
    // audited lock (T03-15's `OfflineAudit`), which holds it until exit.
    let lock = direct::probe(output, paths)?;
    match command {
        RescueCommand::Status => direct::status(output, paths, lock.is_some(), check),
        RescueCommand::AuditVerify => direct::audit_verify(output, paths),
        RescueCommand::ClearStop(audited) => {
            drop(lock);
            direct::clear(output, paths, direct::Target::Stop, audited.without_audit)
        }
        RescueCommand::ClearSafeMode(audited) => {
            drop(lock);
            direct::clear(
                output,
                paths,
                direct::Target::SafeMode,
                audited.without_audit,
            )
        }
        RescueCommand::RestoreBackup(args) => {
            drop(lock);
            restore::restore(
                output,
                paths,
                args.target,
                args.audited.without_audit,
                context.yes,
            )
        }
        RescueCommand::FixPerms(_) => unreachable!("handled above"),
    }
}

/// The account rescue works on the volume as.
struct Account {
    name: String,
    uid: u32,
    gid: u32,
}

/// Rescue works on the state volume as the kernel account, never as root
/// (#319 review): the volume's directories are the kernel account's, and
/// root acting there by path could be led anywhere by a link. Done before
/// anything on the volume is opened; the process is single-threaded here,
/// so the switch (per thread on Linux) holds for all of it.
fn become_kernel(output: Output, account: &Account) -> Result<(), CliError> {
    if rustix::process::geteuid().as_raw() == account.uid {
        return Ok(());
    }
    let refused = |error: String| {
        failed(
            output,
            exit::RUNTIME,
            RescueMsg::CannotSwitch {
                account: sanitize_line(&account.name),
                error: sanitize_line(&error),
            },
        )
    };
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Gid, Uid};
        let (uid, gid) = (Uid::from_raw(account.uid), Gid::from_raw(account.gid));
        rustix::thread::set_thread_groups(&[gid])
            .and_then(|()| rustix::thread::set_thread_res_gid(gid, gid, gid))
            .and_then(|()| rustix::thread::set_thread_res_uid(uid, uid, uid))
            .map_err(|e| refused(e.to_string()))?;
        if rustix::process::geteuid().as_raw() != account.uid {
            return Err(refused("the switch did not hold".to_owned()));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(refused(format!(
            "direct mode needs Linux to become uid {} gid {}",
            account.uid, account.gid
        )))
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

/// The state volume and the kernel account.
struct Volume {
    paths: Paths,
    account: Account,
}

/// The state volume's paths and the kernel account: the deployment
/// configuration's `[paths]` and `[accounts] kernel` (`ANDROMEDA_CONFIG`,
/// else the layout's `andromedad.toml`), else the layout's defaults and
/// `andromeda`. Only those are read. The account comes from `/etc/passwd`.
fn volume(output: Output) -> Result<Volume, CliError> {
    let layout = install_layout().unwrap_or(InstallLayout::LinuxFhs);
    let defaults = Paths::for_layout(&layout).map_err(|e| CliError::runtime(e.to_string()))?;
    let file =
        std::env::var_os("ANDROMEDA_CONFIG").map_or_else(|| defaults.config_file(), PathBuf::from);
    let table: toml::Table = match std::fs::read_to_string(&file) {
        Ok(text) => toml::from_str(&text).map_err(|e| config_failed(output, &file, e.message()))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => toml::Table::new(),
        Err(error) => return Err(config_failed(output, &file, &error.to_string())),
    };
    let config: PathsConfig = match table.get("paths") {
        Some(paths) => paths
            .clone()
            .try_into()
            .map_err(|e: toml::de::Error| config_failed(output, &file, e.message()))?,
        None => PathsConfig::default(),
    };
    let paths = Paths::resolve(&layout, &config)
        .map_err(|e| config_failed(output, &file, &e.to_string()))?;
    let name = table
        .get("accounts")
        .and_then(|a| a.get("kernel"))
        .and_then(toml::Value::as_str)
        .unwrap_or("andromeda")
        .to_owned();
    let account = account(&name).ok_or_else(|| {
        failed(
            output,
            exit::RUNTIME,
            RescueMsg::UnknownAccount {
                account: sanitize_line(&name),
            },
        )
    })?;
    Ok(Volume { paths, account })
}

/// `name`'s uid and primary gid from `/etc/passwd`. Debug builds standing
/// in for root (`ANDROMEDA_TEST_RESCUE_AS_ROOT`) are the account themselves.
fn account(name: &str) -> Option<Account> {
    #[cfg(debug_assertions)]
    if std::env::var_os("ANDROMEDA_TEST_RESCUE_AS_ROOT").is_some_and(|v| v == "1") {
        return Some(Account {
            name: name.to_owned(),
            uid: rustix::process::geteuid().as_raw(),
            gid: rustix::process::getegid().as_raw(),
        });
    }
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        (fields.first() == Some(&name)).then_some(())?;
        Some(Account {
            name: name.to_owned(),
            uid: fields.get(2)?.parse().ok()?,
            gid: fields.get(3)?.parse().ok()?,
        })
    })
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
