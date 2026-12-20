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
//! Direct mode takes `kernel/.lock` as root with T03-15's
//! `VolumeLock` and holds it until exit; everything it then does on the
//! volume runs through `VolumeLock::as_owner`, on a thread that dropped
//! to `kernel/`'s owner, the kernel account, for good (#319 review): the
//! volume's directories are that account's, and root working there by
//! path could be led anywhere by a link. `andromedad --check` (status) runs
//! as root, before. Where there is no lock to go through (online
//! `audit-verify`, a volume without a lock file) the reads run the same
//! way as `[accounts] kernel`. A kernel account that is root is refused.
//!
//! `rescue fix-perms` is the one step that stays root (it changes owners,
//! by descriptor only), with its `rescue.invoked` still written as the
//! kernel account.
//!
//! It has `status`, `audit-verify`, `clear-stop`, `clear-safe-mode`,
//! `fix-perms`, `restore-backup`, `factory-reset`, `rollback` and
//! `reset-routes`. The steps on the capability store (`rollback`,
//! `reset-routes`, `factory-reset --level harness|lisa`) go through T08's
//! offline entry points in direct mode ([`store`]); online, `rollback` and
//! `factory-reset --level harness` are `POST /v2/generations/rollback`.
//! The menu comes later (T10-17).
//! Every step that changes the volume first appends `rescue.invoked` to
//! the audit log through T03's offline interface; when that cannot be
//! written the step is not taken, unless `--without-audit` (then the
//! record goes to `logs/rescue.log`).

mod direct;
mod online;
mod perms;
mod reset;
mod restore;
mod routes;
mod store;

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

/// `rescue audit-verify`'s options.
#[derive(Debug, clap::Args)]
pub(crate) struct AuditVerify {
    /// Also verify every session log, open and closed, end to end: the
    /// chain, the fold and every envelope's signature (T03 §4.3.5).
    #[arg(long)]
    sessions: bool,
}

#[derive(Debug, clap::Subcommand)]
pub(crate) enum RescueCommand {
    /// The state volume and what andromedad last said: generation, stop,
    /// safe mode, permissions, space, the last audit records.
    Status,
    /// Verify the audit log's hash chain (read-only); with `--sessions`,
    /// every session log as well.
    AuditVerify(AuditVerify),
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
    /// Back to the factory state at a level (F07 §3.8): `harness` (the
    /// capability overlay), `lisa` (LISA's memory and sessions) or `all`
    /// (a first start; the audit log stays).
    FactoryReset(FactoryReset),
    /// Activate an earlier generation's content as a new generation (T08
    /// §4.10). In direct mode no package step runs and nothing verifies it.
    Rollback(Rollback),
    /// A new generation whose model providers and routes are the factory's
    /// (F07 §3.1): directly, or online through a change andromedad applies.
    ResetRoutes(Audited),
}

#[derive(Debug, clap::Args)]
pub(crate) struct Rollback {
    #[command(flatten)]
    to: RollbackTo,
    #[command(flatten)]
    audited: Audited,
}

#[derive(Debug, clap::Args)]
#[group(required = true, multiple = false)]
pub(crate) struct RollbackTo {
    /// The generation marked good (`generations/good`).
    #[arg(long)]
    last_good: bool,
    /// The generation whose content becomes current again.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
    to: Option<u64>,
}

impl RollbackTo {
    /// The target clap's group guarantees; never a silent `--last-good`
    /// (#373 review): without one, a usage error.
    fn target(&self, output: Output) -> Result<store::Target, CliError> {
        if self.last_good {
            return Ok(store::Target::LastGood);
        }
        self.to
            .and_then(|n| andromeda_core::GenerationId::new(n).ok())
            .map(store::Target::To)
            .ok_or_else(|| failed(output, exit::USAGE, RescueMsg::RollbackNeedsTarget))
    }
}

#[derive(Debug, clap::Args)]
pub(crate) struct FactoryReset {
    #[arg(long, value_enum)]
    level: reset::Level,
    /// With `--level all`: keep the workspace.
    #[arg(long)]
    keep_workspace: bool,
    #[command(flatten)]
    audited: Audited,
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
        return online_step(context, command);
    }
    let volume = volume(output)?;
    // As root, before anything on the volume is touched.
    let check = matches!(command, RescueCommand::Status)
        .then(|| crate::cmd::doctor::andromedad_check(&volume.paths))
        .flatten();
    let invoker = rustix::process::getuid().as_raw();
    // Held until exit.
    let Some(lock) = direct::probe(output, &volume.paths)? else {
        return never_started(output, &volume, command, check);
    };
    // The one step that stays root: it changes owners, by descriptor only;
    // its `rescue.invoked` is written as the kernel account.
    if let RescueCommand::FixPerms(fix) = command {
        return perms::fix(
            output,
            &lock,
            &volume.account,
            fix.dry_run,
            direct::Invoked::new(invoker, fix.audited.without_audit),
            context.yes,
        );
    }
    if matches!(command, RescueCommand::FactoryReset(_)) {
        no_import_pending(output, lock.paths())?;
    }
    // The capability store: as the kernel account with the harness
    // account's group, which only root can give (`store::run`).
    if let Some((step, audited)) = store_step(output, command)? {
        if let RescueCommand::FactoryReset(args) = command {
            keep_ignored(output, args);
        }
        return store::run(
            output,
            &lock,
            step,
            direct::Invoked::new(invoker, audited.without_audit),
            context.yes,
        );
    }
    // Like fix-perms: `all` removes what every account owns, as root by
    // descriptor only, its `rescue.invoked` written as the kernel account.
    if let RescueCommand::FactoryReset(args) = command {
        keep_ignored(output, args);
        return reset::factory_reset(
            output,
            &lock,
            &volume.account,
            args.level,
            args.keep_workspace,
            direct::Invoked::new(invoker, args.audited.without_audit),
            context.yes,
        );
    }
    let step = || match command {
        RescueCommand::Status => direct::status(output, lock.paths(), true, check),
        RescueCommand::AuditVerify(args) => {
            direct::audit_verify(output, lock.paths(), args.sessions)
        }
        RescueCommand::ClearStop(audited) => direct::clear(
            output,
            &lock,
            direct::Target::Stop,
            direct::Invoked::new(invoker, audited.without_audit),
        ),
        RescueCommand::ClearSafeMode(audited) => direct::clear(
            output,
            &lock,
            direct::Target::SafeMode,
            direct::Invoked::new(invoker, audited.without_audit),
        ),
        RescueCommand::RestoreBackup(args) => restore::restore(
            output,
            &lock,
            args.target,
            direct::Invoked::new(invoker, args.audited.without_audit),
            context.yes,
        ),
        RescueCommand::FixPerms(_)
        | RescueCommand::FactoryReset(_)
        | RescueCommand::Rollback(_)
        | RescueCommand::ResetRoutes(_) => {
            unreachable!("handled above, as root")
        }
    };
    lock.as_owner(step)
        .map_err(|error| cannot_switch(output, &volume.account, &error))?
}

/// A factory reset while an import is cut short would clear what the
/// import already put in place (its lisa/, #424 re-review): refused,
/// pointing to `state import --resume`. A guard only. Not knowing whether
/// one is pending is never "none".
fn no_import_pending(output: Output, paths: &Paths) -> Result<(), CliError> {
    let pending = andromeda_runtime::volume::import_pending(paths)
        .map_err(|e| CliError::runtime(format!("cannot tell whether an import is pending: {e}")))?;
    match pending {
        Some(staging) => Err(failed(
            output,
            exit::CONFLICT,
            RescueMsg::ResetImportPending {
                staging: sanitize_line(&staging.display().to_string()),
            },
        )),
        None => Ok(()),
    }
}

/// No lock file: andromedad never started on this volume. Read only, and
/// nothing is changed.
fn never_started(
    output: Output,
    volume: &Volume,
    command: &RescueCommand,
    check: Option<serde_json::Value>,
) -> Result<(), CliError> {
    match command {
        RescueCommand::Status => as_account(output, &volume.account, || {
            direct::status(output, &volume.paths, false, check)
        }),
        RescueCommand::AuditVerify(args) => as_account(output, &volume.account, || {
            direct::audit_verify(output, &volume.paths, args.sessions)
        }),
        RescueCommand::ClearStop(_)
        | RescueCommand::ClearSafeMode(_)
        | RescueCommand::FixPerms(_)
        | RescueCommand::RestoreBackup(_)
        | RescueCommand::FactoryReset(_)
        | RescueCommand::Rollback(_)
        | RescueCommand::ResetRoutes(_) => Err(direct::no_lock_file(output, &volume.paths)),
    }
}

/// andromedad answers (T10 §4.8 step 2): each step through its endpoints,
/// or refused where it needs andromedad stopped.
fn online_step(context: &Context, command: &RescueCommand) -> Result<(), CliError> {
    let output = context.output;
    match command {
        RescueCommand::Status => online::status(context),
        RescueCommand::ClearStop(_) => super::control::resume(context),
        RescueCommand::ClearSafeMode(_) => online::clear_safe_mode(context),
        // andromedad running means its own check passed (T10 §4.8).
        RescueCommand::FixPerms(_) => output.line(&Msg::Rescue(RescueMsg::PermsOnline)),
        RescueCommand::RestoreBackup(_) => {
            Err(failed(output, exit::CONFLICT, RescueMsg::RestoreOnline))
        }
        RescueCommand::FactoryReset(args) => {
            keep_ignored(output, args);
            reset::online(context, args.level)
        }
        RescueCommand::Rollback(args) => reset::online_rollback(context, args.to.target(output)?),
        RescueCommand::ResetRoutes(_) => routes::online(context),
        // andromedad holds the lock; the chain is read only.
        RescueCommand::AuditVerify(args) => {
            let volume = volume(output)?;
            as_account(output, &volume.account, || {
                direct::audit_verify(output, &volume.paths, args.sessions)
            })
        }
    }
}

/// The step on the capability store `command` is in direct mode, if any.
fn store_step(
    output: Output,
    command: &RescueCommand,
) -> Result<Option<(store::Step, &Audited)>, CliError> {
    Ok(match command {
        RescueCommand::Rollback(args) => Some((
            store::Step::Rollback(args.to.target(output)?),
            &args.audited,
        )),
        RescueCommand::ResetRoutes(audited) => Some((store::Step::ResetRoutes, audited)),
        RescueCommand::FactoryReset(args) => match args.level {
            reset::Level::Harness => Some((store::Step::FactoryHarness, &args.audited)),
            reset::Level::Lisa => Some((store::Step::ClearLisa, &args.audited)),
            reset::Level::All => None,
        },
        _ => None,
    })
}

/// F07 §3.8: `--keep-workspace` means something only with `--level all`.
fn keep_ignored(output: Output, args: &FactoryReset) {
    if args.keep_workspace && args.level != reset::Level::All {
        output.note(&Msg::Rescue(RescueMsg::ResetKeepIgnored {
            level: args.level.name().to_owned(),
        }));
    }
}

/// The account rescue works on the volume as.
pub(crate) struct Account {
    pub(crate) name: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// Run `f` as `account` where no `VolumeLock` does it (online
/// `audit-verify`, a volume without a lock file): here when this thread is
/// that account already, else on a scoped thread that first drops its
/// supplementary groups, group and user to the account's for good, as
/// `VolumeLock::as_owner` does (Linux only). This thread stays as it is.
fn as_account<T: Send>(
    output: Output,
    account: &Account,
    f: impl FnOnce() -> Result<T, CliError> + Send,
) -> Result<T, CliError> {
    if rustix::process::geteuid().as_raw() == account.uid {
        return f();
    }
    on_dropped_thread(account, f).map_err(|error| cannot_switch(output, account, &error))?
}

#[cfg(target_os = "linux")]
fn on_dropped_thread<T: Send>(
    account: &Account,
    f: impl FnOnce() -> T + Send,
) -> std::io::Result<T> {
    use rustix::thread::{Gid, Uid};
    let (uid, gid) = (Uid::from_raw(account.uid), Gid::from_raw(account.gid));
    std::thread::scope(|scope| {
        scope
            .spawn(move || -> std::io::Result<T> {
                rustix::thread::set_thread_groups(&[])?;
                rustix::thread::set_thread_res_gid(gid, gid, gid)?;
                rustix::thread::set_thread_res_uid(uid, uid, uid)?;
                Ok(f())
            })
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

#[cfg(not(target_os = "linux"))]
fn on_dropped_thread<T: Send>(
    account: &Account,
    _: impl FnOnce() -> T + Send,
) -> std::io::Result<T> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!(
            "direct mode needs Linux to become uid {} gid {}",
            account.uid, account.gid
        ),
    ))
}

fn cannot_switch(output: Output, account: &Account, error: &std::io::Error) -> CliError {
    failed(
        output,
        exit::RUNTIME,
        RescueMsg::CannotSwitch {
            account: sanitize_line(&account.name),
            error: sanitize_line(&error.to_string()),
        },
    )
}

/// Whether this process is root. Debug builds let the tests stand in for
/// root on a volume they own (`ANDROMEDA_TEST_RESCUE_AS_ROOT=1`).
pub(crate) fn as_root() -> bool {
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
    let (paths, table) = deployment(output)?;
    let name = table
        .get("accounts")
        .and_then(|a| a.get("kernel"))
        .and_then(toml::Value::as_str)
        .unwrap_or("andromeda")
        .to_owned();
    let account = known_account(output, &name)?;
    Ok(Volume { paths, account })
}

/// `name` from `/etc/passwd`; never root (andromedad never runs as root,
/// and T03-15's `VolumeLock` refuses a root-owned `kernel/` the same way:
/// root here would skip the drop).
pub(crate) fn known_account(output: Output, name: &str) -> Result<Account, CliError> {
    let account = account(name).ok_or_else(|| {
        failed(
            output,
            exit::RUNTIME,
            RescueMsg::UnknownAccount {
                account: sanitize_line(name),
            },
        )
    })?;
    if account.uid == 0 {
        return Err(failed(
            output,
            exit::RUNTIME,
            RescueMsg::RootAccount {
                account: sanitize_line(name),
            },
        ));
    }
    Ok(account)
}

/// The deployment configuration's resolved `[paths]` and the whole table
/// (`ANDROMEDA_CONFIG`, else the layout's `andromedad.toml`; none is an
/// empty table and the layout's defaults), for `rescue` and `state`.
pub(crate) fn deployment(output: Output) -> Result<(Paths, toml::Table), CliError> {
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
    Ok((paths, table))
}

/// `name`'s uid and primary gid from `/etc/passwd`. Debug builds standing
/// in for root (`ANDROMEDA_TEST_RESCUE_AS_ROOT`, not root themselves) are
/// the account themselves.
fn account(name: &str) -> Option<Account> {
    #[cfg(debug_assertions)]
    if std::env::var_os("ANDROMEDA_TEST_RESCUE_AS_ROOT").is_some_and(|v| v == "1")
        && !rustix::process::geteuid().is_root()
    {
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
