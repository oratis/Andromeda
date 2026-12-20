//! `andromeda state export|import` (T10 §4.6.9, F07 §5.3; T10-18): the
//! CLI side of `andromeda-state`. Both run offline, as root, holding
//! `kernel/.lock` (andromedad must be stopped). Exit codes (Track C's
//! table): 0 done, 1 runtime or I/O (and a declined confirmation), 2 usage,
//! 4 not root, 6 refused (lock held, a target with history, a pending import
//! or migration, a confirmation needed without a terminal, an output that
//! exists), 7 not found (no archive; nothing to export), 8 verification
//! failed (a changed archive, a newer release, format or schema).

use std::fs::File;
use std::io::{IsTerminal as _, Read, Write};
use std::path::{Path, PathBuf};

use andromeda_core::paths::Paths;
use andromeda_runtime::audit_offline::{LockError, VolumeLock};
use andromeda_state::export::{Audited, ExportOptions, ExportSummary};
use andromeda_state::import::{self, ImportOptions, Resumed, TargetSettings};
use andromeda_state::{Accounts, Id, Kind, StateError};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use super::Context;
use super::rescue::{as_root, deployment, known_account};
use crate::failure::{CliError, exit};
use crate::messages::{Msg, StateMsg, StateResumed};
use crate::output::{Output, sanitize_line};

#[derive(Debug, clap::Subcommand)]
pub(crate) enum StateCommand {
    /// Write the state volume to an archive (`-`: stdout), andromedad
    /// stopped. Secrets, the kernel's signing key and LISA's credentials are
    /// never exported.
    Export(ExportArgs),
    /// Import an archive (`-`: stdin) into an empty or factory-reset volume,
    /// andromedad stopped. Asks for the word `import`; `--yes` skips it.
    Import(ImportArgs),
}

/// What `--include` adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Include {
    /// LISA's conversations.
    Sessions,
    /// The workspace, as it is.
    Workspace,
}

#[derive(Debug, clap::Args)]
pub(crate) struct ExportArgs {
    /// The archive to write, or `-` for stdout.
    #[arg(value_name = "PATH|-")]
    path: String,
    /// Also export LISA's sessions or the workspace.
    #[arg(long, value_enum)]
    include: Vec<Include>,
    /// Leave the audit log out of the archive (the export is still
    /// recorded in it).
    #[arg(long)]
    no_audit: bool,
    /// Go on when `state.exported` cannot be written to the audit log; the
    /// record goes to `logs/rescue.log`.
    #[arg(long)]
    without_audit: bool,
}

#[derive(Debug, clap::Args)]
pub(crate) struct ImportArgs {
    /// The archive to read, or `-` for stdin.
    #[arg(
        value_name = "PATH|-",
        required_unless_present = "resume",
        conflicts_with = "resume"
    )]
    path: Option<String>,
    /// Only finish or roll back an import that was cut short (andromedad
    /// refuses to start with `import_pending` until then); no archive is
    /// read.
    #[arg(long)]
    resume: bool,
    /// Go on when `state.imported` cannot be written to the audit log; the
    /// record goes to `logs/rescue.log`.
    #[arg(long)]
    without_audit: bool,
}

pub(crate) fn run(context: &Context, command: &StateCommand) -> Result<(), CliError> {
    let output = context.output;
    if !as_root() {
        return Err(failed(output, exit::PRINCIPAL, StateMsg::NeedsRoot));
    }
    let (paths, accounts, call_ttl) = volume(output)?;
    match command {
        StateCommand::Export(args) => export(output, &paths, &accounts, args),
        StateCommand::Import(args) => import(context, &paths, &accounts, call_ttl, args),
    }
}

/// The volume's paths, the accounts files are owned by (`[accounts]
/// kernel`, `harness`, `tool`, `workspace_group`), and what the target
/// check needs to render andromedad's start: `[approvals]
/// call_ttl_seconds`, checked as andromedad checks it, and refused only by
/// an import that reads an archive (an export and `--resume` render
/// nothing).
fn volume(output: Output) -> Result<(Paths, Accounts, Result<u64, String>), CliError> {
    let (paths, table) = deployment(output)?;
    let name = |key: &str, default: &str| {
        table
            .get("accounts")
            .and_then(|a| a.get(key))
            .and_then(toml::Value::as_str)
            .unwrap_or(default)
            .to_owned()
    };
    let id = |key: &str, default: &str| -> Result<Id, CliError> {
        let account = known_account(output, &name(key, default))?;
        Ok(Id {
            uid: account.uid,
            gid: account.gid,
        })
    };
    let kernel = id("kernel", "andromeda")?;
    let harness = id("harness", "lisa")?;
    let tool = id("tool", "agent")?;
    // No stand-in: the workspace's files would land in the wrong group
    // (#424 review).
    let workspace_group = name("workspace_group", "andromeda-ws");
    let workspace_gid = group(&workspace_group).ok_or_else(|| {
        failed(
            output,
            exit::RUNTIME,
            StateMsg::UnknownGroup {
                group: sanitize_line(&workspace_group),
            },
        )
    })?;
    let call_ttl = call_ttl_seconds(&table);
    Ok((
        paths,
        Accounts {
            kernel,
            harness,
            tool,
            workspace_gid,
        },
        call_ttl,
    ))
}

/// `[approvals] call_ttl_seconds` as andromedad reads it: unset is its
/// default; anything but a whole number of seconds andromedad accepts is
/// refused (`import::check_call_ttl_seconds`, the daemon's own check),
/// never replaced by the default (#424 review).
fn call_ttl_seconds(table: &toml::Table) -> Result<u64, String> {
    let Some(value) = table
        .get("approvals")
        .and_then(|a| a.get("call_ttl_seconds"))
    else {
        return Ok(import::DEFAULT_CALL_TTL_SECONDS);
    };
    let Some(seconds) = value.as_integer() else {
        return Err(format!(
            "approvals.call_ttl_seconds must be a whole number of seconds, not a {}",
            value.type_str()
        ));
    };
    let seconds = u64::try_from(seconds).map_err(|_| {
        format!(
            "approvals.call_ttl_seconds must be within {}–{}, not {seconds}",
            import::CALL_TTL_SECONDS_RANGE.start(),
            import::CALL_TTL_SECONDS_RANGE.end()
        )
    })?;
    import::check_call_ttl_seconds(seconds)
}

/// What the target check renders andromedad's start with: the TTL, or its
/// refusal, and this release.
fn target_settings(
    output: Output,
    call_ttl: Result<u64, String>,
) -> Result<TargetSettings, CliError> {
    let call_ttl_seconds = call_ttl.map_err(|error| {
        failed(
            output,
            exit::RUNTIME,
            StateMsg::CallTtl {
                error: sanitize_line(&error),
            },
        )
    })?;
    Ok(TargetSettings {
        call_ttl_seconds,
        andromeda_version: env!("CARGO_PKG_VERSION").to_owned(),
    })
}

/// `name`'s gid from `/etc/group`. Debug builds standing in for root
/// (`ANDROMEDA_TEST_RESCUE_AS_ROOT`) use their own group.
fn group(name: &str) -> Option<u32> {
    #[cfg(debug_assertions)]
    if std::env::var_os("ANDROMEDA_TEST_RESCUE_AS_ROOT").is_some_and(|v| v == "1")
        && !rustix::process::geteuid().is_root()
    {
        return Some(rustix::process::getegid().as_raw());
    }
    let groups = std::fs::read_to_string("/etc/group").ok()?;
    groups.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        (fields.first() == Some(&name)).then_some(())?;
        fields.get(2)?.parse().ok()
    })
}

fn failed(output: Output, exit: u8, message: StateMsg) -> CliError {
    CliError {
        exit,
        code: None,
        message: output.render(&Msg::State(message)),
        causes: Vec::new(),
    }
}

/// A library failure, explained (Track C's exit codes).
fn explained(output: Output, error: &StateError) -> CliError {
    let text = sanitize_line(&error.to_string());
    let (code, message) = match error {
        StateError::Lock(LockError::Held { holder, .. }) => (
            exit::CONFLICT,
            StateMsg::Held {
                pid: holder.map_or_else(
                    || "a process that wrote no pid".to_owned(),
                    |p| format!("pid {p}"),
                ),
            },
        ),
        StateError::Verify(_) => (exit::CHECK_FAILED, StateMsg::Verify { error: text }),
        StateError::Version(_) => (exit::CHECK_FAILED, StateMsg::Version { error: text }),
        StateError::Target(_) => (exit::CONFLICT, StateMsg::Target { error: text }),
        StateError::Pending(_) => (exit::CONFLICT, StateMsg::Pending { error: text }),
        StateError::Audit(_) => (exit::RUNTIME, StateMsg::AuditRefused { error: text }),
        StateError::Refused(_) => (exit::RUNTIME, StateMsg::Refused { error: text }),
        StateError::Unfinished(_) => (exit::RUNTIME, StateMsg::Unfinished { error: text }),
        StateError::LisaInUse(classes) => (
            exit::CONFLICT,
            StateMsg::LisaInUse {
                classes: classes
                    .iter()
                    .map(|(class, n)| (class.name().to_owned(), *n))
                    .collect(),
            },
        ),
        StateError::Lock(_) | StateError::Io { .. } => match error.kind() {
            Kind::NotFound => (exit::NOT_FOUND, StateMsg::Io { error: text }),
            _ => (exit::RUNTIME, StateMsg::Io { error: text }),
        },
    };
    failed(output, code, message)
}

fn invoker() -> (u32, Option<String>) {
    (
        rustix::process::getuid().as_raw(),
        std::env::var("SUDO_USER").ok().map(|u| sanitize_line(&u)),
    )
}

fn export(
    output: Output,
    paths: &Paths,
    accounts: &Accounts,
    args: &ExportArgs,
) -> Result<(), CliError> {
    let to_stdout = args.path == "-";
    if to_stdout && output.json {
        return Err(failed(output, exit::USAGE, StateMsg::StdoutJson));
    }
    // As tar does: the archive is binary, never written onto a terminal.
    // Decided before the lock is taken (Track C's review).
    if to_stdout && std::io::stdout().is_terminal() {
        return Err(failed(output, exit::USAGE, StateMsg::StdoutTerminal));
    }
    let home = sanitize_line(&paths.home().display().to_string());
    let lock = match VolumeLock::take(paths) {
        Ok(lock) => lock,
        Err(LockError::Missing { .. }) => {
            return Err(failed(
                output,
                exit::NOT_FOUND,
                StateMsg::NeverStarted { home },
            ));
        }
        Err(LockError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return Err(failed(
                output,
                exit::NOT_FOUND,
                StateMsg::NeverStarted { home },
            ));
        }
        Err(e) => return Err(explained(output, &StateError::Lock(e))),
    };
    let (uid, sudo_user) = invoker();
    let options = ExportOptions {
        include_sessions: args.include.contains(&Include::Sessions),
        include_workspace: args.include.contains(&Include::Workspace),
        no_audit: args.no_audit,
        without_audit: args.without_audit,
        invoker: uid,
        sudo_user,
        andromeda_version: env!("CARGO_PKG_VERSION").to_owned(),
        now: chrono::Utc::now(),
    };
    // On stdout the summary goes to stderr; the archive is the output.
    let say = |message: StateMsg| -> Result<(), CliError> {
        if to_stdout {
            output.note(&Msg::State(message));
            Ok(())
        } else if output.json {
            Ok(())
        } else {
            output.line(&Msg::State(message))
        }
    };
    say(StateMsg::Locked {
        home: home.clone(),
        created: false,
    })?;
    let (summary, sha256) = if to_stdout {
        let mut out = Hashing::new(std::io::stdout().lock());
        let summary = andromeda_state::export::export(&lock, accounts, &options, &mut out)
            .map_err(|e| explained(output, &e))?;
        out.inner
            .flush()
            .map_err(|e| CliError::runtime(e.to_string()))?;
        (summary, out.digest())
    } else {
        to_file(output, paths, Path::new(&args.path), |out| {
            andromeda_state::export::export(&lock, accounts, &options, out)
        })?
    };
    report_export(output, &say, &summary, &args.path, &sha256, to_stdout)
}

/// Write the archive to a new file beside `path` and rename it into place;
/// a failure removes the half-written file (F07 §6).
fn to_file(
    output: Output,
    paths: &Paths,
    path: &Path,
    write: impl FnOnce(&mut dyn Write) -> Result<ExportSummary, StateError>,
) -> Result<(ExportSummary, String), CliError> {
    let shown = sanitize_line(&path.display().to_string());
    if path.symlink_metadata().is_ok() {
        return Err(failed(
            output,
            exit::CONFLICT,
            StateMsg::OutputExists { path: shown },
        ));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_owned(),
        _ => PathBuf::from("."),
    };
    let real_parent = parent.canonicalize().map_err(|e| {
        failed(
            output,
            exit::NOT_FOUND,
            StateMsg::Io {
                error: sanitize_line(&format!("{shown}: {e}")),
            },
        )
    })?;
    if let Ok(home) = paths.home().canonicalize()
        && real_parent.starts_with(&home)
    {
        return Err(failed(
            output,
            exit::USAGE,
            StateMsg::OutputInVolume { path: shown },
        ));
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = real_parent.join(format!(".{name}.{}.tmp", std::process::id()));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode_private()
        .open(&tmp)
        .map_err(|e| {
            failed(
                output,
                exit::RUNTIME,
                StateMsg::Io {
                    error: sanitize_line(&format!("{}: {e}", tmp.display())),
                },
            )
        })?;
    let mut out = Hashing::new(std::io::BufWriter::new(file));
    let result = write(&mut out)
        .map_err(|e| explained(output, &e))
        .and_then(|summary| {
            let sha = out.digest();
            let file = out
                .inner
                .into_inner()
                .map_err(|e| CliError::runtime(e.to_string()))?;
            file.sync_all()
                .map_err(|e| CliError::runtime(e.to_string()))?;
            std::fs::rename(&tmp, real_parent.join(&name))
                .map_err(|e| CliError::runtime(e.to_string()))?;
            if let Ok(dir) = File::open(&real_parent) {
                let _ = dir.sync_all();
            }
            Ok((summary, sha))
        });
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

trait PrivateMode {
    fn mode_private(&mut self) -> &mut Self;
}

impl PrivateMode for std::fs::OpenOptions {
    fn mode_private(&mut self) -> &mut Self {
        use std::os::unix::fs::OpenOptionsExt as _;
        self.mode(0o600)
    }
}

fn report_export(
    output: Output,
    say: &dyn Fn(StateMsg) -> Result<(), CliError>,
    summary: &ExportSummary,
    path: &str,
    sha256: &str,
    to_stdout: bool,
) -> Result<(), CliError> {
    let info = &summary.info;
    let bytes = summary.archive_bytes;
    let (audit_seq, unaudited) = audited(output, &summary.audited);
    if output.json {
        return Output::data(&json!({
            "archive": path,
            "bytes": bytes,
            "sha256": sha256,
            "audit_seq": audit_seq,
            "unaudited": unaudited,
            "export": info,
        }));
    }
    let includes = |i: andromeda_state::Include| info.includes.contains(&i);
    say(StateMsg::Exported {
        generations: info.generations.count,
        current: info.generations.current,
        audit: info.audit.as_ref().map(|a| a.records),
        sessions: includes(andromeda_state::Include::Sessions),
        workspace: includes(andromeda_state::Include::Workspace),
    })?;
    say(StateMsg::LeftOut {
        workspace: includes(andromeda_state::Include::Workspace),
    })?;
    if !info.excluded.is_empty() {
        say(StateMsg::Excluded {
            counts: excluded(info),
        })?;
    }
    say(StateMsg::Posture {
        posture: posture_kind(info.posture.as_ref()),
    })?;
    if includes(andromeda_state::Include::Workspace) {
        say(StateMsg::WorkspaceNotice)?;
    }
    if to_stdout {
        say(StateMsg::WrittenStdout {
            bytes,
            sha256: sha256.to_owned(),
        })
    } else {
        say(StateMsg::Written {
            path: sanitize_line(path),
            bytes,
            sha256: sha256.to_owned(),
        })
    }
}

/// The record's seq, or the note that it went to `logs/rescue.log`.
fn audited(output: Output, audited: &Audited) -> (Option<u64>, bool) {
    match audited {
        Audited::Record(seq) => (Some(*seq), false),
        Audited::Unaudited { error } => {
            output.warn(&Msg::State(StateMsg::Unaudited {
                error: sanitize_line(error),
            }));
            (None, true)
        }
    }
}

/// `EXPORT.json`'s class names and counts.
fn excluded(info: &andromeda_state::ExportInfo) -> Vec<(String, u64)> {
    info.excluded
        .iter()
        .filter_map(|(class, n)| {
            let name = serde_json::to_value(class).ok()?.as_str()?.to_owned();
            Some((name, *n))
        })
        .collect()
}

/// The posture's kind, as `posture.determined` recorded it.
fn posture_kind(posture: Option<&serde_json::Value>) -> Option<String> {
    let posture = posture?;
    posture["posture"]["kind"]
        .as_str()
        .or_else(|| posture["kind"].as_str())
        .map(sanitize_line)
}

fn import(
    context: &Context,
    paths: &Paths,
    accounts: &Accounts,
    call_ttl: Result<u64, String>,
    args: &ImportArgs,
) -> Result<(), CliError> {
    let output = context.output;
    let Some(path) = args.path.as_deref() else {
        return resume_only(output, paths, accounts);
    };
    let from_stdin = path == "-";
    // An import that could only be refused at the confirmation is refused
    // now, before anything is locked, resumed (which may finish or roll
    // back an earlier import) or read (Track C's review).
    if let Some(refused) = cannot_confirm(context.yes, from_stdin) {
        return Err(failed(output, exit::CONFLICT, refused));
    }
    // So is a TTL andromedad refuses: the target check renders with it.
    let settings = &target_settings(output, call_ttl)?;
    target_before_the_lock(output, paths)?;
    // Before the lock: a missing archive changes nothing on the volume.
    let mut input: Box<dyn Read> = if from_stdin {
        Box::new(std::io::stdin().lock())
    } else {
        let file = File::open(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                failed(
                    output,
                    exit::NOT_FOUND,
                    StateMsg::ArchiveMissing {
                        path: sanitize_line(path),
                    },
                )
            } else {
                failed(
                    output,
                    exit::RUNTIME,
                    StateMsg::Io {
                        error: sanitize_line(&format!("{path}: {e}")),
                    },
                )
            }
        })?;
        Box::new(std::io::BufReader::new(file))
    };
    let say = |message: StateMsg| -> Result<(), CliError> {
        if output.json {
            Ok(())
        } else {
            output.line(&Msg::State(message))
        }
    };
    let (lock, created) =
        import::lock_volume(paths, accounts).map_err(|e| explained(output, &e))?;
    say(StateMsg::Locked {
        home: sanitize_line(&paths.home().display().to_string()),
        created,
    })?;
    let resumed = import::resume(&lock, accounts).map_err(|e| explained(output, &e))?;
    let resumed_json = resumed_note(&say, &resumed)?;
    // The earlier import is now the volume's: this archive is not imported
    // over it.
    if let Resumed::Finished(staging) = &resumed {
        return Err(failed(
            output,
            exit::CONFLICT,
            StateMsg::FinishedEarlier {
                staging: sanitize_line(staging),
            },
        ));
    }
    let target = import::check_target(&lock, settings).map_err(|e| explained(output, &e))?;
    let (uid, sudo_user) = invoker();
    let options = ImportOptions {
        without_audit: args.without_audit,
        invoker: uid,
        sudo_user,
        andromeda_version: env!("CARGO_PKG_VERSION").to_owned(),
        now: chrono::Utc::now(),
    };
    let staged =
        import::stage(&lock, accounts, &mut input, &options).map_err(|e| explained(output, &e))?;
    let info = staged.info.clone();
    say(StateMsg::Verified {
        export_id: info.export_id.to_string(),
        created_at: info
            .created_at
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        version: sanitize_line(&info.andromeda_version),
        generations: info.generations.count,
        current: info.generations.current,
        audit: info.audit.as_ref().map(|a| a.records),
    })?;
    say(StateMsg::Posture {
        posture: posture_kind(info.posture.as_ref()),
    })?;
    say(StateMsg::Replaces {
        never_started: target.never_started,
    })?;
    // Declined, or no way to ask: the staged copy goes, nothing else changed.
    match confirmed(output, context.yes, from_stdin) {
        Ok(true) => {}
        Ok(false) => {
            import::abandon(&lock, staged).map_err(|e| explained(output, &e))?;
            return Err(failed(output, exit::RUNTIME, StateMsg::Cancelled));
        }
        Err(refused) => {
            import::abandon(&lock, staged).map_err(|e| explained(output, &e))?;
            return Err(refused);
        }
    }
    let summary =
        import::go_live(&lock, accounts, staged, &options).map_err(|e| explained(output, &e))?;
    report_import(output, &say, &info, &summary, resumed_json.as_ref())
}

/// What is refused about the target before the lock, so that nothing on
/// the volume changes: an import cut short first (its lisa/ may already
/// be the archive's, which the next check would call in use, pointing to
/// a reset that would clear it, #424 re-review: `--resume` finishes or
/// rolls it back); then a lisa/ in use (pairing, devices, the Warden
/// store, accounts, memory), which `--yes` does not override (the
/// coordinator's ruling).
fn target_before_the_lock(output: Output, paths: &Paths) -> Result<(), CliError> {
    // Whether one is pending, not knowing is never "none" (#424 re-review).
    match andromeda_runtime::volume::import_pending(paths) {
        Ok(None) => {}
        Ok(Some(staging)) => {
            return Err(failed(
                output,
                exit::CONFLICT,
                StateMsg::ResumeFirst {
                    staging: sanitize_line(&staging.display().to_string()),
                },
            ));
        }
        Err(e) => {
            return Err(failed(
                output,
                exit::RUNTIME,
                StateMsg::Io {
                    error: sanitize_line(&format!("cannot tell whether an import is pending: {e}")),
                },
            ));
        }
    }
    import::refuse_configured_lisa(paths).map_err(|e| explained(output, &e))
}

/// `state import --resume`: finish or roll back an import that was cut
/// short, and nothing else (no archive, no target check). A volume with no
/// lock has nothing to resume.
fn resume_only(output: Output, paths: &Paths, accounts: &Accounts) -> Result<(), CliError> {
    let say = |message: StateMsg| -> Result<(), CliError> {
        if output.json {
            Ok(())
        } else {
            output.line(&Msg::State(message))
        }
    };
    let lock = match VolumeLock::take(paths) {
        Ok(lock) => lock,
        Err(LockError::Missing { .. }) => {
            if output.json {
                return Output::data(&json!({"resumed": null}));
            }
            return say(StateMsg::NothingToResume);
        }
        Err(e) => return Err(explained(output, &StateError::from(e))),
    };
    say(StateMsg::Locked {
        home: sanitize_line(&paths.home().display().to_string()),
        created: false,
    })?;
    let resumed = import::resume(&lock, accounts).map_err(|e| explained(output, &e))?;
    let resumed_json = resumed_note(&say, &resumed)?;
    if output.json {
        return Output::data(&json!({"resumed": resumed_json}));
    }
    if resumed == Resumed::Nothing {
        say(StateMsg::NothingToResume)?;
    }
    Ok(())
}

/// What a rerun found of an earlier import, said and for `--json`.
fn resumed_note(
    say: &dyn Fn(StateMsg) -> Result<(), CliError>,
    resumed: &Resumed,
) -> Result<Option<serde_json::Value>, CliError> {
    let (what, staging) = match resumed {
        Resumed::Nothing => return Ok(None),
        Resumed::RolledBack(s) => (StateResumed::RolledBack, s),
        Resumed::Finished(s) => (StateResumed::Finished, s),
        Resumed::Cleaned(s) => (StateResumed::Cleaned, s),
    };
    let staging = sanitize_line(staging);
    say(StateMsg::Resumed {
        what,
        staging: staging.clone(),
    })?;
    Ok(Some(
        json!({"what": format!("{what:?}").to_lowercase(), "staging": staging}),
    ))
}

fn report_import(
    output: Output,
    say: &dyn Fn(StateMsg) -> Result<(), CliError>,
    info: &andromeda_state::ExportInfo,
    summary: &andromeda_state::import::ImportSummary,
    resumed_json: Option<&serde_json::Value>,
) -> Result<(), CliError> {
    let (audit_seq, unaudited) = audited(output, &summary.audited);
    let archive = summary
        .audit_archive
        .as_ref()
        .map(|a| format!("kernel/audit/{a}"));
    if output.json {
        return Output::data(&json!({
            "imported": info.export_id,
            "audit_seq": audit_seq,
            "unaudited": unaudited,
            "audit_archive": archive,
            "resumed": resumed_json,
            "export": info,
        }));
    }
    say(StateMsg::Imported {
        current: info.generations.current,
    })?;
    if let Some(path) = archive {
        say(StateMsg::AuditArchive { path })?;
    }
    if !info.secret_names.is_empty() {
        say(StateMsg::ReenterKeys {
            names: info
                .secret_names
                .iter()
                .map(|n| sanitize_line(n))
                .collect::<Vec<_>>()
                .join(", "),
        })?;
    }
    say(StateMsg::NewSigningKey)
}

/// Why the confirmation could not be asked for: the archive is on stdin,
/// or stdin is no terminal, and `--yes` was not given.
fn cannot_confirm(yes: bool, from_stdin: bool) -> Option<StateMsg> {
    if yes {
        None
    } else if from_stdin {
        Some(StateMsg::NeedsYesStdin)
    } else if !std::io::stdin().is_terminal() {
        Some(StateMsg::NeedsYes)
    } else {
        None
    }
}

/// The word `import` typed on the terminal; `--yes` skips it. Whether it
/// can be asked was decided before anything was done ([`cannot_confirm`]).
fn confirmed(output: Output, yes: bool, from_stdin: bool) -> Result<bool, CliError> {
    if yes {
        return Ok(true);
    }
    if let Some(refused) = cannot_confirm(yes, from_stdin) {
        return Err(failed(output, exit::CONFLICT, refused));
    }
    let mut stderr = std::io::stderr();
    let _ = stderr.write_all(output.render(&Msg::State(StateMsg::Prompt)).as_bytes());
    let _ = stderr.flush();
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| CliError::runtime(e.to_string()))?;
    Ok(answer.trim() == "import")
}

/// A writer that hashes what goes through it (the archive's sha256).
struct Hashing<W: Write> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> Hashing<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn digest(&self) -> String {
        use std::fmt::Write as _;
        self.hasher
            .clone()
            .finalize()
            .iter()
            .fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
    }
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
