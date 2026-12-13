//! `rescue restore-backup [<NAME>]` (F07 §4.5; T10-17 part 2): undo
//! committed migrations down to schema `NAME` (default `VERSION − 1`),
//! from T03's `kernel/migrations/backup/<from>/`, in direct mode only:
//! under the `VolumeLock` rescue holds and as the kernel account
//! (`VolumeLock::as_owner`, #319).
//!
//! F07 §4.5's steps: list the backups and any migration left unfinished
//! (none of either: only a pre-upgrade `state export` can help, exit 4);
//! confirm (type `restore`, or `--yes`); `rescue.invoked` with the current
//! `VERSION` and the target; T03's `restore_backup`, which validates every
//! step before it changes anything and resumes an interrupted undo; then
//! the next step. Validation happens after the record: a refused restore
//! is audited as invoked and changes nothing.

use std::io::{IsTerminal as _, Write as _};

use andromeda_core::paths::Paths;
use andromeda_runtime::audit_offline::VolumeLock;
use andromeda_runtime::volume::{self, Journal};
use chrono::Utc;
use serde_json::json;

use super::{direct, failed};
use crate::failure::{CliError, exit};
use crate::messages::{Msg, RescueMsg};
use crate::output::{Output, sanitize_line};

/// A migration left in `prepare`, `commit` or `undo` (its journal), if
/// any. A journal that cannot be read, does not parse or names a phase
/// this release does not know (a newer one wrote it) is not "none" (ADR
/// 0007): the restore is refused, with why (#326 review).
fn unfinished(paths: &Paths) -> Result<Option<Journal>, String> {
    use andromeda_runtime::volume::Phase;
    let path = paths.migrations_dir().join("journal.json");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let journal: Journal = serde_json::from_str(&text)
        .map_err(|e| format!("{} does not parse: {e}", path.display()))?;
    match journal.phase {
        Phase::Prepare | Phase::Commit | Phase::Undo => Ok(Some(journal)),
        Phase::DonePendingAudit => Ok(None),
        Phase::Unknown => Err(format!(
            "{} names a phase this release does not know (a newer release wrote it)",
            path.display()
        )),
    }
}

/// As the kernel account, under `lock`.
pub(super) fn restore(
    output: Output,
    lock: &VolumeLock,
    target: Option<u32>,
    invoked: direct::Invoked,
    yes: bool,
) -> Result<(), CliError> {
    let paths = lock.paths();
    let refused = |code: &str, error: String| {
        failed(
            output,
            exit::RUNTIME,
            RescueMsg::RestoreFailed {
                code: code.to_owned(),
                error: sanitize_line(&error),
            },
        )
    };
    let version = volume::read_version(paths)
        .map_err(|e| refused(e.code(), e.to_string()))?
        .ok_or_else(|| refused("volume_unversioned", "VERSION is missing".to_owned()))?;
    let backups = volume::list_backups(paths).map_err(|e| refused(e.code(), e.to_string()))?;
    let left = unfinished(paths).map_err(|why| refused("journal_unreadable", why))?;
    if backups.is_empty() && left.is_none() {
        return Err(failed(output, exit::PRINCIPAL, RescueMsg::NoBackups));
    }
    for manifest in &backups {
        output.line(&Msg::Rescue(RescueMsg::BackupListed {
            from: manifest.from,
            to: manifest.to,
            migration: sanitize_line(&manifest.migration),
            committed: manifest
                .committed_at
                .map(|at| at.format("%Y-%m-%d %H:%M UTC").to_string()),
            by: sanitize_line(&manifest.created_by),
            files: manifest.moved.len() + manifest.created.len(),
        }))?;
    }
    if let Some(journal) = &left {
        output.line(&Msg::Rescue(RescueMsg::BackupUnfinished {
            from: journal.from,
            to: journal.to,
            phase: journal.phase.to_string(),
        }))?;
    }
    let target = target.unwrap_or_else(|| version.saturating_sub(1));
    if !yes && !confirmed(output, version, target)? {
        return Err(failed(output, exit::RUNTIME, RescueMsg::PermsCancelled));
    }
    direct::audited_with(
        output,
        lock,
        "restore_backup",
        invoked,
        &json!({"version": version, "target": target}),
    )?;
    let restored = volume::restore_backup(paths, target, Utc::now())
        .map_err(|e| refused(e.code(), e.to_string()))?;
    output.line(&Msg::Rescue(RescueMsg::Restored {
        from: restored.from,
        to: restored.to,
        undone: restored.undone.len(),
    }))?;
    output.line(&Msg::Rescue(RescueMsg::RestoreNext {
        schema: restored.to,
    }))
}

/// F07 §4.5 step 3: the word `restore` on the terminal; without one,
/// `--yes`.
fn confirmed(output: Output, version: u32, target: u32) -> Result<bool, CliError> {
    if !std::io::stdin().is_terminal() {
        return Err(failed(output, exit::CONFLICT, RescueMsg::RestoreNeedsYes));
    }
    let mut stderr = std::io::stderr();
    let _ = stderr.write_all(
        output
            .render(&Msg::Rescue(RescueMsg::RestorePrompt { version, target }))
            .as_bytes(),
    );
    let _ = stderr.flush();
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| CliError::runtime(e.to_string()))?;
    Ok(answer.trim() == "restore")
}
