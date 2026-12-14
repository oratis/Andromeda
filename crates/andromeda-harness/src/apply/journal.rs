//! `kernel/changes/<id>/apply.journal` (T08 §4.8): written as soon as
//! generation N+1 exists (step 3), before anything outside the store
//! changes; updated as the apply goes on; removed once the caller has
//! recorded the activation ([`super::acknowledge`]) or recovery is done.
//! Every state it stands for is rebuilt from the store, so it records only
//! the two generations, where the apply got to, the paths it may change and
//! what the package step reported.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use andromeda_core::{ChangeId, GenerationId};
use serde::{Deserialize, Serialize};

use crate::store::fsutil::{ensure_dir, sync_dir, write_atomic};

/// The file name inside the change's directory.
pub const JOURNAL: &str = "apply.journal";

/// How far an apply got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Generation N+1 is written; nothing outside the store changed yet.
    Written,
    /// The package step (§4.8 step 4) started: `packages` holds its report
    /// once it returned; without one, what it did is unknown.
    Packages,
    /// The LISA domain is being aligned to N+1 (step 6).
    Aligning,
    /// N+1 is current (step 7). Only the caller's audit record of the
    /// activation is outstanding.
    Switched,
}

/// T08-10's report of a package step, kept as it gave it, so its undo
/// removes only what this apply installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PackageRun(pub serde_json::Value);

/// An apply under way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub change: ChangeId,
    pub from: GenerationId,
    pub to: GenerationId,
    pub phase: Phase,
    /// LISA-domain paths that may differ from `from`.
    pub paths: Vec<String>,
    /// `<install|remove> <manager>:<name>` for each package step entry,
    /// recorded before the step runs.
    pub packages_planned: Vec<String>,
    /// What the package step reported, once it returned.
    pub packages: Option<PackageRun>,
}

pub(crate) fn path_of(changes: &Path, change: &ChangeId) -> PathBuf {
    changes.join(change.to_string()).join(JOURNAL)
}

pub(crate) fn write(changes: &Path, journal: &Journal) -> io::Result<PathBuf> {
    let path = path_of(changes, &journal.change);
    let dir = path.parent().unwrap_or(changes);
    ensure_dir(changes, 0o700)?;
    ensure_dir(dir, 0o700)?;
    let text = serde_json::to_vec_pretty(journal).map_err(io::Error::other)?;
    write_atomic(&path, &text, 0o600)?;
    sync_dir(dir)?;
    Ok(path)
}

/// Remove the journal, and its change's directory if nothing else is in it
/// (a rollback's has no change record). A journal already gone, its
/// directory too, is nothing to do: the start's verification settles a
/// generation whose journal step 8 acknowledged (T04 §4.3).
pub(crate) fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let Some(dir) = path.parent() else {
        return Ok(());
    };
    match sync_dir(dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    }
    if fs::remove_dir(dir).is_ok()
        && let Some(changes) = dir.parent()
    {
        sync_dir(changes)?;
    }
    Ok(())
}

/// Every journal under `changes`, in name order.
pub(crate) fn pending(changes: &Path) -> io::Result<Vec<(PathBuf, Journal)>> {
    let entries = match fs::read_dir(changes) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        other => other?,
    };
    let mut found = Vec::new();
    for entry in entries {
        let path = entry?.path().join(JOURNAL);
        match fs::read(&path) {
            Ok(bytes) => {
                let journal: Journal = serde_json::from_slice(&bytes).map_err(|err| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{}: {err}", path.display()),
                    )
                })?;
                found.push((path, journal));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(found)
}
