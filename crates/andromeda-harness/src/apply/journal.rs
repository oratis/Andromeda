//! `kernel/changes/<id>/apply.journal` (T08 §4.8 step 6): written before
//! the LISA domain is touched, removed once `current` names the new
//! generation. Every state it can stand for is rebuilt from the store, so
//! it records only the two generations and the paths.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use andromeda_core::{ChangeId, GenerationId};
use serde::{Deserialize, Serialize};

use crate::store::fsutil::{ensure_dir, sync_dir, write_atomic};

/// The file name inside the change's directory.
pub const JOURNAL: &str = "apply.journal";

/// An alignment of the LISA domain that has started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub change: ChangeId,
    pub from: GenerationId,
    pub to: GenerationId,
    /// LISA-domain paths that may differ from `from`.
    pub paths: Vec<String>,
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

pub(crate) fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    match path.parent() {
        Some(dir) => sync_dir(dir),
        None => Ok(()),
    }
}

/// Every journal under `changes`, oldest change first by name.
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
