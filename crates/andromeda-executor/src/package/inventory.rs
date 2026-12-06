//! The audit inventory (T06 §4.4.3): setuid and setgid files from the mode
//! bits and file capabilities from `security.capability`, before and after
//! a run. New ones are reported, not refused: every spawn runs with
//! `no_new_privs`, but the approver should see them.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::proto::PrivilegedFile;

/// Most entries one inventory walks; beyond it the walk stops and says so.
pub const MAX_ENTRIES: usize = 2_000_000;

/// The privileged files under some roots, by path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inventory {
    files: BTreeMap<PathBuf, (bool, bool, bool)>,
    /// The walk stopped at [`MAX_ENTRIES`].
    pub truncated: bool,
}

#[cfg(target_os = "linux")]
fn has_capabilities(path: &Path) -> bool {
    let mut buf = [0_u8; 64];
    rustix::fs::lgetxattr(path, "security.capability", &mut buf[..]).is_ok_and(|n| n > 0)
}

#[cfg(not(target_os = "linux"))]
fn has_capabilities(_: &Path) -> bool {
    false
}

/// Walk `roots` without following symlinks or entering `skip`.
#[must_use]
pub fn take(roots: &[PathBuf], skip: &[PathBuf]) -> Inventory {
    let mut inventory = Inventory::default();
    let mut stack: Vec<PathBuf> = roots.to_vec();
    let mut seen = 0_usize;
    while let Some(path) = stack.pop() {
        if skip.iter().any(|s| path.starts_with(s)) {
            continue;
        }
        seen += 1;
        if seen > MAX_ENTRIES {
            inventory.truncated = true;
            break;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            if let Ok(entries) = fs::read_dir(&path) {
                stack.extend(entries.filter_map(|e| e.ok().map(|e| e.path())));
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let mode = meta.mode();
        let entry = (
            mode & 0o4000 != 0,
            mode & 0o2000 != 0,
            has_capabilities(&path),
        );
        if entry != (false, false, false) {
            inventory.files.insert(path, entry);
        }
    }
    inventory
}

impl Inventory {
    /// What is privileged now and was not (or was less so) before.
    #[must_use]
    pub fn new_since(&self, before: &Self) -> Vec<PrivilegedFile> {
        self.files
            .iter()
            .filter(|(path, now)| {
                let was = before.files.get(*path).copied().unwrap_or_default();
                (now.0 && !was.0) || (now.1 && !was.1) || (now.2 && !was.2)
            })
            .map(|(path, (setuid, setgid, capabilities))| PrivilegedFile {
                path: path.display().to_string(),
                setuid: *setuid,
                setgid: *setgid,
                capabilities: *capabilities,
            })
            .collect()
    }
}

/// The writable trees of the install plan: `/usr`, `/etc`, `/opt` and the
/// children of `/var`.
#[must_use]
pub fn roots() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/usr"),
        PathBuf::from("/etc"),
        PathBuf::from("/opt"),
        PathBuf::from("/var"),
    ]
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn new_setuid_and_setgid_files_are_listed() {
        let dir =
            std::env::temp_dir().join(format!("andromeda-inv-{}", crate::proto::SpawnId::new()));
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::create_dir_all(dir.join("skip")).unwrap();
        fs::write(dir.join("bin/old"), "x").unwrap();
        fs::set_permissions(dir.join("bin/old"), fs::Permissions::from_mode(0o4755)).unwrap();
        let before = take(std::slice::from_ref(&dir), &[dir.join("skip")]);
        fs::write(dir.join("bin/new"), "x").unwrap();
        fs::set_permissions(dir.join("bin/new"), fs::Permissions::from_mode(0o2755)).unwrap();
        fs::write(dir.join("skip/hidden"), "x").unwrap();
        fs::set_permissions(dir.join("skip/hidden"), fs::Permissions::from_mode(0o4755)).unwrap();
        let after = take(std::slice::from_ref(&dir), &[dir.join("skip")]);
        let new = after.new_since(&before);
        assert_eq!(new.len(), 1, "{new:?}");
        assert!(new[0].path.ends_with("bin/new") && new[0].setgid && !new[0].setuid);
        let _ = fs::remove_dir_all(&dir);
    }
}
