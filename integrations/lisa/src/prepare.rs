//! `LISA_HOME` preparation: preflight P2 and the fixed part of P3 (T11 §4.2.4).
//!
//! Before every start of `lisa`, `andromedad` (running as `andromeda`, a
//! member of group `lisa`) calls [`prepare_lisa_home`]:
//!
//! - structural directories exist with their owner, group and mode; a wrong
//!   group or mode on a directory the kernel owns is repaired, a directory
//!   owned by anyone else refuses the start;
//! - Ring 0 fixed files — the read-only login scripts in `.home/` and
//!   `config.env` — have exactly their shipped content (anything else is
//!   reverted and reported, for a `drift.reverted` audit record);
//! - the protected placeholders `mcp.json`, `channels.json` and
//!   `heartbeat.json` always exist and belong to the kernel, so `lisa` can
//!   never create them first (T11 §4.12 “常在”);
//! - `warden/` and its seed `rules.json` are created once, then left to LISA.
//!
//! Symbolic links are never followed: a link or other special file where a
//! kernel-owned entry belongs is removed (the kernel owns the setgid+sticky
//! parent, so it may) and the entry recreated.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::layout::{Account, Ownership, classify};

/// Numeric ids of the accounts, resolved by the daemon from the names in the
/// deployment configuration (00 §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owners {
    pub kernel_uid: u32,
    pub kernel_gid: u32,
    pub harness_gid: u32,
}

impl Owners {
    fn gid(&self, account: Account) -> u32 {
        match account {
            Account::Kernel => self.kernel_gid,
            Account::Harness => self.harness_gid,
        }
    }
}

/// What preparation changed. Empty on a healthy restart.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrepareReport {
    /// Entries that did not exist.
    pub created: Vec<PathBuf>,
    /// Entries whose group or mode was corrected, or that were special files.
    pub repaired: Vec<PathBuf>,
    /// Ring 0 or placeholder files whose content or owner had drifted and
    /// was restored (`drift.reverted`).
    pub reverted: Vec<PathBuf>,
}

impl PrepareReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.created.is_empty() && self.repaired.is_empty() && self.reverted.is_empty()
    }
}

/// Preparation cannot guarantee the layout; `lisa` must not start.
#[derive(Debug, Error)]
pub enum PrepareError {
    #[error("could not {action} {}: {source}", .path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "{} is owned by uid {uid}, not the andromeda account; the kernel cannot repair it. \
         Fix it with `andromeda rescue fix-perms` or chown it to andromeda",
        .path.display()
    )]
    ForeignOwner { path: PathBuf, uid: u32 },
}

fn io<'a>(
    action: &'static str,
    path: &'a Path,
) -> impl FnOnce(std::io::Error) -> PrepareError + 'a {
    move |source| PrepareError::Io {
        action,
        path: path.to_path_buf(),
        source,
    }
}

/// Empty login scripts: `bash -lc` reads one of them for every hook, and a
/// writable one could shadow `exec` or change `PATH` (T11 §4.2.3, §4.4.2).
const LOGIN_SCRIPTS: [&str; 4] = [".bash_profile", ".bash_login", ".profile", ".bashrc"];

/// Fixed `.gitconfig` for LISA's own repositories (SOUL, knowledge base).
/// Hooks are disabled, so a repository LISA touches cannot run code as `lisa`.
pub const GITCONFIG: &str = "# Managed by andromedad. Changes are reverted before lisa starts.\n\
[user]\n\tname = LISA\n\temail = lisa@localhost\n\
[core]\n\thooksPath = /dev/null\n";

/// `config.env`: one comment and no keys, so LISA's `loadConfigEnv` cannot
/// fill in any model variable (T11 F17, T05 §4.5.4).
pub const CONFIG_ENV: &str = "# Managed by andromedad. Model settings are injected by Andromeda; \
add nothing here.\n";

/// Placeholders of the protected LISA configuration files.
pub const PLACEHOLDERS: [(&str, &str); 3] = [
    ("mcp.json", "{\"mcpServers\":{}}\n"),
    ("channels.json", "{\"channels\":{}}\n"),
    ("heartbeat.json", "{\"tasks\":[]}\n"),
];

/// The Warden rules seed: trust the `andromeda` MCP server so its results do
/// not taint every session (T11 §4.10).
pub const WARDEN_RULES_SEED: &str = "{\"version\":1,\"categories\":{},\"tools\":{},\"targets\":{},\
\"trustedMcpServers\":[\"andromeda\"]}\n";

/// Prepares `home` (`LISA_HOME`).
///
/// # Panics
/// Never in practice: every path prepared here has an ownership row in
/// [`crate::layout`], which `a_fresh_home_gets_the_documented_layout` checks.
///
/// # Errors
/// Returns [`PrepareError::ForeignOwner`] when a structural directory or a
/// kernel-owned entry belongs to another account and cannot be repaired,
/// and [`PrepareError::Io`] when the tree cannot be created or corrected.
pub fn prepare_lisa_home(home: &Path, owners: &Owners) -> Result<PrepareReport, PrepareError> {
    let mut report = PrepareReport::default();
    let layout = |relative: &str| {
        classify(Path::new(relative))
            .ok()
            .and_then(|class| class.ownership)
            .expect("every prepared path has an ownership row")
    };

    ensure_dir(home, &layout(""), owners, &mut report)?;
    for dir in [".home", "plugins", "skills"] {
        ensure_dir(&home.join(dir), &layout(dir), owners, &mut report)?;
    }
    let dotfile = layout(".home/.profile");
    for script in LOGIN_SCRIPTS {
        ensure_file(
            &home.join(".home").join(script),
            b"",
            &dotfile,
            owners,
            Content::Fixed,
            &mut report,
        )?;
    }
    ensure_file(
        &home.join(".home/.gitconfig"),
        GITCONFIG.as_bytes(),
        &dotfile,
        owners,
        Content::Fixed,
        &mut report,
    )?;
    ensure_file(
        &home.join("config.env"),
        CONFIG_ENV.as_bytes(),
        &layout("config.env"),
        owners,
        Content::Fixed,
        &mut report,
    )?;
    for (name, placeholder) in PLACEHOLDERS {
        ensure_file(
            &home.join(name),
            placeholder.as_bytes(),
            &layout(name),
            owners,
            Content::Placeholder,
            &mut report,
        )?;
    }
    seed_warden(home, owners, &mut report)?;
    Ok(report)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Content {
    /// Must equal the given bytes.
    Fixed,
    /// Created with the given bytes; later content belongs to generations.
    Placeholder,
}

fn ensure_dir(
    path: &Path,
    ownership: &Ownership,
    owners: &Owners,
    report: &mut PrepareReport,
) -> Result<(), PrepareError> {
    let mode = ownership.dir_mode.expect("directory rows carry a mode");
    let gid = owners.gid(ownership.group);
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => {
            if metadata.uid() != owners.kernel_uid {
                return Err(PrepareError::ForeignOwner {
                    path: path.to_path_buf(),
                    uid: metadata.uid(),
                });
            }
            if metadata.gid() != gid || metadata.mode() & 0o7777 != mode {
                set_owner_and_mode(path, owners.kernel_uid, gid, mode)?;
                report.repaired.push(path.to_path_buf());
            }
            Ok(())
        }
        Ok(_) => {
            fs::remove_file(path).map_err(io("remove", path))?;
            create_dir(path, owners.kernel_uid, gid, mode)?;
            report.repaired.push(path.to_path_buf());
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create_dir(path, owners.kernel_uid, gid, mode)?;
            report.created.push(path.to_path_buf());
            Ok(())
        }
        Err(error) => Err(io("read metadata for", path)(error)),
    }
}

fn create_dir(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<(), PrepareError> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(io("create directory", path))?;
    set_owner_and_mode(path, uid, gid, mode)
}

fn set_owner_and_mode(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<(), PrepareError> {
    std::os::unix::fs::chown(path, Some(uid), Some(gid)).map_err(io("chown", path))?;
    // After chown: changing the owner or group clears setgid on some systems.
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(io("chmod", path))
}

fn ensure_file(
    path: &Path,
    content: &[u8],
    ownership: &Ownership,
    owners: &Owners,
    kind: Content,
    report: &mut PrepareReport,
) -> Result<(), PrepareError> {
    let mode = ownership.file_mode.expect("file rows carry a mode");
    let gid = owners.gid(ownership.group);
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(io("read metadata for", path)(error)),
    };
    let Some(metadata) = metadata else {
        write_atomic(path, content, owners.kernel_uid, gid, mode)?;
        report.created.push(path.to_path_buf());
        return Ok(());
    };
    // A link, a directory or a file someone else owns is never trusted.
    if !metadata.is_file() || metadata.uid() != owners.kernel_uid {
        if metadata.is_dir() {
            fs::remove_dir_all(path).map_err(io("remove", path))?;
        } else {
            fs::remove_file(path).map_err(io("remove", path))?;
        }
        write_atomic(path, content, owners.kernel_uid, gid, mode)?;
        report.reverted.push(path.to_path_buf());
        return Ok(());
    }
    if kind == Content::Fixed && fs::read(path).map_err(io("read", path))? != content {
        write_atomic(path, content, owners.kernel_uid, gid, mode)?;
        report.reverted.push(path.to_path_buf());
        return Ok(());
    }
    if metadata.gid() != gid || metadata.mode() & 0o7777 != mode {
        set_owner_and_mode(path, owners.kernel_uid, gid, mode)?;
        report.repaired.push(path.to_path_buf());
    }
    Ok(())
}

/// Writes through a fresh `create_new` temporary file in the same
/// directory, sets owner and mode, then renames over `path` (which replaces a
/// link rather than writing through it).
pub(crate) fn write_atomic(
    path: &Path,
    content: &[u8],
    uid: u32,
    gid: u32,
    mode: u32,
) -> Result<(), PrepareError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let temporary = parent.join(format!(".andromeda-tmp-{}", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(io("create", &temporary))?;
        file.write_all(content).map_err(io("write", &temporary))?;
        file.sync_all().map_err(io("sync", &temporary))?;
        drop(file);
        set_owner_and_mode(&temporary, uid, gid, mode)?;
        fs::rename(&temporary, path).map_err(io("install", path))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn seed_warden(
    home: &Path,
    owners: &Owners,
    report: &mut PrepareReport,
) -> Result<(), PrepareError> {
    let dir = home.join("warden");
    match fs::symlink_metadata(&dir) {
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io("read metadata for", &dir)(error)),
    }
    create_dir(&dir, owners.kernel_uid, owners.harness_gid, 0o2770)?;
    write_atomic(
        &dir.join("rules.json"),
        WARDEN_RULES_SEED.as_bytes(),
        owners.kernel_uid,
        owners.harness_gid,
        0o660,
    )?;
    report.created.push(dir);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use tempfile::TempDir;

    use super::*;

    /// Tests run unprivileged: both accounts are the current user and group,
    /// which is enough to check modes, content and link handling.
    fn setup() -> (TempDir, PathBuf, Owners) {
        let temp = TempDir::new().unwrap();
        let metadata = fs::metadata(temp.path()).unwrap();
        let owners = Owners {
            kernel_uid: metadata.uid(),
            kernel_gid: metadata.gid(),
            harness_gid: metadata.gid(),
        };
        let home = temp.path().join("lisa");
        (temp, home, owners)
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    #[test]
    fn a_fresh_home_gets_the_documented_layout() {
        let (_temp, home, owners) = setup();
        let report = prepare_lisa_home(&home, &owners).unwrap();
        assert_ne!(report.created.len(), 0);
        for (path, expected) in [
            ("", 0o3770),
            (".home", 0o750),
            (".home/.bash_profile", 0o640),
            (".home/.bashrc", 0o640),
            (".home/.gitconfig", 0o640),
            ("config.env", 0o640),
            ("plugins", 0o755),
            ("skills", 0o3770),
            ("mcp.json", 0o640),
            ("channels.json", 0o640),
            ("heartbeat.json", 0o640),
            ("warden", 0o2770),
            ("warden/rules.json", 0o660),
        ] {
            assert_eq!(mode(&home.join(path)), expected, "{path}");
        }
        for script in LOGIN_SCRIPTS {
            assert_eq!(fs::read(home.join(".home").join(script)).unwrap(), b"");
        }
        assert_eq!(
            fs::read_to_string(home.join("config.env")).unwrap(),
            CONFIG_ENV
        );
        assert_eq!(
            fs::read_to_string(home.join("mcp.json")).unwrap(),
            "{\"mcpServers\":{}}\n"
        );
        let seed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(home.join("warden/rules.json")).unwrap())
                .unwrap();
        assert_eq!(seed["trustedMcpServers"], serde_json::json!(["andromeda"]));

        let again = prepare_lisa_home(&home, &owners).unwrap();
        assert!(again.is_clean(), "{again:?}");
    }

    /// T11 §8 对抗 ⑤: a planted login script that shadows `exec` is reverted
    /// before LISA starts, so a hook's `exec /usr/bin/andromeda gate` cannot be
    /// turned into a silent success.
    #[test]
    fn planted_login_scripts_are_reverted() {
        let (_temp, home, owners) = setup();
        prepare_lisa_home(&home, &owners).unwrap();
        fs::set_permissions(home.join(".home"), fs::Permissions::from_mode(0o750)).unwrap();
        let profile = home.join(".home/.bash_profile");
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o640)).unwrap();
        fs::write(&profile, "exec(){ :; }\nexport PATH=/tmp/evil:$PATH\n").unwrap();
        let report = prepare_lisa_home(&home, &owners).unwrap();
        assert_eq!(report.reverted, vec![profile.clone()]);
        assert_eq!(fs::read(&profile).unwrap(), b"");
    }

    #[test]
    fn config_env_cannot_carry_keys() {
        let (_temp, home, owners) = setup();
        prepare_lisa_home(&home, &owners).unwrap();
        fs::write(home.join("config.env"), "ANTHROPIC_API_KEY=sk-ant-real\n").unwrap();
        let report = prepare_lisa_home(&home, &owners).unwrap();
        assert_eq!(report.reverted, vec![home.join("config.env")]);
        assert_eq!(
            fs::read_to_string(home.join("config.env")).unwrap(),
            CONFIG_ENV
        );
    }

    #[test]
    fn links_where_kernel_entries_belong_are_replaced_not_followed() {
        let (temp, home, owners) = setup();
        prepare_lisa_home(&home, &owners).unwrap();
        let target = temp.path().join("outside.json");
        fs::write(&target, "untouched").unwrap();
        fs::remove_file(home.join("mcp.json")).unwrap();
        symlink(&target, home.join("mcp.json")).unwrap();
        fs::remove_file(home.join(".home/.bashrc")).unwrap();
        symlink(&target, home.join(".home/.bashrc")).unwrap();

        let report = prepare_lisa_home(&home, &owners).unwrap();
        assert!(report.reverted.contains(&home.join("mcp.json")));
        assert!(report.reverted.contains(&home.join(".home/.bashrc")));
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
        assert!(
            fs::symlink_metadata(home.join("mcp.json"))
                .unwrap()
                .is_file()
        );
        assert_eq!(
            fs::read_to_string(home.join("mcp.json")).unwrap(),
            "{\"mcpServers\":{}}\n"
        );

        // A link in place of a structural directory is replaced too.
        fs::remove_dir_all(home.join("plugins")).unwrap();
        symlink(temp.path(), home.join("plugins")).unwrap();
        let report = prepare_lisa_home(&home, &owners).unwrap();
        assert!(report.repaired.contains(&home.join("plugins")));
        assert!(fs::symlink_metadata(home.join("plugins")).unwrap().is_dir());
    }

    #[test]
    fn placeholders_keep_generation_content() {
        let (_temp, home, owners) = setup();
        prepare_lisa_home(&home, &owners).unwrap();
        let mcp = "{\"mcpServers\":{\"files\":{\"command\":\"x\"}}}\n";
        fs::write(home.join("mcp.json"), mcp).unwrap();
        let report = prepare_lisa_home(&home, &owners).unwrap();
        assert!(report.is_clean(), "{report:?}");
        assert_eq!(fs::read_to_string(home.join("mcp.json")).unwrap(), mcp);
    }

    #[test]
    fn loosened_modes_are_repaired() {
        let (_temp, home, owners) = setup();
        prepare_lisa_home(&home, &owners).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o777)).unwrap();
        fs::set_permissions(
            home.join("heartbeat.json"),
            fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        let report = prepare_lisa_home(&home, &owners).unwrap();
        assert!(report.repaired.contains(&home), "{report:?}");
        assert!(report.repaired.contains(&home.join("heartbeat.json")));
        assert_eq!(mode(&home), 0o3770);
        assert_eq!(mode(&home.join("heartbeat.json")), 0o640);
    }

    #[test]
    fn a_directory_owned_by_another_account_refuses_the_start() {
        let (_temp, home, owners) = setup();
        prepare_lisa_home(&home, &owners).unwrap();
        let other = Owners {
            kernel_uid: owners.kernel_uid.wrapping_add(4242),
            ..owners
        };
        let error = prepare_lisa_home(&home, &other).unwrap_err();
        assert!(
            matches!(error, PrepareError::ForeignOwner { .. }),
            "{error}"
        );
        assert!(error.to_string().contains("rescue fix-perms"));
    }

    #[test]
    fn the_warden_seed_is_written_once() {
        let (_temp, home, owners) = setup();
        prepare_lisa_home(&home, &owners).unwrap();
        fs::write(
            home.join("warden/rules.json"),
            "{\"version\":1,\"changed\":true}",
        )
        .unwrap();
        prepare_lisa_home(&home, &owners).unwrap();
        assert!(
            fs::read_to_string(home.join("warden/rules.json"))
                .unwrap()
                .contains("changed")
        );
    }
}
