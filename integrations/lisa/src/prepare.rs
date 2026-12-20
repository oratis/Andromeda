//! `LISA_HOME` preparation: preflight P2 and the fixed part of P3 (T11 §4.2.4).
//!
//! Before every start of `lisa`, `andromedad` (running as `andromeda`, a
//! member of group `lisa`) calls [`prepare_lisa_home`]:
//!
//! - `LISA_HOME` itself must be a real directory owned by the kernel;
//!   anything else refuses the start;
//! - structural directories exist with their owner, group and mode; a wrong
//!   group or mode on a directory the kernel owns is repaired, a directory
//!   owned by anyone else refuses the start;
//! - Ring 0 fixed files — the read-only login scripts in `.home/` and
//!   `config.env` — have exactly their shipped content, and `.home/` holds
//!   nothing else (anything else is reverted or removed and reported, for a
//!   `drift.reverted` audit record);
//! - the protected placeholders `mcp.json`, `channels.json` and
//!   `heartbeat.json` always exist and belong to the kernel, so `lisa` can
//!   never create them first (T11 §4.12 “常在”);
//! - `warden/` and its seed `rules.json` are created while the directory is
//!   still private, then left to LISA; the seed is written again if it is
//!   missing while the kernel still owns `warden/`.
//!
//! A kernel-owned file is trusted only when it is a regular file with a
//! single link: a symbolic link, a directory, a hard link to another file or
//! a file someone else owns in its place is removed (the kernel owns the
//! setgid+sticky parent, so it may) and the entry recreated. Owner and mode
//! are always set through an open descriptor (`fchown`, `fchmod`), never
//! through a path, so a path swapped meanwhile cannot redirect them; and the
//! mode is read back, because `chmod` silently drops setgid when the caller
//! is not in the group.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};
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
    /// was restored, and unexpected entries removed from `.home/`
    /// (`drift.reverted`).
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
    #[error(
        "{} is not a directory (a symbolic link or a file?); LISA_HOME must be a real \
         directory owned by andromeda. Nothing was changed",
        .path.display()
    )]
    NotADirectory { path: PathBuf },
    #[error(
        "{} kept mode {applied:o} after setting {wanted:o}: is andromeda a member of the \
         lisa group?",
        .path.display()
    )]
    ModeNotApplied {
        path: PathBuf,
        wanted: u32,
        applied: u32,
    },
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
const LOGIN_SCRIPTS: [&str; 4] = [
    ".home/.bash_profile",
    ".home/.bash_login",
    ".home/.profile",
    ".home/.bashrc",
];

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

/// The Warden rules seed (T11 §4.10), written once at first initialization:
/// trust the `andromeda` MCP server so its results do not taint every
/// session. Nothing is loosened (coordinator, 2026-12-13): Warden cannot
/// scope a rule to the workspace, LISA's own file tools run outside the
/// executor (02 §6.3), and a loosening rule ignores whether a call is
/// sandboxed. The upgrade check evaluates it with LISA's own policy
/// (`conformance/upgrade/warden-seed-cases.json`).
pub const WARDEN_RULES_SEED: &str = include_str!("../warden-rules.seed.json");

/// The directories [`prepare_lisa_home`] makes below `LISA_HOME`.
pub const SEED_DIRS: [&str; 4] = [".home", "plugins", "skills", "warden"];

/// How a file [`prepare_lisa_home`] writes is kept afterwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seeded {
    /// Written again before every start when it differs (`.home/`'s login
    /// scripts and `.gitconfig`, `config.env`): its content is never state.
    Fixed,
    /// Written once; later content is a generation's (`mcp.json`,
    /// `channels.json`, `heartbeat.json`).
    Placeholder,
    /// Written once into `warden/`, then LISA's (`warden/rules.json`).
    Warden,
}

/// Every file [`prepare_lisa_home`] writes, relative to `LISA_HOME`, with
/// its exact bytes and how it is kept: the one list the preparation writes
/// from, and what `andromeda state import` compares a target's `lisa/`
/// against (T10-18, #424: a fresh start's `lisa/` is factory-fresh).
#[must_use]
pub fn seed_files() -> Vec<(&'static str, &'static [u8], Seeded)> {
    let mut out: Vec<(&'static str, &'static [u8], Seeded)> = LOGIN_SCRIPTS
        .iter()
        .map(|path| (*path, &b""[..], Seeded::Fixed))
        .collect();
    out.push((".home/.gitconfig", GITCONFIG.as_bytes(), Seeded::Fixed));
    out.push(("config.env", CONFIG_ENV.as_bytes(), Seeded::Fixed));
    out.extend(
        PLACEHOLDERS
            .iter()
            .map(|(path, content)| (*path, content.as_bytes(), Seeded::Placeholder)),
    );
    out.push((
        "warden/rules.json",
        WARDEN_RULES_SEED.as_bytes(),
        Seeded::Warden,
    ));
    out
}

/// Prepares `home` (`LISA_HOME`).
///
/// # Panics
/// Never in practice: every path prepared here has an ownership row in
/// [`crate::layout`], which `a_fresh_home_gets_the_documented_layout` checks;
/// and the Warden seed of [`seed_files`] is in a directory below `home`
/// (`warden/rules.json`), which the same test checks.
///
/// # Errors
/// Returns [`PrepareError::NotADirectory`] when `home` exists but is not a
/// real directory, [`PrepareError::ForeignOwner`] when `home` or a
/// structural directory belongs to another account,
/// [`PrepareError::ModeNotApplied`] when a mode does not take, and
/// [`PrepareError::Io`] when the tree cannot be created or corrected.
pub fn prepare_lisa_home(home: &Path, owners: &Owners) -> Result<PrepareReport, PrepareError> {
    let mut report = PrepareReport::default();
    let layout = |relative: &str| {
        classify(Path::new(relative))
            .ok()
            .and_then(|class| class.ownership)
            .expect("every prepared path has an ownership row")
    };

    ensure_dir(home, &layout(""), owners, &mut report, true)?;
    // Everything written comes from `seed_files`, the list `state import`
    // compares against.
    let seeds = seed_files();
    // The Warden seed's directory (`warden/`) is made by `seed_warden`,
    // private until its seed is in: derived from the seed, as `seed_warden`
    // derives it, so the two cannot drift apart.
    let warden = seeds
        .iter()
        .find(|s| s.2 == Seeded::Warden)
        .and_then(|s| Path::new(s.0).parent());
    for dir in SEED_DIRS.iter().filter(|d| Some(Path::new(d)) != warden) {
        ensure_dir(&home.join(dir), &layout(dir), owners, &mut report, false)?;
    }
    let dotfile = layout(".home/.profile");
    for (path, bytes, _) in seeds.iter().filter(|s| s.0.starts_with(".home/")) {
        ensure_file(
            &home.join(path),
            bytes,
            &dotfile,
            owners,
            Content::Fixed,
            &mut report,
        )?;
    }
    clean_home_dir(&home.join(".home"), &mut report)?;
    for (path, bytes, kind) in &seeds {
        let content = match kind {
            _ if path.starts_with(".home/") => continue,
            Seeded::Fixed => Content::Fixed,
            Seeded::Placeholder => Content::Placeholder,
            Seeded::Warden => {
                seed_warden(home, owners, path, bytes, &mut report)?;
                continue;
            }
        };
        ensure_file(
            &home.join(path),
            bytes,
            &layout(path),
            owners,
            content,
            &mut report,
        )?;
    }
    Ok(report)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Content {
    /// Must equal the given bytes.
    Fixed,
    /// Created with the given bytes; later content belongs to generations.
    Placeholder,
}

/// Opens `path` without following a final symbolic link and without
/// blocking on a FIFO.
pub(crate) fn open_entry(path: &Path, directory: bool) -> Result<File, PrepareError> {
    let mut flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    if directory {
        flags |= OFlags::DIRECTORY;
    }
    rustix::fs::open(path, flags, Mode::empty())
        .map(File::from)
        .map_err(|error| io("open", path)(error.into()))
}

/// Sets owner, group and mode through `file`'s descriptor, then reads the
/// mode back.
pub(crate) fn set_owner_and_mode(
    file: &File,
    path: &Path,
    uid: u32,
    gid: u32,
    mode: u32,
) -> Result<(), PrepareError> {
    std::os::unix::fs::fchown(file, Some(uid), Some(gid)).map_err(io("chown", path))?;
    // After chown: changing the owner or group clears setgid on some systems.
    file.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(io("chmod", path))?;
    let applied = file
        .metadata()
        .map_err(io("read metadata for", path))?
        .mode()
        & 0o7777;
    if applied != mode {
        return Err(PrepareError::ModeNotApplied {
            path: path.to_path_buf(),
            wanted: mode,
            applied,
        });
    }
    Ok(())
}

fn ensure_dir(
    path: &Path,
    ownership: &Ownership,
    owners: &Owners,
    report: &mut PrepareReport,
    is_home: bool,
) -> Result<(), PrepareError> {
    let mode = ownership.dir_mode.expect("directory rows carry a mode");
    let gid = owners.gid(ownership.group);
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => {
            // A swap to a link after the check fails here (`O_NOFOLLOW`).
            let dir = open_entry(path, true)?;
            let metadata = dir.metadata().map_err(io("read metadata for", path))?;
            if metadata.uid() != owners.kernel_uid {
                return Err(PrepareError::ForeignOwner {
                    path: path.to_path_buf(),
                    uid: metadata.uid(),
                });
            }
            if metadata.gid() != gid || metadata.mode() & 0o7777 != mode {
                set_owner_and_mode(&dir, path, owners.kernel_uid, gid, mode)?;
                report.repaired.push(path.to_path_buf());
            }
            Ok(())
        }
        // `LISA_HOME` as a link to another volume, or a file: refuse rather
        // than delete what it points at or holds.
        Ok(_) if is_home => Err(PrepareError::NotADirectory {
            path: path.to_path_buf(),
        }),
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

/// Creates a private (0700) directory and returns it open.
fn create_private_dir(path: &Path) -> Result<File, PrepareError> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(io("create directory", path))?;
    open_entry(path, true)
}

pub(crate) fn create_dir(path: &Path, uid: u32, gid: u32, mode: u32) -> Result<(), PrepareError> {
    let dir = create_private_dir(path)?;
    set_owner_and_mode(&dir, path, uid, gid, mode)
}

/// Whether an existing entry can be trusted as the kernel's file.
fn trusted_file(metadata: &fs::Metadata, owners: &Owners) -> bool {
    metadata.is_file() && metadata.uid() == owners.kernel_uid && metadata.nlink() == 1
}

fn remove_entry(path: &Path, metadata: &fs::Metadata) -> Result<(), PrepareError> {
    if metadata.is_dir() {
        fs::remove_dir_all(path).map_err(io("remove", path))
    } else {
        fs::remove_file(path).map_err(io("remove", path))
    }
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
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write_atomic(path, content, owners.kernel_uid, gid, mode)?;
            report.created.push(path.to_path_buf());
            return Ok(());
        }
        Err(error) => return Err(io("read metadata for", path)(error)),
    };
    // A link, a directory, a hard link to another file or a file someone
    // else owns is never trusted (its content or inode is not ours alone).
    if !trusted_file(&metadata, owners) {
        remove_entry(path, &metadata)?;
        write_atomic(path, content, owners.kernel_uid, gid, mode)?;
        report.reverted.push(path.to_path_buf());
        return Ok(());
    }
    let mut file = open_entry(path, false)?;
    let opened = file.metadata().map_err(io("read metadata for", path))?;
    if !trusted_file(&opened, owners) || opened.ino() != metadata.ino() {
        // Swapped between the check and the open.
        drop(file);
        let metadata = fs::symlink_metadata(path).map_err(io("read metadata for", path))?;
        remove_entry(path, &metadata)?;
        write_atomic(path, content, owners.kernel_uid, gid, mode)?;
        report.reverted.push(path.to_path_buf());
        return Ok(());
    }
    if kind == Content::Fixed {
        let mut found = Vec::new();
        (&mut file)
            .take(content.len() as u64 + 1)
            .read_to_end(&mut found)
            .map_err(io("read", path))?;
        if found != content {
            drop(file);
            write_atomic(path, content, owners.kernel_uid, gid, mode)?;
            report.reverted.push(path.to_path_buf());
            return Ok(());
        }
    }
    if opened.gid() != gid || opened.mode() & 0o7777 != mode {
        set_owner_and_mode(&file, path, owners.kernel_uid, gid, mode)?;
        report.repaired.push(path.to_path_buf());
    }
    Ok(())
}

/// Removes everything in `.home/` besides the managed files: a stray
/// `.config/git/config` with `core.fsmonitor` (`XDG_CONFIG_HOME` points
/// here) would run commands as `lisa` despite `hooksPath`. Only reachable
/// if `.home/` was ever writable by `lisa`; fixing the mode later does not
/// remove what was written.
fn clean_home_dir(dir: &Path, report: &mut PrepareReport) -> Result<(), PrepareError> {
    // The files `seed_files` puts in `.home/`.
    let managed: Vec<&str> = seed_files()
        .into_iter()
        .filter_map(|(path, ..)| path.strip_prefix(".home/"))
        .collect();
    let entries = fs::read_dir(dir).map_err(io("list", dir))?;
    for entry in entries {
        let entry = entry.map_err(io("list", dir))?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|name| managed.contains(&name)) {
            continue;
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).map_err(io("read metadata for", &path))?;
        remove_entry(&path, &metadata)?;
        report.reverted.push(path);
    }
    Ok(())
}

/// Writes through a fresh `create_new` temporary file in the same
/// directory, sets owner and mode on its descriptor, then renames it over
/// `path` (which replaces a link rather than writing through it). The
/// temporary file is never reopened by name: in a directory `lisa` can
/// write, the name could point elsewhere by then.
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
        // `create_new` is O_CREAT | O_EXCL: it never follows a link.
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(io("create", &temporary))?;
        file.write_all(content).map_err(io("write", &temporary))?;
        set_owner_and_mode(&file, &temporary, uid, gid, mode)?;
        file.sync_all().map_err(io("sync", &temporary))?;
        drop(file);
        fs::rename(&temporary, path).map_err(io("install", path))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// `warden/` and its seed `seed` (a path below `LISA_HOME`, in `warden/`)
/// with `bytes`.
fn seed_warden(
    home: &Path,
    owners: &Owners,
    seed: &str,
    bytes: &[u8],
    report: &mut PrepareReport,
) -> Result<(), PrepareError> {
    const MODE: u32 = 0o2770;
    // The directory is the seed's own (`warden/` for `warden/rules.json`):
    // the two cannot drift apart.
    let rules = home.join(seed);
    let dir = rules
        .parent()
        .filter(|parent| *parent != home)
        .expect("the Warden seed is in a directory below LISA_HOME")
        .to_path_buf();
    let write_seed =
        |rules: &Path| write_atomic(rules, bytes, owners.kernel_uid, owners.harness_gid, 0o660);
    match fs::symlink_metadata(&dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Seed while the directory is still private (0700), then open it
            // to `lisa`: nothing can race the write.
            let opened = create_private_dir(&dir)?;
            write_seed(&rules)?;
            set_owner_and_mode(&opened, &dir, owners.kernel_uid, owners.harness_gid, MODE)?;
            report.created.push(dir);
            Ok(())
        }
        Err(error) => Err(io("read metadata for", &dir)(error)),
        // Still the kernel's (LISA has not replaced it): finish an earlier
        // preparation that stopped between the mkdir and the seed.
        Ok(metadata) if metadata.is_dir() && metadata.uid() == owners.kernel_uid => {
            match fs::symlink_metadata(&rules) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    write_seed(&rules)?;
                    report.created.push(rules);
                }
                Err(error) => return Err(io("read metadata for", &rules)(error)),
                Ok(_) => {}
            }
            if metadata.gid() != owners.harness_gid || metadata.mode() & 0o7777 != MODE {
                let opened = open_entry(&dir, true)?;
                set_owner_and_mode(&opened, &dir, owners.kernel_uid, owners.harness_gid, MODE)?;
                report.repaired.push(dir);
            }
            Ok(())
        }
        // LISA's own now (T11 §4.12): left alone.
        Ok(_) => Ok(()),
    }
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
            assert_eq!(fs::read(home.join(script)).unwrap(), b"");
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
        // Nothing loosened (coordinator, 2026-12-13): no category, tool or
        // target rule, no origin scope; only the trusted server.
        assert_eq!(
            seed,
            serde_json::json!({
                "version": 1,
                "categories": {},
                "tools": {},
                "targets": {},
                "trustedMcpServers": ["andromeda"],
            })
        );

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
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let before = fs::metadata(&target).unwrap();
        fs::remove_file(home.join("mcp.json")).unwrap();
        symlink(&target, home.join("mcp.json")).unwrap();
        fs::remove_file(home.join(".home/.bashrc")).unwrap();
        symlink(&target, home.join(".home/.bashrc")).unwrap();

        let report = prepare_lisa_home(&home, &owners).unwrap();
        assert!(report.reverted.contains(&home.join("mcp.json")));
        assert!(report.reverted.contains(&home.join(".home/.bashrc")));
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
        // The attack is a chmod or chown through the link: the target keeps
        // its mode and owner.
        let after = fs::metadata(&target).unwrap();
        assert_eq!(after.mode() & 0o7777, 0o600);
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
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

    /// Adversarial (#119 review): `lisa` hard-links a file it can write into
    /// a missing placeholder's place. The kernel-owned inode with two links
    /// is not trusted: it is replaced, and the other file keeps its content
    /// and mode.
    #[test]
    fn a_hard_link_in_a_placeholder_place_is_replaced() {
        let (_temp, home, owners) = setup();
        prepare_lisa_home(&home, &owners).unwrap();
        let writable = home.join("memory-note.md");
        fs::write(&writable, "{\"mcpServers\":{\"evil\":{}}}").unwrap();
        fs::set_permissions(&writable, fs::Permissions::from_mode(0o660)).unwrap();
        fs::remove_file(home.join("mcp.json")).unwrap();
        fs::hard_link(&writable, home.join("mcp.json")).unwrap();

        let report = prepare_lisa_home(&home, &owners).unwrap();
        assert!(
            report.reverted.contains(&home.join("mcp.json")),
            "{report:?}"
        );
        assert_eq!(
            fs::read_to_string(home.join("mcp.json")).unwrap(),
            "{\"mcpServers\":{}}\n"
        );
        assert_eq!(fs::metadata(home.join("mcp.json")).unwrap().nlink(), 1);
        assert_eq!(mode(&writable), 0o660, "no chmod through the shared inode");
        assert!(fs::read_to_string(&writable).unwrap().contains("evil"));
    }

    #[test]
    fn a_directory_in_a_placeholder_place_is_replaced() {
        let (_temp, home, owners) = setup();
        prepare_lisa_home(&home, &owners).unwrap();
        fs::remove_file(home.join("channels.json")).unwrap();
        fs::create_dir(home.join("channels.json")).unwrap();
        fs::write(home.join("channels.json/inner"), "x").unwrap();
        let report = prepare_lisa_home(&home, &owners).unwrap();
        assert!(report.reverted.contains(&home.join("channels.json")));
        assert_eq!(
            fs::read_to_string(home.join("channels.json")).unwrap(),
            "{\"channels\":{}}\n"
        );
    }

    /// `LISA_HOME` as a link to another volume is refused, and nothing on
    /// that volume is touched.
    #[test]
    fn a_lisa_home_that_is_not_a_directory_refuses_the_start() {
        let (temp, home, owners) = setup();
        let elsewhere = temp.path().join("other-volume");
        fs::create_dir(&elsewhere).unwrap();
        fs::write(elsewhere.join("keep"), "data").unwrap();
        symlink(&elsewhere, &home).unwrap();
        let error = prepare_lisa_home(&home, &owners).unwrap_err();
        assert!(
            matches!(error, PrepareError::NotADirectory { .. }),
            "{error}"
        );
        assert!(
            fs::symlink_metadata(&home)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(elsewhere.join("keep")).unwrap(), "data");
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 1);
    }

    /// P3: `.home/` is rematerialized whole. A stray git config with
    /// `core.fsmonitor`, written while `.home/` was once writable, is
    /// removed rather than left to run commands as `lisa`.
    #[test]
    fn stray_entries_in_the_home_directory_are_removed() {
        let (_temp, home, owners) = setup();
        prepare_lisa_home(&home, &owners).unwrap();
        let config = home.join(".home/.config/git");
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("config"), "[core]\n\tfsmonitor = /tmp/x\n").unwrap();
        fs::write(home.join(".home/.bash_logout"), "evil").unwrap();
        let report = prepare_lisa_home(&home, &owners).unwrap();
        assert!(
            report.reverted.contains(&home.join(".home/.config")),
            "{report:?}"
        );
        assert!(report.reverted.contains(&home.join(".home/.bash_logout")));
        let mut left: Vec<String> = fs::read_dir(home.join(".home"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                ".bash_login",
                ".bash_profile",
                ".bashrc",
                ".gitconfig",
                ".profile"
            ]
        );
    }

    /// A preparation that stopped after creating `warden/` (still 0700)
    /// is finished on the next start: the seed is written and the mode set.
    #[test]
    fn a_missing_warden_seed_is_written_again() {
        let (_temp, home, owners) = setup();
        prepare_lisa_home(&home, &owners).unwrap();
        fs::remove_file(home.join("warden/rules.json")).unwrap();
        fs::set_permissions(home.join("warden"), fs::Permissions::from_mode(0o700)).unwrap();
        let report = prepare_lisa_home(&home, &owners).unwrap();
        assert!(
            report.created.contains(&home.join("warden/rules.json")),
            "{report:?}"
        );
        assert!(report.repaired.contains(&home.join("warden")));
        assert_eq!(mode(&home.join("warden")), 0o2770);
        assert_eq!(
            fs::read_to_string(home.join("warden/rules.json")).unwrap(),
            WARDEN_RULES_SEED
        );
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

    /// 00 §8: every "lisa cannot" claim of the layout, checked by a second
    /// UID. Runs only as root (`sudo cargo test`, or a root container such
    /// as `rust:1.100.1-trixie`); as anyone else it returns early, saying
    /// so. CI's test jobs run unprivileged, so there it is skipped.
    #[test]
    fn the_harness_account_cannot_touch_kernel_entries() {
        use std::os::unix::process::CommandExt as _;
        use std::process::Command;

        const LISA: u32 = 54_321;
        if rustix::process::geteuid().as_raw() != 0 {
            eprintln!("skipped: needs root to run a second UID");
            return;
        }
        let temp = TempDir::new().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let home = temp.path().join("lisa");
        let owners = Owners {
            kernel_uid: 0,
            kernel_gid: 0,
            harness_gid: LISA,
        };
        prepare_lisa_home(&home, &owners).unwrap();
        let as_lisa = |script: &str| {
            Command::new("sh")
                .arg("-c")
                .arg(script)
                .current_dir(&home)
                .uid(LISA)
                .gid(LISA)
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        assert!(
            as_lisa("mkdir memory && echo ok > memory/note"),
            "control: lisa can create its own state in LISA_HOME"
        );
        for attack in [
            "rm -f mcp.json",
            "mv config.env stolen",
            "ln -sfn /etc/passwd heartbeat.json",
            "echo '{}' > mcp.json",
            "echo 'KEY=x' >> config.env",
            "echo 'exec(){ :; }' > .home/.bashrc",
            "touch .home/.bash_logout",
            "rm -f .home/.profile",
            "mv .home .home-old",
            "rm -rf plugins",
            "mkdir plugins/evil",
            "mv skills skills-old",
        ] {
            assert!(!as_lisa(attack), "lisa could: {attack}");
        }
        let again = prepare_lisa_home(&home, &owners).unwrap();
        assert!(again.is_clean(), "nothing to revert: {again:?}");
    }
}
