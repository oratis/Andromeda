//! `andromedad --check`: configuration and state-volume checks without
//! starting any service (T04 §4.2). Image builds run it before any state
//! volume exists, so a missing volume is reported as "first start will
//! initialize" and is not an error (T12).

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use andromeda_core::InstallLayout;

use crate::accounts::{self, AccountDb};
use crate::config::{self, LoadedConfig, TrustedOwner};
use crate::startup::{StartupFailure, Step};

/// What `--check` found when it did not refuse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    pub config: PathBuf,
    pub home: PathBuf,
    pub volume: VolumeState,
    /// What the file sets to no effect ([`config::DeploymentConfig::unused_settings`]).
    pub unused: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VolumeState {
    /// No state volume yet; the first start initializes it.
    Absent,
    /// The volume exists but `kernel/` does not; the first start creates it.
    Uninitialized,
    /// `kernel/` exists and every entry is private to its owner.
    Private { entries: usize },
}

impl std::fmt::Display for CheckReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "andromedad: deployment config {} is valid",
            self.config.display()
        )?;
        for setting in &self.unused {
            writeln!(
                f,
                "andromedad: warning: {setting} is set, but has no effect in this version"
            )?;
        }
        match &self.volume {
            VolumeState::Absent => write!(
                f,
                "andromedad: state volume {} does not exist; the first start will initialize it",
                self.home.display()
            ),
            VolumeState::Uninitialized => write!(
                f,
                "andromedad: state volume {} has no kernel/ directory; the first start will initialize it",
                self.home.display()
            ),
            VolumeState::Private { entries } => write!(
                f,
                "andromedad: state volume {}: kernel/ and its {entries} entries are private",
                self.home.display()
            ),
        }
    }
}

/// Run the checks that need no listeners or helper. The "who am I" part of
/// step 2 is skipped: operators run `--check` as root.
///
/// # Errors
/// The first failing step, formatted as in F07 §3.5.
pub fn run(
    config_path: &Path,
    owner: TrustedOwner,
    layout: &InstallLayout,
    db: Box<dyn AccountDb>,
) -> Result<CheckReport, StartupFailure> {
    let LoadedConfig {
        path,
        paths,
        config,
    } = config::load(config_path, owner, layout)?;
    let resolved = accounts::resolve(&config.accounts, db)?;
    // Step 10's configuration, so `--check` refuses what the start would.
    crate::secrets::settings(&config)?;
    let home = paths.home().to_owned();
    let volume = state_volume(
        &home,
        &paths.kernel_dir(),
        Some((&config.accounts.kernel, resolved.kernel)),
    )?;
    Ok(CheckReport {
        config: path,
        home,
        volume,
        unused: config.unused_settings(),
    })
}

/// Ownership and permission checks of startup step 3: `kernel/` is a
/// directory, everything under it belongs to the kernel account, directories
/// are 0700 or stricter and files 0600 or stricter (00 §3.3). Symbolic links,
/// FIFOs, sockets and devices are refused: the kernel never creates them, and
/// a link could redirect a private write.
///
/// # Errors
/// `volume_owner` or `kernel_permissions`, naming the first offending entry
/// and how many more there are.
pub fn state_volume(
    home: &Path,
    kernel: &Path,
    owner: Option<(&str, u32)>,
) -> Result<VolumeState, StartupFailure> {
    let io_failure = |path: &Path, error: std::io::Error| {
        StartupFailure::new(
            Step::StateVolume,
            "kernel_permissions",
            format!("cannot inspect {}: {error}", path.display()),
            "sudo andromeda rescue fix-perms",
        )
    };
    match std::fs::symlink_metadata(home) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(VolumeState::Absent),
        Err(e) => return Err(io_failure(home, e)),
        Ok(_) => {}
    }
    match std::fs::symlink_metadata(kernel) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(VolumeState::Uninitialized);
        }
        Err(e) => return Err(io_failure(kernel, e)),
        Ok(meta) if !meta.is_dir() => {
            return Err(StartupFailure::new(
                Step::StateVolume,
                "kernel_permissions",
                format!("{} is not a directory", kernel.display()),
                "sudo andromeda rescue fix-perms",
            ));
        }
        Ok(_) => {}
    }
    let mut problems = Vec::new();
    let mut foreign = Vec::new();
    let mut entries = 0usize;
    let mut stack = vec![kernel.to_owned()];
    while let Some(path) = stack.pop() {
        let meta = std::fs::symlink_metadata(&path).map_err(|e| io_failure(&path, e))?;
        let mode = meta.mode() & 0o7777;
        let file_type = meta.file_type();
        if let Some((name, uid)) = owner
            && meta.uid() != uid
        {
            foreign.push(format!(
                "{} is owned by uid {}, expected \"{name}\" (uid {uid})",
                path.display(),
                meta.uid()
            ));
        }
        if file_type.is_symlink() {
            problems.push(format!("{} is a symbolic link", path.display()));
            continue;
        }
        if !file_type.is_dir() && !file_type.is_file() {
            // FIFOs, sockets and devices are never part of the kernel state.
            problems.push(format!(
                "{} is not a regular file or directory",
                path.display()
            ));
            continue;
        }
        let allowed = if file_type.is_dir() { 0o700 } else { 0o600 };
        if mode & !allowed != 0 {
            problems.push(format!(
                "{} is mode {mode:04o}, must be {allowed:04o} or stricter",
                path.display()
            ));
        }
        if path != kernel {
            entries += 1;
        }
        if file_type.is_dir() {
            let mut children = std::fs::read_dir(&path)
                .map_err(|e| io_failure(&path, e))?
                .map(|entry| entry.map(|e| e.path()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| io_failure(&path, e))?;
            children.sort();
            stack.extend(children.into_iter().rev());
        }
    }
    for (code, list) in [
        ("volume_owner", &foreign),
        ("kernel_permissions", &problems),
    ] {
        if let Some(first) = list.first() {
            let more = list.len() - 1;
            let message = if more == 0 {
                first.clone()
            } else {
                format!("{first} (and {more} more)")
            };
            return Err(StartupFailure::new(
                Step::StateVolume,
                code,
                message,
                "sudo andromeda rescue fix-perms",
            ));
        }
    }
    Ok(VolumeState::Private { entries })
}
