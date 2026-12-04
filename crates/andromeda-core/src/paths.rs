//! Pure deployment path resolution. Callers supply configuration and platform directories.

use std::path::{Component, Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;

/// Compatibility with the deployed v1 Linux service and the v1 development CLI.
pub mod v1 {
    pub const SYSTEM_RUNTIME_NAME: &str = "andromeda-taskd";
    pub const SYSTEM_TOKEN_PATH: &str = "/run/andromeda-taskd/token";
    pub const SYSTEM_STATE_DIR: &str = "/var/lib/andromeda-taskd/state";
    pub const DEV_TOKEN_PATH: &str = ".andromeda/taskd-token";
    pub const DEV_STATE_DIR: &str = ".andromeda/state";
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallLayout {
    LinuxFhs,
    FreeBsdLocal,
    AndroidApp {
        files_dir: PathBuf,
        native_lib_dir: PathBuf,
    },
}

/// Compiled-in system installation, if this target has one. An Android host supplies its app directories.
#[must_use]
pub const fn install_layout() -> Option<InstallLayout> {
    if cfg!(target_os = "linux") {
        Some(InstallLayout::LinuxFhs)
    } else if cfg!(target_os = "freebsd") {
        Some(InstallLayout::FreeBsdLocal)
    } else {
        None
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PathsConfig {
    pub home: Option<PathBuf>,
    pub runtime_dir: Option<PathBuf>,
    pub workspace: Option<PathBuf>,
    pub workspace_aliases: Vec<PathBuf>,
    pub bin_dir: Option<PathBuf>,
    /// On Android the host supplies the extracted, versioned assets directory.
    pub lib_dir: Option<PathBuf>,
    /// On Android the host supplies its app cache directory with the Andromeda subdirectory.
    pub cache_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Executable {
    Andromeda,
    Andromedad,
    Sandbox,
    Init,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PathsError {
    #[error("missing deployment path {0}")]
    Missing(&'static str),
    #[error("{0} must be an absolute path without NUL or a parent component")]
    Invalid(&'static str),
}

fn checked(path: &Path, field: &'static str) -> Result<PathBuf, PathsError> {
    if path.as_os_str().as_encoded_bytes().contains(&0)
        || path.components().any(|c| c == Component::ParentDir)
    {
        return Err(PathsError::Invalid(field));
    }
    crate::normalized_absolute(path).ok_or(PathsError::Invalid(field))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Platform {
    Linux,
    FreeBsd,
    Android,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    platform: Platform,
    home: PathBuf,
    bin_dir: PathBuf,
    sbin_dir: PathBuf,
    lib_dir: PathBuf,
    config_dir: PathBuf,
    runtime_dir: PathBuf,
    spawner_private_dir: Option<PathBuf>,
    workspace_override: Option<PathBuf>,
    workspace_aliases: Vec<PathBuf>,
    cache_override: Option<PathBuf>,
}

macro_rules! descendants {
    ($base:ident; $( $name:ident => $suffix:literal ),+ $(,)?) => {
        $(
            #[must_use]
            pub fn $name(&self) -> PathBuf {
                self.$base().join($suffix)
            }
        )+
    };
}

impl Paths {
    /// Resolve platform defaults. Android also needs the host-supplied paths in [`PathsConfig`].
    ///
    /// # Errors
    /// Returns the first missing or invalid deployment path.
    pub fn for_layout(layout: &InstallLayout) -> Result<Self, PathsError> {
        Self::resolve(layout, &PathsConfig::default())
    }

    /// Build a layout without filesystem or environment access.
    ///
    /// # Errors
    /// Rejects relative paths, parent components, NULs and absent Android deployment data.
    pub fn resolve(layout: &InstallLayout, cfg: &PathsConfig) -> Result<Self, PathsError> {
        let mut lib = cfg
            .lib_dir
            .as_deref()
            .map(|p| checked(p, "lib_dir"))
            .transpose()?;
        let cache = cfg
            .cache_dir
            .as_deref()
            .map(|p| checked(p, "cache_dir"))
            .transpose()?;
        let mut paths = match layout {
            InstallLayout::LinuxFhs => {
                Self::system(Platform::Linux, "/usr", "/run", "/var/lib/andromeda")
            }
            InstallLayout::FreeBsdLocal => Self::system(
                Platform::FreeBsd,
                "/usr/local",
                "/var/run",
                "/var/db/andromeda",
            ),
            InstallLayout::AndroidApp {
                files_dir,
                native_lib_dir,
            } => {
                let files = checked(files_dir, "files_dir")?;
                let bin_dir = checked(native_lib_dir, "native_lib_dir")?;
                let lib_dir = lib.take().ok_or(PathsError::Missing("lib_dir"))?;
                if cache.is_none() {
                    return Err(PathsError::Missing("cache_dir"));
                }
                Self {
                    platform: Platform::Android,
                    home: files.join("andromeda"),
                    bin_dir: bin_dir.clone(),
                    sbin_dir: bin_dir,
                    lib_dir,
                    config_dir: files.join("etc"),
                    runtime_dir: files.join("run"),
                    spawner_private_dir: None,
                    workspace_override: None,
                    workspace_aliases: vec![],
                    cache_override: None,
                }
            }
        };
        if let Some(home) = &cfg.home {
            paths.home = checked(home, "home")?;
        }
        if let Some(runtime) = &cfg.runtime_dir {
            paths.runtime_dir = checked(runtime, "runtime_dir")?;
        }
        if let Some(bin) = &cfg.bin_dir {
            paths.bin_dir = checked(bin, "bin_dir")?;
            if paths.platform != Platform::FreeBsd {
                paths.sbin_dir.clone_from(&paths.bin_dir);
            }
        }
        if let Some(lib) = lib {
            paths.lib_dir = lib;
        }
        paths.workspace_override = cfg
            .workspace
            .as_deref()
            .map(|p| checked(p, "workspace"))
            .transpose()?;
        paths.cache_override = cache;
        for alias in &cfg.workspace_aliases {
            let alias = checked(alias, "workspace_aliases")?;
            if !paths.workspace_aliases.contains(&alias) {
                paths.workspace_aliases.push(alias);
            }
        }
        Ok(paths)
    }

    fn system(platform: Platform, prefix: &str, run: &str, home: &str) -> Self {
        let prefix = Path::new(prefix);
        let run = Path::new(run);
        Self {
            platform,
            home: home.into(),
            bin_dir: prefix.join("bin"),
            sbin_dir: prefix.join(if platform == Platform::FreeBsd {
                "sbin"
            } else {
                "bin"
            }),
            lib_dir: prefix.join("lib/andromeda"),
            config_dir: if platform == Platform::Linux {
                "/etc/andromeda".into()
            } else {
                prefix.join("etc/andromeda")
            },
            runtime_dir: run.join("andromeda"),
            spawner_private_dir: Some(run.join("andromeda-sandbox")),
            workspace_override: None,
            workspace_aliases: vec![],
            cache_override: None,
        }
    }

    /// Override the state volume and rebase all of its derived paths.
    ///
    /// # Errors
    /// Returns an error if the new home is invalid.
    pub fn with_home(mut self, home: impl AsRef<Path>) -> Result<Self, PathsError> {
        self.home = checked(home.as_ref(), "home")?;
        Ok(self)
    }

    #[must_use]
    pub fn home(&self) -> &Path {
        &self.home
    }
    #[must_use]
    pub fn bin_dir(&self) -> &Path {
        &self.bin_dir
    }
    #[must_use]
    pub fn lib_dir(&self) -> &Path {
        &self.lib_dir
    }
    #[must_use]
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }
    #[must_use]
    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }
    #[must_use]
    pub fn spawner_private_dir(&self) -> Option<&Path> {
        self.spawner_private_dir.as_deref()
    }

    /// Executable as installed on this platform. Only Linux ships the container init.
    #[must_use]
    pub fn bin(&self, exe: Executable) -> Option<PathBuf> {
        let name = match exe {
            Executable::Andromeda => "andromeda",
            Executable::Andromedad => "andromedad",
            Executable::Sandbox => "andromeda-sandbox",
            Executable::Init if self.platform == Platform::Linux => "andromeda-init",
            Executable::Init => return None,
        };
        if self.platform == Platform::Android {
            Some(
                self.bin_dir
                    .join(format!("lib{}.so", name.replace('-', "_"))),
            )
        } else if exe == Executable::Andromeda {
            Some(self.bin_dir.join(name))
        } else {
            Some(self.sbin_dir.join(name))
        }
    }

    #[must_use]
    pub fn workspace(&self) -> PathBuf {
        self.workspace_override
            .clone()
            .unwrap_or_else(|| match self.platform {
                Platform::Linux => "/workspace".into(),
                Platform::FreeBsd | Platform::Android => self.home.join("workspace"),
            })
    }

    #[must_use]
    pub fn workspace_aliases(&self) -> Vec<PathBuf> {
        let mut aliases = self.workspace_aliases.clone();
        let canonical = self.workspace();
        aliases.retain(|p| p != &canonical);
        let single_volume = self.home.join("workspace");
        if self.platform == Platform::Linux
            && single_volume != canonical
            && !aliases.contains(&single_volume)
        {
            aliases.push(single_volume);
        }
        aliases
    }

    #[must_use]
    pub fn cache_dir(&self) -> PathBuf {
        self.cache_override
            .clone()
            .unwrap_or_else(|| self.home.join("cache"))
    }

    /// XDG runtime directory allocated by the Linux host for an agent UID.
    #[must_use]
    pub fn agent_runtime_dir(&self, uid: u32) -> Option<PathBuf> {
        (self.platform == Platform::Linux).then(|| Path::new("/run/user").join(uid.to_string()))
    }

    #[must_use]
    pub fn desktop_runtime_dir(&self) -> Option<PathBuf> {
        (self.platform == Platform::Linux).then(|| PathBuf::from("/run/andromeda-desktop"))
    }

    descendants!(lib_dir;
        defaults_harness => "defaults/harness",
        defaults_policy => "defaults/harness/policy",
        defaults_lisa_plugin => "defaults/lisa-plugin",
        builtin_policy => "policy/builtin.toml",
        builtin_providers => "providers/builtin.toml",
        sandbox_profiles => "sandbox/profiles",
        lisa_shim_bin => "lisa-shim/bin",
        shell_dir => "shell",
        footprint_budgets => "footprint/budgets.toml",
    );
    descendants!(config_dir;
        config_file => "andromedad.toml",
        desktop_config => "desktop.toml",
    );
    descendants!(runtime_dir;
        control_socket => "andromedad.sock",
        viewer_socket => "viewer.sock",
        spawner_socket => "spawner.sock",
        pid_file => "andromedad.pid",
    );
    descendants!(home;
        version_file => "VERSION",
        kernel_dir => "kernel",
        generations_dir => "generations",
        harness_views_dir => "harness.d",
        harness_view => "harness",
        lisa_home => "lisa",
        logs_dir => "logs",
    );
    descendants!(kernel_dir;
        kernel_lock => ".lock",
        secrets_dir => "secrets",
        keys_dir => "keys",
        host_channel_key => "host_channel.key",
        audit_dir => "audit",
        sessions_dir => "sessions",
        tasks_dir => "tasks",
        approvals_dir => "approvals",
        approvers_file => "approvers.json",
        changes_dir => "changes",
        scheduler_dir => "scheduler",
        usage_dir => "usage",
        inflight_file => "exec/inflight.json",
        packages_dir => "packages",
        migrations_dir => "migrations",
        boot_file => "boot.json",
        safe_mode_file => "safe-mode",
        stopped_file => "stopped",
    );
    descendants!(audit_dir;
        audit_anchors => "anchors.jsonl",
        audit_quarantine => "quarantine",
        audit_imported => "imported",
    );
    descendants!(sessions_dir;
        open_sessions => "open",
        closed_sessions => "closed",
    );
    descendants!(cache_dir;
        exec_cache => "exec",
    );
}
