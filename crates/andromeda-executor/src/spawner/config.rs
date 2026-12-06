//! The part of the deployment configuration (`andromedad.toml`, T04 §4.2,
//! T06 §5) the helper reads. `andromedad --check` validates the whole file;
//! the helper parses only the sections it uses, strictly within each.

use std::path::{Path, PathBuf};

use andromeda_core::{InstallLayout, Paths, PathsConfig};
use serde::Deserialize;
use thiserror::Error;

use super::accounts::AccountNames;

/// `[spawner] egress_filter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressFilterMode {
    /// Install the filter when `CAP_NET_ADMIN` is available.
    Auto,
    Off,
}

/// `[spawner] allow_root_package_manager` (T06 §4.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootPackageManager {
    /// On in the `disposable` posture, off in `personal`.
    Auto,
    Enabled,
    Disabled,
}

impl RootPackageManager {
    /// The mode the capability report carries.
    #[must_use]
    pub const fn mode(self) -> crate::proto::PackageManagerMode {
        match self {
            Self::Auto => crate::proto::PackageManagerMode::Auto,
            Self::Enabled => crate::proto::PackageManagerMode::On,
            Self::Disabled => crate::proto::PackageManagerMode::Off,
        }
    }
}

/// `[spawner] cgroup_base`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupBase {
    Auto,
    Path(PathBuf),
}

/// What the helper needs from the deployment configuration.
#[derive(Debug, Clone)]
pub struct SpawnerConfig {
    pub paths: Paths,
    pub accounts: AccountNames,
    pub socket: PathBuf,
    pub egress_filter: EgressFilterMode,
    pub root_package_manager: RootPackageManager,
    pub cgroup_base: CgroupBase,
    /// `[spawner] state_dir`: the apt channel's journal and standing
    /// withdrawal, root's, kept across restarts (§4.4.3). By default a
    /// sibling of the state volume, `<home>-sandbox`: its parent is root's,
    /// not the kernel account's.
    pub state_dir: PathBuf,
    /// `[posture] force_kind = "personal"`: `auto` then offers no apt
    /// channel (§4.4.3). The section belongs to `andromedad`; only this key
    /// is read here.
    pub force_personal: bool,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("deployment configuration: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("deployment configuration: {0}")]
    Invalid(String),
}

#[derive(Deserialize)]
struct View {
    schema: u32,
    #[serde(default)]
    accounts: AccountsSection,
    #[serde(default)]
    spawner: SpawnerSection,
    #[serde(default)]
    paths: PathsSection,
    // Every other section belongs to andromedad.
    #[serde(flatten)]
    rest: toml::Table,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, default)]
struct AccountsSection {
    kernel: String,
    harness: String,
    tool: String,
    operators_group: String,
    workspace_group: String,
}

impl Default for AccountsSection {
    fn default() -> Self {
        Self {
            kernel: "andromeda".into(),
            harness: "lisa".into(),
            tool: "agent".into(),
            operators_group: "andromeda-operators".into(),
            workspace_group: "andromeda-ws".into(),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct SpawnerSection {
    socket: Option<PathBuf>,
    egress_filter: Option<String>,
    allow_root_package_manager: Option<toml::Value>,
    cgroup_base: Option<String>,
    state_dir: Option<PathBuf>,
}

/// The shape of `andromeda_core::PathsConfig`, as `andromedad` reads it
/// (T04 §4.2): `home` and `runtime_dir` live here, not at the top level.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct PathsSection {
    home: Option<PathBuf>,
    runtime_dir: Option<PathBuf>,
    workspace: Option<PathBuf>,
    workspace_aliases: Vec<PathBuf>,
    bin_dir: Option<PathBuf>,
    lib_dir: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
}

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid(message.into())
}

impl SpawnerConfig {
    /// Parse the deployment configuration text for `layout`.
    ///
    /// # Errors
    /// Fails on malformed TOML, an unsupported schema, unknown keys in the
    /// sections the helper reads, or invalid values.
    pub fn parse(text: &str, layout: &InstallLayout) -> Result<Self, ConfigError> {
        let view: View = toml::from_str(text)?;
        if view.schema != 1 {
            return Err(invalid(format!("unsupported schema {}", view.schema)));
        }
        // andromedad refuses these at the top level; ignoring them here
        // would let the two processes disagree on the layout.
        for key in ["home", "runtime_dir"] {
            if view.rest.contains_key(key) {
                return Err(invalid(format!("{key} belongs in [paths]")));
            }
        }
        let paths = Paths::resolve(
            layout,
            &PathsConfig {
                home: view.paths.home,
                runtime_dir: view.paths.runtime_dir,
                workspace: view.paths.workspace,
                workspace_aliases: view.paths.workspace_aliases,
                bin_dir: view.paths.bin_dir,
                lib_dir: view.paths.lib_dir,
                cache_dir: view.paths.cache_dir,
            },
        )
        .map_err(|err| invalid(err.to_string()))?;
        let s = view.spawner;
        let socket = s.socket.unwrap_or_else(|| paths.spawner_socket());
        if !socket.is_absolute() {
            return Err(invalid("spawner.socket must be absolute"));
        }
        let egress_filter = match s.egress_filter.as_deref().unwrap_or("auto") {
            "auto" => EgressFilterMode::Auto,
            "off" => EgressFilterMode::Off,
            other => return Err(invalid(format!("spawner.egress_filter {other:?}"))),
        };
        let root_package_manager = match s.allow_root_package_manager {
            None => RootPackageManager::Auto,
            Some(toml::Value::String(v)) if v == "auto" => RootPackageManager::Auto,
            Some(toml::Value::Boolean(true)) => RootPackageManager::Enabled,
            Some(toml::Value::Boolean(false)) => RootPackageManager::Disabled,
            Some(other) => {
                return Err(invalid(format!(
                    "spawner.allow_root_package_manager must be \"auto\", true or false, not {other:?}"
                )));
            }
        };
        let cgroup_base = match s.cgroup_base.as_deref().unwrap_or("auto") {
            "auto" => CgroupBase::Auto,
            // `..` would pass a component-wise `starts_with` against the
            // cgroup2 mount and fail every spawn in the launcher later.
            path if path.starts_with('/')
                && !Path::new(path)
                    .components()
                    .any(|c| c == std::path::Component::ParentDir) =>
            {
                CgroupBase::Path(path.into())
            }
            other => return Err(invalid(format!("spawner.cgroup_base {other:?}"))),
        };
        let state_dir = s.state_dir.unwrap_or_else(|| {
            let home = paths.home();
            let name = home
                .file_name()
                .map_or_else(|| "andromeda".into(), |n| n.to_string_lossy().into_owned());
            home.with_file_name(format!("{name}-sandbox"))
        });
        if !state_dir.is_absolute()
            || state_dir
                .components()
                .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(invalid(format!(
                "spawner.state_dir {} must be absolute, without ..",
                state_dir.display()
            )));
        }
        let force_personal = view
            .rest
            .get("posture")
            .and_then(|p| p.get("force_kind"))
            .and_then(toml::Value::as_str)
            == Some("personal");
        let a = view.accounts;
        let _ = a.workspace_group;
        Ok(Self {
            paths,
            accounts: AccountNames {
                kernel: a.kernel,
                harness: a.harness,
                tool: a.tool,
                operators_group: a.operators_group,
            },
            socket,
            egress_filter,
            root_package_manager,
            cgroup_base,
            state_dir,
            force_personal,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<SpawnerConfig, ConfigError> {
        SpawnerConfig::parse(text, &InstallLayout::LinuxFhs)
    }

    #[test]
    fn defaults_follow_the_layout() {
        let config = parse("schema = 1\nprofile = \"cli\"\n[listen]\nviewer = \"\"\n").unwrap();
        assert_eq!(config.socket, config.paths.spawner_socket());
        assert_eq!(config.accounts.tool, "agent");
        assert_eq!(config.egress_filter, EgressFilterMode::Auto);
        assert_eq!(config.root_package_manager, RootPackageManager::Auto);
        assert_eq!(config.cgroup_base, CgroupBase::Auto);
    }

    /// Every key andromedad's `[paths]` accepts (T04 §4.2, the shape of
    /// `PathsConfig`) is accepted here, so a configuration that passes
    /// `andromedad --check` does not stop the helper.
    #[test]
    fn the_paths_section_has_andromedads_shape() {
        let config = parse(
            "schema = 1\n[paths]\nhome = \"/srv/a\"\nruntime_dir = \"/run/a\"\nworkspace = \"/w\"\nworkspace_aliases = [\"/x/w\"]\nbin_dir = \"/opt/b\"\nlib_dir = \"/opt/l\"\ncache_dir = \"/c\"\n",
        )
        .unwrap();
        assert_eq!(config.paths.home(), std::path::Path::new("/srv/a"));
        assert_eq!(config.socket, config.paths.spawner_socket());
        assert!(config.socket.starts_with("/run/a"), "{:?}", config.socket);
    }

    /// The apt channel's journal: a sibling of the state volume unless
    /// configured, and only an absolute path without `..`.
    #[test]
    fn the_state_dir_is_the_volumes_sibling_or_absolute() {
        let config = parse("schema = 1\n[paths]\nhome = \"/srv/a\"\n").unwrap();
        assert_eq!(config.state_dir, Path::new("/srv/a-sandbox"));
        let config = parse("schema = 1\n[spawner]\nstate_dir = \"/x/j\"\n").unwrap();
        assert_eq!(config.state_dir, Path::new("/x/j"));
        for bad in ["j", "/x/../j"] {
            assert!(
                parse(&format!("schema = 1\n[spawner]\nstate_dir = \"{bad}\"\n")).is_err(),
                "{bad}"
            );
        }
    }

    /// `[posture] force_kind` is the one key of another section the helper
    /// reads: `auto` then offers no apt channel (T06 §4.4.3).
    #[test]
    fn a_forced_personal_posture_is_seen() {
        assert!(!parse("schema = 1\n").unwrap().force_personal);
        assert!(
            parse("schema = 1\n[posture]\nforce_kind = \"personal\"\nmemory_limit_bytes = 0\n")
                .unwrap()
                .force_personal
        );
        assert!(
            !parse("schema = 1\n[posture]\nforce_kind = \"\"\n")
                .unwrap()
                .force_personal
        );
        assert_eq!(
            RootPackageManager::Enabled.mode(),
            crate::proto::PackageManagerMode::On
        );
    }

    #[test]
    fn helper_sections_are_strict() {
        let config = parse(
            "schema = 1\n[accounts]\ntool = \"t\"\n[spawner]\nsocket = \"/x/s.sock\"\negress_filter = \"off\"\nallow_root_package_manager = false\ncgroup_base = \"/sys/fs/cgroup/a\"\n[paths]\nhome = \"/srv/a\"\nlib_dir = \"/opt/a\"\n",
        )
        .unwrap();
        assert_eq!(config.paths.home(), std::path::Path::new("/srv/a"));
        assert_eq!(
            config.paths.sandbox_profiles(),
            PathBuf::from("/opt/a/sandbox/profiles")
        );
        assert_eq!(config.accounts.tool, "t");
        assert_eq!(config.socket, PathBuf::from("/x/s.sock"));
        assert_eq!(config.egress_filter, EgressFilterMode::Off);
        assert_eq!(config.root_package_manager, RootPackageManager::Disabled);
        assert_eq!(
            config.cgroup_base,
            CgroupBase::Path("/sys/fs/cgroup/a".into())
        );
        for bad in [
            "schema = 2\n",
            "schema = 1\n[spawner]\nextra = 1\n",
            "schema = 1\n[accounts]\nroot = \"x\"\n",
            "schema = 1\n[spawner]\negress_filter = \"on\"\n",
            "schema = 1\n[spawner]\nallow_root_package_manager = \"yes\"\n",
            "schema = 1\n[spawner]\nsocket = \"rel.sock\"\n",
            "schema = 1\n[spawner]\ncgroup_base = \"rel\"\n",
            "schema = 1\n[paths]\nhome = \"rel\"\n",
            // andromedad reads these only from [paths] (T04 §4.2).
            "schema = 1\nhome = \"/srv/a\"\n",
            "schema = 1\nruntime_dir = \"/run/a\"\n",
            "schema = 1\n[spawner]\ncgroup_base = \"/sys/fs/cgroup/../etc\"\n",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
