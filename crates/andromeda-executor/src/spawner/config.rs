//! The part of the deployment configuration (`andromedad.toml`, T04 §4.2,
//! T06 §5) the helper reads. `andromedad --check` validates the whole file;
//! the helper parses only the sections it uses, strictly within each.

use std::path::PathBuf;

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
    home: Option<PathBuf>,
    runtime_dir: Option<PathBuf>,
    #[serde(default)]
    accounts: AccountsSection,
    #[serde(default)]
    spawner: SpawnerSection,
    #[serde(default)]
    paths: PathsSection,
    // Every other section belongs to andromedad.
    #[serde(flatten)]
    _rest: toml::Table,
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
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct PathsSection {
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
        let paths = Paths::resolve(
            layout,
            &PathsConfig {
                home: view.home,
                runtime_dir: view.runtime_dir,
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
            path if path.starts_with('/') => CgroupBase::Path(path.into()),
            other => return Err(invalid(format!("spawner.cgroup_base {other:?}"))),
        };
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

    #[test]
    fn helper_sections_are_strict() {
        let config = parse(
            "schema = 1\nhome = \"/srv/a\"\n[accounts]\ntool = \"t\"\n[spawner]\nsocket = \"/x/s.sock\"\negress_filter = \"off\"\nallow_root_package_manager = false\ncgroup_base = \"/sys/fs/cgroup/a\"\n[paths]\nlib_dir = \"/opt/a\"\n",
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
            "schema = 1\nhome = \"rel\"\n",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
