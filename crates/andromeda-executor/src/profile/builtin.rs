//! Deny sets compiled into the binary (T06 §4.2). Each entry carries the id
//! of the T02 built-in deny root it enforces at the execution layer.

use std::path::{Path, PathBuf};

use andromeda_core::Paths;

/// A named built-in deny set a profile can list under `filesystem.deny`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DenySet {
    /// `@kernel_private`: trust-kernel state, logs, deploy config, runtime dirs.
    KernelPrivate,
    /// `@tool_private`: `LISA_HOME`, hidden from tool processes.
    ToolPrivate,
}

impl DenySet {
    /// Parse the `@name` spelling used in profiles.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "@kernel_private" => Some(Self::KernelPrivate),
            "@tool_private" => Some(Self::ToolPrivate),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KernelPrivate => "@kernel_private",
            Self::ToolPrivate => "@tool_private",
        }
    }
}

/// One protected root together with the T02 rule id it mirrors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedRoot {
    pub rule: &'static str,
    pub path: PathBuf,
}

fn root(rule: &'static str, path: impl AsRef<Path>) -> ProtectedRoot {
    ProtectedRoot {
        rule,
        path: path.as_ref().to_owned(),
    }
}

/// Paths in a deny set: removed from every read and write grant.
#[must_use]
pub fn deny_set(set: DenySet, paths: &Paths) -> Vec<ProtectedRoot> {
    match set {
        DenySet::KernelPrivate => {
            let mut roots = vec![
                root("kernel_state", paths.kernel_dir()),
                root("generations", paths.generations_dir()),
                root("kernel_logs", paths.logs_dir()),
                root("deploy_config", paths.config_dir()),
                root("runtime_dir", paths.runtime_dir()),
            ];
            if let Some(private) = paths.spawner_private_dir() {
                roots.push(root("runtime_dir", private));
            }
            roots.push(root("v01_any", "/boot"));
            roots.push(root("v01_any", "/System"));
            roots
        }
        DenySet::ToolPrivate => vec![root("lisa_home_for_tools", paths.lisa_home())],
    }
}

/// The implicit write-deny set every profile carries: no grant, extra write
/// root or requested write root may touch these (P4, H8), except the device
/// nodes a profile lists.
#[must_use]
pub fn write_deny(paths: &Paths) -> Vec<ProtectedRoot> {
    let mut roots = vec![
        root("harness_view", paths.harness_view()),
        root("harness_view", paths.harness_views_dir()),
        root("volume_version", paths.version_file()),
        root("kernel_install", paths.lib_dir()),
    ];
    for system in [
        "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/proc", "/sys", "/dev",
    ] {
        roots.push(root("system_write", system));
    }
    roots
}

/// `kernel-daemon` is used only by `andromeda-init` to start `andromedad`.
/// It is not a file and the helper refuses it (H5).
pub const KERNEL_DAEMON: &str = "kernel-daemon";

/// The factory profiles shipped with the image, as `(name, text)`.
pub const FACTORY: &[(&str, &str)] = &[
    ("workspace", include_str!("../../profiles/workspace.toml")),
    ("readonly", include_str!("../../profiles/readonly.toml")),
    (
        "network-none",
        include_str!("../../profiles/network-none.toml"),
    ),
    (
        "package-install",
        include_str!("../../profiles/package-install.toml"),
    ),
    (
        "service-lisa",
        include_str!("../../profiles/service-lisa.toml"),
    ),
    ("desktop", include_str!("../../profiles/desktop.toml")),
];
