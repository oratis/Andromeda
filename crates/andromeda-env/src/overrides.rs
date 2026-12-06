//! Posture overrides (T07 §4.7). The deployment configuration can only
//! tighten; Ring 1 `harness.toml` can tighten freely, and loosen only by
//! changing inputs (which mounts are personal, what the boundary is when
//! it cannot be detected), never `kind` itself.

use std::path::PathBuf;

use andromeda_core::MachineBoundary;

/// Deployment configuration `[posture]` (Ring 0, T04 §4.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeployPosture {
    /// Declared personal mounts (rule M1); no waiver applies to them.
    pub personal_mounts: Vec<PathBuf>,
    pub force_personal: bool,
}

/// `harness.toml` `[posture]` (Ring 1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HarnessPosture {
    pub force_personal: bool,
    /// Detected mounts declared not personal: only the rules
    /// `linux::mounts::waivable` allows (M2, M3, M3b, M6). Loosening.
    pub not_personal: Vec<PathBuf>,
    /// Used only when detection says `unknown`. Loosening.
    pub assume_boundary: Option<MachineBoundary>,
}

/// Deployment profile.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DeployProfile {
    #[default]
    Cli,
    Gui,
}

/// Everything `determine` takes besides the report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostureConfig {
    pub deploy: DeployPosture,
    pub harness: HarnessPosture,
    /// Reserved: in v0.2.0 the posture rules are the same for both
    /// profiles, so `determine` does not read it (T07 §4.5).
    pub profile: DeployProfile,
}
