//! Posture overrides (T07 §4.7). The deployment configuration can only
//! tighten; Ring 1 `harness.toml` can tighten freely, and loosen only by
//! changing inputs (which mounts are personal, what the boundary is when
//! it cannot be detected), never `kind` itself.

use std::path::{Component, PathBuf};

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
    /// `linux::mounts::waivable` allows (M2, M3, M3b, M5h, M6). Loosening.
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

/// An override value the rules refuse (T07 §4.7).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("[posture] {key}: {why}")]
pub struct OverrideError {
    pub key: &'static str,
    pub why: String,
}

fn force_personal(key: &'static str, force_kind: &str) -> Result<bool, OverrideError> {
    match force_kind {
        "" => Ok(false),
        "personal" => Ok(true),
        other => Err(OverrideError {
            key,
            why: format!(
                "only \"\" or \"personal\" (an override can only tighten the kind), found \"{other}\""
            ),
        }),
    }
}

/// Absolute, without `..` and without NUL, as the manifest validator
/// (T08) and the deployment configuration want them: a path compared
/// with mount points must name one place.
fn absolute(key: &'static str, paths: &[PathBuf]) -> Result<Vec<PathBuf>, OverrideError> {
    for p in paths {
        let why = if p.as_os_str().as_encoded_bytes().contains(&0) {
            "holds a NUL byte"
        } else if !p.is_absolute() {
            "is not an absolute path"
        } else if p.components().any(|c| c == Component::ParentDir) {
            "has a `..` component"
        } else {
            continue;
        };
        return Err(OverrideError {
            key,
            why: format!("{} {why}", p.display()),
        });
    }
    Ok(paths.to_vec())
}

impl DeployPosture {
    /// From the deployment configuration's `[posture]` (T04 §4.2):
    /// `personal_mounts` and `force_kind`.
    ///
    /// # Errors
    /// A mount that is relative, has `..` or holds NUL, or a `force_kind`
    /// other than `""` or `"personal"`.
    pub fn from_config(
        personal_mounts: &[PathBuf],
        force_kind: &str,
    ) -> Result<Self, OverrideError> {
        Ok(Self {
            personal_mounts: absolute("personal_mounts", personal_mounts)?,
            force_personal: force_personal("force_kind", force_kind)?,
        })
    }
}

impl HarnessPosture {
    /// From the current generation's `harness.toml` `[posture]` (T08-2's
    /// `PostureOverrides`): `force_kind`, `not_personal`, `assume_boundary`.
    ///
    /// # Errors
    /// A `force_kind` other than `""` or `"personal"`, a path in
    /// `not_personal` that is relative, has `..` or holds NUL, or an
    /// `assume_boundary` other than `""`, `"container"` or `"vm"`.
    pub fn from_manifest(
        force_kind: &str,
        not_personal: &[PathBuf],
        assume_boundary: &str,
    ) -> Result<Self, OverrideError> {
        let assume_boundary = match assume_boundary {
            "" => None,
            "container" => Some(MachineBoundary::Container),
            "vm" => Some(MachineBoundary::Vm),
            other => {
                return Err(OverrideError {
                    key: "assume_boundary",
                    why: format!("only \"\", \"container\" or \"vm\", found \"{other}\""),
                });
            }
        };
        Ok(Self {
            force_personal: force_personal("force_kind", force_kind)?,
            not_personal: absolute("not_personal", not_personal)?,
            assume_boundary,
        })
    }
}
