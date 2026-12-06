//! The classification table (T08 §4.2): a path alone decides the kind, the
//! ring, whether it is executable content and, in the LISA domain, whether
//! it is protected or free. The proposer's word is never taken.

use andromeda_core::{HarnessKind, Ring};

use crate::store::Domain;

/// Protected paths change only through a change; free ones (skill text)
/// are adopted when LISA edits them (§4.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Protected,
    Free,
}

/// What a path is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathClass {
    pub kind: HarnessKind,
    pub ring: Ring,
    /// From the path alone; content can add more (V8, T08-6).
    pub executable: bool,
    pub category: Category,
}

/// Why a path cannot be changed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    /// V2: not a plain relative path (`path_invalid`).
    #[error("{0}")]
    Invalid(String),
    /// V3: no row of §4.2 maps it (`path_unmapped`).
    #[error("{0}: no harness component lives here")]
    Unmapped(String),
    /// LISA's own evolving state, never in a generation (`path_unmapped`).
    #[error("{0}: LISA's own state is not tracked")]
    Untracked(String),
    /// V4: Ring 0 (`ring0_immutable`).
    #[error("{0}: Ring 0 cannot be changed")]
    Ring0(String),
    /// T11 never accepts this path, for the reason given (`path_unmapped`).
    #[error("{0}: {1}")]
    Denied(String, &'static str),
}

impl PathError {
    /// The §4.7 code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unmapped(_) | Self::Untracked(_) | Self::Denied(..) => "path_unmapped",
            Self::Ring0(_) => "ring0_immutable",
            Self::Invalid(_) => "path_invalid",
        }
    }
}

const fn class(kind: HarnessKind, ring: Ring, executable: bool, category: Category) -> PathClass {
    PathClass {
        kind,
        ring,
        executable,
        category,
    }
}

/// Classify one path. It is checked to be plain and relative first
/// (V2): `tools/x/../../policy/a.toml` must never look like a tool.
///
/// # Errors
/// The path is not plain, maps to no component, is untracked LISA state,
/// or is Ring 0.
pub fn classify_path(domain: Domain, path: &str) -> Result<PathClass, PathError> {
    crate::store::check_path(path).map_err(PathError::Invalid)?;
    let segments: Vec<&str> = path.split('/').collect();
    match domain {
        Domain::Andromeda => {
            andromeda(&segments).ok_or_else(|| PathError::Unmapped(path.to_owned()))
        }
        Domain::Lisa => lisa(path),
    }
}

/// `<name>.toml`, lower case: the table names manifests exactly.
fn toml_name(segment: &str) -> bool {
    segment
        .strip_suffix(".toml")
        .is_some_and(|stem| !stem.is_empty())
}

fn andromeda(s: &[&str]) -> Option<PathClass> {
    use Category::Protected;
    use HarnessKind as K;
    let found = match s {
        ["harness.toml"] => class(K::HarnessParam, Ring::Ring1, false, Protected),
        ["models", "providers.toml"] => class(K::ModelProvider, Ring::Ring1, false, Protected),
        ["models", "routes.toml"] => class(K::ModelRoute, Ring::Ring1, false, Protected),
        ["policy", file] if toml_name(file) => class(K::PolicyRule, Ring::Ring1, false, Protected),
        // Every tool is executable content: a local program, a remote MCP
        // server or a selftest.
        ["tools", _, _, ..] => class(K::Tool, Ring::Ring2, true, Protected),
        ["services", file] if toml_name(file) => class(K::Service, Ring::Ring2, true, Protected),
        ["schedules", file] if toml_name(file) => class(K::Schedule, Ring::Ring2, false, Protected),
        // Executable when it carries a launch command: decided on content.
        ["ui", _, ..] => class(K::UiPanel, Ring::Ring2, false, Protected),
        ["packages.toml"] => class(K::Package, Ring::Ring2, true, Protected),
        _ => return None,
    };
    Some(found)
}

/// The LISA domain: T11's table (`andromeda_lisa::layout::classify`) is the
/// one authority; T08 does not keep a copy (T11 §4.12).
fn lisa(path: &str) -> Result<PathClass, PathError> {
    use andromeda_lisa::layout::{Category as L, classify};
    let unmapped = || PathError::Unmapped(path.to_owned());
    let found = classify(std::path::Path::new(path)).map_err(|_| unmapped())?;
    let category = match found.category {
        L::Immutable | L::Ring0Fixed => return Err(PathError::Ring0(path.to_owned())),
        L::Untracked => return Err(PathError::Untracked(path.to_owned())),
        L::Denied => {
            return Err(PathError::Denied(
                path.to_owned(),
                found.reason.unwrap_or("not accepted"),
            ));
        }
        L::Structural => return Err(unmapped()),
        L::Free => Category::Free,
        L::Protected => Category::Protected,
    };
    let kind = found.kind.ok_or_else(unmapped)?;
    let ring = found.ring.unwrap_or(Ring::Ring2);
    // §4.2: plugins and LISA's MCP configuration are executable, and so is
    // every skill file but the free SKILL.md.
    let executable = matches!(kind, HarnessKind::Hook | HarnessKind::LisaConfig)
        || (kind == HarnessKind::Skill && category == Category::Protected);
    Ok(PathClass {
        kind,
        ring,
        executable,
        category,
    })
}
