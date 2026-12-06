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
    /// V3: no row of §4.2 maps it (`path_unmapped`).
    #[error("{0}: no harness component lives here")]
    Unmapped(String),
    /// LISA's own evolving state, never in a generation (`path_unmapped`).
    #[error("{0}: LISA's own state is not tracked")]
    Untracked(String),
    /// V4: Ring 0 (`ring0_immutable`).
    #[error("{0}: Ring 0 cannot be changed")]
    Ring0(String),
}

impl PathError {
    /// The §4.7 code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unmapped(_) | Self::Untracked(_) => "path_unmapped",
            Self::Ring0(_) => "ring0_immutable",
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

/// Classify one path (already checked to be plain and relative).
///
/// # Errors
/// The path maps to no component, is untracked LISA state, or is Ring 0.
pub fn classify_path(domain: Domain, path: &str) -> Result<PathClass, PathError> {
    let segments: Vec<&str> = path.split('/').collect();
    match domain {
        Domain::Andromeda => andromeda(&segments).map(Ok),
        Domain::Lisa => lisa(path, &segments),
    }
    .ok_or_else(|| PathError::Unmapped(path.to_owned()))?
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

fn lisa(path: &str, s: &[&str]) -> Option<Result<PathClass, PathError>> {
    use Category::{Free, Protected};
    use HarnessKind as K;
    let found = match s {
        ["plugins", "andromeda", ..] => return Some(Err(PathError::Ring0(path.to_owned()))),
        ["plugins", _, ..] => class(K::Hook, Ring::Ring2, true, Protected),
        ["mcp.json"] => class(K::LisaConfig, Ring::Ring2, true, Protected),
        ["channels.json"] => class(K::Channel, Ring::Ring2, false, Protected),
        ["heartbeat.json"] => class(K::Schedule, Ring::Ring2, false, Protected),
        ["skills", _, "SKILL.md"] => class(K::Skill, Ring::Ring2, false, Free),
        ["skills", _, _, ..] => class(K::Skill, Ring::Ring2, true, Protected),
        ["memory" | "soul" | "sessions" | "tasks", ..] => {
            return Some(Err(PathError::Untracked(path.to_owned())));
        }
        _ => return None,
    };
    Some(Ok(found))
}
