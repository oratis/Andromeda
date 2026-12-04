//! Manifests this module defines (T08 §4.3): `harness.toml`, `tools/<name>/tool.toml`
//! and `packages.toml`. Every table rejects unknown keys; semantic rules run
//! after parsing. Manifests are Ring 1 or Ring 2 content written by the
//! capability store, so every rule here is also a defence against a
//! conversation that tries to smuggle something in.

pub mod harness;
pub mod packages;
pub mod tool;

use std::path::{Component, Path};

/// A manifest that failed to parse or validate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{file}{}: {message}", line.map(|l| format!(" line {l}")).unwrap_or_default())]
pub struct ManifestError {
    pub file: String,
    pub line: Option<usize>,
    pub message: String,
}

impl ManifestError {
    pub(crate) fn new(file: &str, message: impl Into<String>) -> Self {
        Self {
            file: file.to_owned(),
            line: None,
            message: message.into(),
        }
    }
}

/// Parse TOML into `T`, keeping the line of the first error.
pub(crate) fn parse<T: serde::de::DeserializeOwned>(
    file: &str,
    text: &str,
) -> Result<T, ManifestError> {
    toml::from_str(text).map_err(|e| ManifestError {
        file: file.to_owned(),
        line: e
            .span()
            .map(|s| text[..s.start.min(text.len())].matches('\n').count() + 1),
        message: e.message().trim().to_owned(),
    })
}

/// Every manifest starts with `schema = 1`.
pub(crate) fn schema_one(file: &str, schema: u32) -> Result<(), ManifestError> {
    if schema == 1 {
        Ok(())
    } else {
        Err(ManifestError::new(
            file,
            format!("schema {schema} is not supported (expected 1)"),
        ))
    }
}

/// A path relative to a tool directory: no root, no `..`, not empty, no NUL.
pub(crate) fn relative_inside(path: &str) -> bool {
    let p = Path::new(path);
    !path.is_empty()
        && !path.contains('\0')
        && p.components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        && p.components().any(|c| matches!(c, Component::Normal(_)))
}
