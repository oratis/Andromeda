//! Manifests this module defines (T08 §4.3): `harness.toml`, `tools/<name>/tool.toml`,
//! `packages.toml` and `services/<name>.toml` (T04 §4.6). Every table rejects unknown keys; semantic rules run
//! after parsing. Manifests are Ring 1 or Ring 2 content written by the
//! capability store, so every rule here is also a defence against a
//! conversation that tries to smuggle something in.

pub mod harness;
pub mod packages;
pub mod schedule;
pub mod service;
pub mod tool;

use std::path::{Component, Path};

/// Which T08 §4.7 check a manifest failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestErrorKind {
    /// V5: syntax, unknown keys or a rule of the manifest itself.
    Invalid,
    /// V6: the manifest does not match where it is (a tool whose name is
    /// not its directory).
    Reference,
}

/// A manifest that failed to parse or validate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{file}{}: {message}", line.map(|l| format!(" line {l}")).unwrap_or_default())]
pub struct ManifestError {
    pub kind: ManifestErrorKind,
    pub file: String,
    pub line: Option<usize>,
    pub message: String,
}

impl ManifestError {
    pub(crate) fn new(file: &str, message: impl Into<String>) -> Self {
        Self {
            kind: ManifestErrorKind::Invalid,
            file: file.to_owned(),
            line: None,
            message: message.into(),
        }
    }

    pub(crate) fn reference(file: &str, message: impl Into<String>) -> Self {
        Self {
            kind: ManifestErrorKind::Reference,
            ..Self::new(file, message)
        }
    }

    /// The stable finding code (T08 §4.5): `manifest_invalid` (V5) or
    /// `reference_invalid` (V6).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self.kind {
            ManifestErrorKind::Invalid => "manifest_invalid",
            ManifestErrorKind::Reference => "reference_invalid",
        }
    }
}

/// Parse TOML into `T`, keeping the line of the first error.
pub(crate) fn parse<T: serde::de::DeserializeOwned>(
    file: &str,
    text: &str,
) -> Result<T, ManifestError> {
    toml::from_str(text).map_err(|e| ManifestError {
        line: e.span().map(|s| {
            let before = &text.as_bytes()[..s.start.min(text.len())];
            // One more piece than there are newlines: the line number.
            before.split(|b| *b == b'\n').count()
        }),
        ..ManifestError::new(file, e.message().trim())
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
