//! `POST /v2/changes` (T08 §4.5) and its V1 limits.

use andromeda_core::{GenerationId, SessionId};
use serde::Deserialize;

use crate::store::Domain;

/// Operations in one change.
pub const MAX_OPERATIONS: usize = 256;
/// Decoded content of the whole change; the request body itself is
/// limited by the daemon (8 MiB as well, §4.5).
pub const MAX_TOTAL_BYTES: usize = 8 << 20;
/// Decoded content of one file.
pub const MAX_FILE_BYTES: usize = 2 << 20;
/// Bytes of a path.
pub const MAX_PATH_BYTES: usize = 512;
pub const MAX_TITLE_CHARS: usize = 120;
pub const MAX_RATIONALE_CHARS: usize = 2000;

/// The request body. Exactly one of `operations` and `rollback_to`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeRequest {
    pub base_generation: GenerationId,
    pub title: String,
    #[serde(default)]
    pub rationale: String,
    /// Required from the harness (its own session), absent from the
    /// operator.
    #[serde(default)]
    pub session: Option<SessionId>,
    #[serde(default)]
    pub operations: Option<Vec<WireOp>>,
    /// "Change from the current generation to this one": the only way the
    /// harness asks for a rollback, so it is classified like any change.
    #[serde(default)]
    pub rollback_to: Option<GenerationId>,
}

/// One operation as sent.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum WireOp {
    Put {
        domain: Domain,
        path: String,
        /// `"0644"` or `"0755"`.
        mode: String,
        content_b64: String,
    },
    Delete {
        domain: Domain,
        path: String,
    },
}

impl WireOp {
    #[must_use]
    pub fn domain(&self) -> Domain {
        match self {
            Self::Put { domain, .. } | Self::Delete { domain, .. } => *domain,
        }
    }

    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::Put { path, .. } | Self::Delete { path, .. } => path,
        }
    }
}
