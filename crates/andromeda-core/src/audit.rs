//! Wire format shared by v2 audit writers, readers and integrity checks.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, de};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{CallId, ChangeId, GenerationId, Principal, SessionId, encoding::hex};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Hash one stored JSON line, excluding its terminal LF when present.
#[must_use]
pub fn previous_line_hash(line: &[u8]) -> String {
    hex::encode(&Sha256::digest(line.strip_suffix(b"\n").unwrap_or(line)))
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InvalidAuditRecord {
    #[error("unsupported audit record version")]
    Version,
    #[error("audit sequences start at one")]
    Sequence,
    #[error("invalid predecessor digest for audit sequence")]
    Predecessor,
    #[error("expected an audit event name")]
    Kind,
    #[error("audit summary exceeds 200 characters")]
    Summary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditRecord {
    pub v: u8,
    pub seq: u64,
    pub ts: DateTime<Utc>,
    pub prev: String,
    pub kind: String,
    pub principal: Principal,
    pub session: Option<SessionId>,
    pub call: Option<CallId>,
    pub change: Option<ChangeId>,
    pub generation: Option<GenerationId>,
    pub summary: String,
    pub data: serde_json::Value,
}

impl AuditRecord {
    /// # Errors
    /// Returns the first wire invariant that fails. Event-specific redaction
    /// belongs to the producer, before serializing the summary and data.
    pub fn validate(&self) -> Result<(), InvalidAuditRecord> {
        if self.v != 1 {
            return Err(InvalidAuditRecord::Version);
        }
        if self.seq == 0 {
            return Err(InvalidAuditRecord::Sequence);
        }
        let is_digest = self.prev.len() == 64
            && self
                .prev
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !is_digest || (self.seq == 1 && self.prev != GENESIS_HASH) {
            return Err(InvalidAuditRecord::Predecessor);
        }
        if self.kind.is_empty() {
            return Err(InvalidAuditRecord::Kind);
        }
        if self.summary.chars().count() > 200 {
            return Err(InvalidAuditRecord::Summary);
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for AuditRecord {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(remote = "AuditRecord", deny_unknown_fields)]
        struct Stored {
            v: u8,
            seq: u64,
            ts: DateTime<Utc>,
            prev: String,
            kind: String,
            principal: Principal,
            session: Option<SessionId>,
            call: Option<CallId>,
            change: Option<ChangeId>,
            generation: Option<GenerationId>,
            summary: String,
            data: serde_json::Value,
        }
        let record = Stored::deserialize(d)?;
        record.validate().map_err(de::Error::custom)?;
        Ok(record)
    }
}
