//! Append-only provenance of untrusted data in a v2 session.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, de};
use thiserror::Error;

use crate::{CallId, encoding::string_enum};

pub const MAX_TAINT_SOURCES: usize = 64;
const MAX_REFERENCE_CHARS: usize = 256;

string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TaintKind {
        Web => "web", Mail => "mail", Repository => "repository",
        ThirdPartyMcp => "third_party_mcp", Channel => "channel", Desktop => "desktop",
        File => "file", Unknown => "unknown",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InvalidTaint {
    #[error("taint reference exceeds 256 characters")]
    Reference,
    #[error("retained taint sources exceed the limit or contain duplicates")]
    Sources,
}

crate::encoding::wire_object! {
    pub struct TaintSource {
    pub kind: TaintKind,
    #[serde(deserialize_with = "reference")]
    pub reference: String,
    pub call: Option<CallId>,
    pub at: DateTime<Utc>,
    }
}

fn reference<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let value = String::deserialize(d)?;
    validate_reference(&value).map_err(de::Error::custom)?;
    Ok(value)
}

fn validate_reference(value: &str) -> Result<(), InvalidTaint> {
    if value.chars().count() <= MAX_REFERENCE_CHARS {
        Ok(())
    } else {
        Err(InvalidTaint::Reference)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TaintState {
    sources: Vec<TaintSource>,
    dropped: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredTaint {
    sources: Vec<TaintSource>,
    dropped: u64,
}

impl<'de> Deserialize<'de> for TaintState {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let stored: StoredTaint = crate::encoding::object(d)?;
        Self::try_from(stored).map_err(de::Error::custom)
    }
}

impl TryFrom<StoredTaint> for TaintState {
    type Error = InvalidTaint;
    fn try_from(stored: StoredTaint) -> Result<Self, Self::Error> {
        if stored.sources.len() > MAX_TAINT_SOURCES {
            return Err(InvalidTaint::Sources);
        }
        let mut state = Self {
            dropped: stored.dropped,
            ..Self::default()
        };
        for source in stored.sources {
            if state.contains(&source) {
                return Err(InvalidTaint::Sources);
            }
            state.sources.push(source);
        }
        Ok(state)
    }
}

impl TaintState {
    #[must_use]
    pub fn is_tainted(&self) -> bool {
        !self.sources.is_empty() || self.dropped != 0
    }

    #[must_use]
    pub fn sources(&self) -> &[TaintSource] {
        &self.sources
    }

    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    fn contains(&self, source: &TaintSource) -> bool {
        self.sources
            .iter()
            .any(|s| s.kind == source.kind && s.reference == source.reference)
    }

    /// Record a source timestamped by the trusted caller. Cloning this state
    /// gives a child session an independent snapshot of its parent's history.
    ///
    /// # Errors
    /// Rejects references exceeding the wire limit.
    pub fn record(&mut self, source: TaintSource) -> Result<(), InvalidTaint> {
        validate_reference(&source.reference)?;
        if !self.contains(&source) {
            if self.sources.len() < MAX_TAINT_SOURCES {
                self.sources.push(source);
            } else {
                self.dropped = self.dropped.saturating_add(1);
            }
        }
        Ok(())
    }
}
