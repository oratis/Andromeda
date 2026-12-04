//! Identifiers and validated names used by the v2 wire contracts.

use std::{fmt, num::NonZeroU64, str::FromStr};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::{Uuid, Variant};

/// A wire value could not be represented by its declared identifier type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InvalidId {
    #[error("expected a lowercase, hyphenated UUID v4")]
    Uuid,
    #[error("expected a positive decimal generation number")]
    Generation,
    #[error("invalid {0} name")]
    Name(&'static str),
}

pub(crate) fn parse_uuid(value: &str) -> Result<Uuid, InvalidId> {
    let id = Uuid::parse_str(value).map_err(|_| InvalidId::Uuid)?;
    if id.get_version_num() != 4
        || id.get_variant() != Variant::RFC4122
        || id.hyphenated().encode_lower(&mut Uuid::encode_buffer()) != value
    {
        return Err(InvalidId::Uuid);
    }
    Ok(id)
}

macro_rules! uuid_id {
    ($name:ident) => {
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[serde(try_from = "String")]
        pub struct $name(Uuid);

        impl $name {
            #[must_use]
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl FromStr for $name {
            type Err = InvalidId;
            fn from_str(value: &str) -> Result<Self, Self::Err> {
                parse_uuid(value).map(Self)
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidId;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                value.parse()
            }
        }
    };
}

uuid_id!(SessionId);
uuid_id!(CallId);
uuid_id!(EnvelopeId);
uuid_id!(ChangeId);
uuid_id!(ApprovalId);

/// A persisted generation number. Allocation and ordering belong to storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GenerationId(NonZeroU64);

impl GenerationId {
    /// # Errors
    /// Returns an error for zero, which has no persisted generation.
    pub fn new(value: u64) -> Result<Self, InvalidId> {
        NonZeroU64::new(value)
            .map(Self)
            .ok_or(InvalidId::Generation)
    }

    #[must_use]
    pub fn get(self) -> u64 {
        self.0.get()
    }
}

impl fmt::Display for GenerationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for GenerationId {
    type Err = InvalidId;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.starts_with('0') || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(InvalidId::Generation);
        }
        Self::new(value.parse().map_err(|_| InvalidId::Generation)?)
    }
}

fn valid_name(value: &str, limit: usize, separator: u8) -> bool {
    let bytes = value.as_bytes();
    matches!(bytes.first(), Some(b'a'..=b'z'))
        && bytes.len() <= limit
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == separator)
}

macro_rules! name_type {
    ($name:ident, $label:literal, $limit:literal, $separator:literal) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(String);

        impl $name {
            /// # Errors
            /// Returns an error for an invalid name according to the v2 wire format.
            pub fn new(value: impl Into<String>) -> Result<Self, InvalidId> {
                value.into().try_into()
            }

            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidId;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                if valid_name(&value, $limit, $separator) {
                    Ok(Self(value))
                } else {
                    Err(InvalidId::Name($label))
                }
            }
        }

        impl FromStr for $name {
            type Err = InvalidId;
            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::new(value)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

name_type!(SecretName, "secret", 64, b'_');
name_type!(ProviderId, "provider", 32, b'-');
name_type!(ItemName, "item", 64, b'_');
