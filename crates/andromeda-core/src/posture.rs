//! Machine posture reported by the environment probe (T07).

use std::{collections::BTreeSet, path::PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, de};
use sha2::{Digest, Sha256};

use crate::{MachineBoundary, SandboxFeature, encoding};

encoding::string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PostureKind {
        Disposable => "disposable",
        Personal => "personal",
    }
}

encoding::string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum EgressControl {
        Enforced => "enforced",
        Cooperative => "cooperative",
        None => "none",
    }
}

encoding::string_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PrincipalSeparation {
        Full => "full",
        Degraded => "degraded",
    }
}

encoding::wire_object! {
    /// A machine-readable T07 reason code and its operator-facing explanation.
    pub struct DegradedReason {
        pub code: String,
        pub message: String,
    }
}

fn utc_timestamp<'de, D: Deserializer<'de>>(de: D) -> Result<DateTime<Utc>, D::Error> {
    let value = String::deserialize(de)?;
    if !value.ends_with('Z') {
        return Err(de::Error::custom(
            "expected an RFC 3339 UTC timestamp ending in Z",
        ));
    }
    DateTime::parse_from_rfc3339(&value)
        .map(|time| time.to_utc())
        .map_err(de::Error::custom)
}

encoding::wire_object! {
    /// The effective posture. T07 orders personal mounts by path and degradation reasons by code.
    pub struct Posture {
        pub kind: PostureKind,
        pub boundary: MachineBoundary,
        pub principal_separation: PrincipalSeparation,
        pub egress_control: EgressControl,
        pub sandbox_backend: String,
        pub sandbox_features: BTreeSet<SandboxFeature>,
        pub personal_mounts: Vec<PathBuf>,
        pub cpu_limit_millis: Option<u32>,
        pub memory_limit_bytes: Option<u64>,
        pub degraded: Vec<DegradedReason>,
        #[serde(deserialize_with = "utc_timestamp")]
        pub determined_at: DateTime<Utc>,
    }
}

impl Posture {
    /// SHA-256 of canonical wire JSON with only the observation timestamp omitted.
    ///
    /// # Errors
    /// Returns an error if a personal mount path cannot be represented in UTF-8 JSON.
    pub fn digest(&self) -> Result<String, serde_json::Error> {
        let serde_json::Value::Object(mut fields) = serde_json::to_value(self)? else {
            return Err(serde::ser::Error::custom(
                "expected posture to serialize as an object",
            ));
        };
        fields.remove("determined_at");
        let json = encoding::canonical_json::to_string(&serde_json::Value::Object(fields));
        Ok(encoding::hex::encode(&Sha256::digest(json.as_bytes())))
    }
}
