//! Persisted secret metadata: `kernel/secrets/meta/<name>.json` (T05 §4.2.1).
//!
//! The persisted record is defined separately from the wire DTOs in
//! [`crate::wire`]; the two happen to share field names today, but a change to
//! one must not silently change the other.

use andromeda_core::{Principal, ProviderId, SecretName};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Current `schema` of a metadata file.
pub const META_SCHEMA: u32 = 1;

/// Who supplied a secret value, as declared by the caller (T05 §4.2.1).
///
/// Recorded for the operator's benefit only; it is not evidence of anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretSource {
    Tty,
    Stdin,
    File,
    Import,
    Host,
}

/// Failure classes of a provider probe (T05 §4.11.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeErrorKind {
    SecretMissing,
    AuthFailed,
    NotFound,
    RateLimited,
    UpstreamError,
    Network,
    Timeout,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeErrorRecord {
    pub kind: ProbeErrorKind,
    pub message: String,
}

/// The last probe of the provider that uses this secret (written by T05-12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeRecord {
    pub at: DateTime<Utc>,
    pub provider: ProviderId,
    pub ok: bool,
    pub http_status: Option<u16>,
    pub latency_ms: Option<u64>,
    pub error: Option<ProbeErrorRecord>,
}

/// Everything about a secret except its value.
///
/// No length, prefix or digest of the value is recorded (T05 §4.2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretMeta {
    pub schema: u32,
    pub name: SecretName,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub set_by: Principal,
    pub source: SecretSource,
    pub last_probe: Option<ProbeRecord>,
}

impl SecretMeta {
    /// Metadata for a secret that is being stored for the first time.
    #[must_use]
    pub fn new(
        name: SecretName,
        set_by: Principal,
        source: SecretSource,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            schema: META_SCHEMA,
            name,
            created_at: now,
            updated_at: now,
            set_by,
            source,
            last_probe: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The metadata file of T05 §4.2.1, written out by hand.
    const DOCUMENTED: &str = r#"{"schema":1,"name":"anthropic_api_key","created_at":"2026-12-03T15:02:11Z","updated_at":"2026-12-03T15:02:11Z","set_by":"operator","source":"tty","last_probe":{"at":"2026-12-03T15:02:12Z","provider":"anthropic","ok":true,"http_status":200,"latency_ms":212,"error":null}}"#;

    #[test]
    fn the_documented_metadata_file_round_trips_byte_for_byte() {
        let meta: SecretMeta = serde_json::from_str(DOCUMENTED).expect("documented meta");
        assert_eq!(meta.name.as_str(), "anthropic_api_key");
        assert_eq!(meta.set_by, Principal::Operator);
        assert_eq!(serde_json::to_string(&meta).unwrap(), DOCUMENTED);
    }

    #[test]
    fn unknown_fields_in_a_metadata_file_are_rejected() {
        let tampered = DOCUMENTED.replacen("{\"schema\"", "{\"value\":\"x\",\"schema\"", 1);
        assert!(serde_json::from_str::<SecretMeta>(&tampered).is_err());
    }

    /// The persisted spellings, variant by variant. The wire format uses the
    /// same enums (`wire.rs` locks them there too), so renaming a variant
    /// fails both tests.
    #[test]
    fn persisted_enum_spellings_are_locked() {
        let sources = [
            (SecretSource::Tty, "tty"),
            (SecretSource::Stdin, "stdin"),
            (SecretSource::File, "file"),
            (SecretSource::Import, "import"),
            (SecretSource::Host, "host"),
        ];
        for (source, text) in sources {
            let mut meta: SecretMeta = serde_json::from_str(DOCUMENTED).unwrap();
            meta.source = source;
            let json = serde_json::to_string(&meta).unwrap();
            assert!(json.contains(&format!("\"source\":\"{text}\"")), "{json}");
            assert_eq!(
                serde_json::from_str::<SecretMeta>(&json).unwrap().source,
                source
            );
        }
        for (kind, text) in [
            (ProbeErrorKind::SecretMissing, "secret_missing"),
            (ProbeErrorKind::AuthFailed, "auth_failed"),
            (ProbeErrorKind::NotFound, "not_found"),
            (ProbeErrorKind::RateLimited, "rate_limited"),
            (ProbeErrorKind::UpstreamError, "upstream_error"),
            (ProbeErrorKind::Network, "network"),
            (ProbeErrorKind::Timeout, "timeout"),
            (ProbeErrorKind::Disabled, "disabled"),
        ] {
            assert_eq!(serde_json::to_string(&kind).unwrap(), format!("\"{text}\""));
        }
    }
}
