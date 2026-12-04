//! Control-interface wire DTOs for the gateway's endpoints (T05 §4.3, §4.11).
//!
//! Handlers serialize these types and never the persisted records
//! (00 §8: "持久化内容与线上格式分开定义"). Request types reject unknown
//! fields. Each response shape is locked by a golden file under
//! `crates/andromeda-gateway/golden/`; changing a field name, an enum tag or
//! the field order fails a test, and the golden file and T05 must change in
//! the same pull request.

use andromeda_core::{Principal, ProviderId, SecretName};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::BackendKind;
pub use crate::secrets::{ProbeErrorKind, SecretSource};
use crate::secrets::{ProbeRecord, SecretMeta, SecretValue};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeErrorView {
    pub kind: ProbeErrorKind,
    pub message: String,
}

/// The most recent probe of the provider that uses a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LastProbeView {
    pub at: DateTime<Utc>,
    pub provider: ProviderId,
    pub ok: bool,
    pub http_status: Option<u16>,
    pub latency_ms: Option<u64>,
    pub error: Option<ProbeErrorView>,
}

/// One secret in `GET /v2/secrets`, `PUT /v2/secrets/{name}`. Never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretView {
    pub name: SecretName,
    /// Providers in the active registry whose `secret` is this name.
    pub providers: Vec<ProviderId>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub set_by: Principal,
    pub source: SecretSource,
    pub last_probe: Option<LastProbeView>,
}

impl From<&ProbeRecord> for LastProbeView {
    fn from(record: &ProbeRecord) -> Self {
        Self {
            at: record.at,
            provider: record.provider.clone(),
            ok: record.ok,
            http_status: record.http_status,
            latency_ms: record.latency_ms,
            error: record.error.as_ref().map(|error| ProbeErrorView {
                kind: error.kind,
                message: error.message.clone(),
            }),
        }
    }
}

impl SecretView {
    /// The wire view of stored metadata; `providers` comes from the active
    /// registry.
    #[must_use]
    pub fn from_meta(meta: &SecretMeta, providers: Vec<ProviderId>) -> Self {
        Self {
            name: meta.name.clone(),
            providers,
            created_at: meta.created_at,
            updated_at: meta.updated_at,
            set_by: meta.set_by,
            source: meta.source,
            last_probe: meta.last_probe.as_ref().map(LastProbeView::from),
        }
    }
}

/// `GET /v2/secrets` → 200.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretListView {
    pub backend: BackendKind,
    pub secrets: Vec<SecretView>,
    /// Stored names that no provider references (a hint, not an error).
    pub unreferenced: Vec<SecretName>,
}

/// `PUT /v2/secrets/{name}` request body.
///
/// `Debug` shows `SecretValue(<redacted>)`; the body is never logged at any
/// layer (T04 `BodyLimit::Secret`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutSecretRequest {
    pub value: SecretValue,
    pub source: SecretSource,
}

/// `PUT /v2/secrets/{name}` → 201 (created) or 200 (replaced).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PutSecretResponse {
    pub secret: SecretView,
    pub created: bool,
}

/// `DELETE /v2/secrets/{name}` → 200.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeleteSecretResponse {
    pub deleted: SecretName,
    pub providers_affected: Vec<ProviderId>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden::assert_golden;

    fn at(text: &str) -> DateTime<Utc> {
        text.parse().expect("timestamp")
    }

    fn name(text: &str) -> SecretName {
        SecretName::new(text).expect("secret name")
    }

    fn provider(text: &str) -> ProviderId {
        ProviderId::new(text).expect("provider id")
    }

    fn anthropic_secret() -> SecretView {
        SecretView {
            name: name("anthropic_api_key"),
            providers: vec![provider("anthropic")],
            created_at: at("2026-12-03T15:02:11Z"),
            updated_at: at("2026-12-03T15:02:11Z"),
            set_by: Principal::Operator,
            source: SecretSource::Tty,
            last_probe: Some(LastProbeView {
                at: at("2026-12-03T15:02:12Z"),
                provider: provider("anthropic"),
                ok: true,
                http_status: Some(200),
                latency_ms: Some(212),
                error: None,
            }),
        }
    }

    #[test]
    fn the_view_of_stored_metadata_carries_every_field() {
        let view = anthropic_secret();
        let probe = view.last_probe.clone().unwrap();
        let meta = SecretMeta {
            schema: 1,
            name: view.name.clone(),
            created_at: view.created_at,
            updated_at: view.updated_at,
            set_by: view.set_by,
            source: view.source,
            last_probe: Some(ProbeRecord {
                at: probe.at,
                provider: probe.provider,
                ok: probe.ok,
                http_status: probe.http_status,
                latency_ms: probe.latency_ms,
                error: None,
            }),
        };
        assert_eq!(SecretView::from_meta(&meta, view.providers.clone()), view);
    }

    /// T05 §4.3, the `GET /v2/secrets` example.
    #[test]
    fn secret_list_shape_is_locked() {
        let list = SecretListView {
            backend: BackendKind::File,
            secrets: vec![anthropic_secret()],
            unreferenced: vec![],
        };
        assert_golden("secrets_list", &list);
    }

    #[test]
    fn a_failed_probe_and_an_unreferenced_secret_are_shown() {
        let mut secret = anthropic_secret();
        secret.name = name("openrouter_api_key");
        secret.providers = vec![provider("openrouter")];
        secret.source = SecretSource::Stdin;
        secret.last_probe = Some(LastProbeView {
            at: at("2026-12-03T15:03:40Z"),
            provider: provider("openrouter"),
            ok: false,
            http_status: Some(401),
            latency_ms: Some(98),
            error: Some(ProbeErrorView {
                kind: ProbeErrorKind::AuthFailed,
                message: "upstream answered 401".to_owned(),
            }),
        });
        let list = SecretListView {
            backend: BackendKind::File,
            secrets: vec![secret],
            unreferenced: vec![name("old_service_key")],
        };
        assert_golden("secrets_list_probe_failed", &list);
    }

    #[test]
    fn put_and_delete_shapes_are_locked() {
        assert_golden(
            "secrets_put_created",
            &PutSecretResponse {
                secret: SecretView {
                    last_probe: None,
                    ..anthropic_secret()
                },
                created: true,
            },
        );
        assert_golden(
            "secrets_delete",
            &DeleteSecretResponse {
                deleted: name("anthropic_api_key"),
                providers_affected: vec![provider("anthropic")],
            },
        );
    }

    #[test]
    fn the_put_request_rejects_unknown_fields_and_bad_values() {
        let request: PutSecretRequest =
            serde_json::from_str(r#"{"value":"sk-test-0123456789","source":"tty"}"#)
                .expect("valid request");
        assert_eq!(request.source, SecretSource::Tty);
        assert!(!format!("{request:?}").contains("sk-test-0123456789"));

        for bad in [
            r#"{"value":"sk-test","source":"tty","name":"x"}"#,
            r#"{"value":"sk-test","source":"clipboard"}"#,
            r#"{"value":"sk test","source":"tty"}"#,
            r#"{"value":"","source":"tty"}"#,
            r#"{"source":"tty"}"#,
        ] {
            assert!(
                serde_json::from_str::<PutSecretRequest>(bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn enum_wire_names_are_locked() {
        let sources = [
            SecretSource::Tty,
            SecretSource::Stdin,
            SecretSource::File,
            SecretSource::Import,
            SecretSource::Host,
        ];
        assert_eq!(
            serde_json::to_value(sources).unwrap(),
            serde_json::json!(["tty", "stdin", "file", "import", "host"])
        );
        let kinds = [
            ProbeErrorKind::SecretMissing,
            ProbeErrorKind::AuthFailed,
            ProbeErrorKind::NotFound,
            ProbeErrorKind::RateLimited,
            ProbeErrorKind::UpstreamError,
            ProbeErrorKind::Network,
            ProbeErrorKind::Timeout,
            ProbeErrorKind::Disabled,
        ];
        assert_eq!(
            serde_json::to_value(kinds).unwrap(),
            serde_json::json!([
                "secret_missing",
                "auth_failed",
                "not_found",
                "rate_limited",
                "upstream_error",
                "network",
                "timeout",
                "disabled"
            ])
        );
        assert_eq!(
            serde_json::to_value([
                BackendKind::File,
                BackendKind::Host,
                BackendKind::AndroidKeystore
            ])
            .unwrap(),
            serde_json::json!(["file", "host", "android_keystore"])
        );
    }
}
