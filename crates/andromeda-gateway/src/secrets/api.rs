//! The three secret endpoints (T05 §4.3, T05-3), without a web framework.
//! `put` and `delete` take the caller's principal, the raw request and an
//! `audit` callback, and return the status and body; `list` takes the
//! registry only (`andromedad`'s endpoint table admits operator and host).
//! `andromedad` routes them (`/v2/secrets…` in the T04 endpoint table,
//! `BodyLimit::Secret`, no layer logs a body).
//!
//! The audit record (`secret.set`, `secret.deleted`) is written **before**
//! the change: `audit` runs under the store's writer lock first, and when it
//! fails nothing changes (T04 §4.12 "unavailable rather than unaudited").
//!
//! No message, detail or record ever holds a value: parse errors name the
//! field only, never echo what was sent.

use andromeda_core::{Principal, ProviderId, SecretName};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Audited, SecretError, SecretSource, SecretStore, SecretValue};
use crate::registry::CompiledProviders;
use crate::wire::{DeleteSecretResponse, PutSecretResponse, SecretListView, SecretView};

/// An audit record for the caller to write (T03 audit log).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub event: &'static str,
    pub details: Value,
}

/// A successful answer (its audit record has been written).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply<T> {
    pub status: u16,
    pub body: T,
}

/// A refused request, in the error shape of 00 §4.4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub details: Option<Value>,
}

impl ApiError {
    fn bad_field(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            status: 400,
            code: "bad_request",
            message: message.into(),
            details: Some(json!({"field": field})),
        }
    }

    /// `{"error":…,"message":…[,"details":…]}`.
    #[must_use]
    pub fn body(&self) -> Value {
        let mut body = json!({"error": self.code, "message": self.message});
        if let Some(details) = &self.details {
            body["details"] = details.clone();
        }
        body
    }
}

/// The providers in `providers` whose `secret` is `name`.
fn users(providers: &CompiledProviders, name: &SecretName) -> Vec<ProviderId> {
    providers
        .iter()
        .filter(|provider| provider.secret.as_ref() == Some(name))
        .map(|provider| provider.id.clone())
        .collect()
}

/// `GET /v2/secrets` → 200.
#[must_use]
pub fn list(store: &SecretStore, providers: &CompiledProviders) -> SecretListView {
    let mut secrets = Vec::new();
    let mut unreferenced = Vec::new();
    for meta in store.list() {
        let used_by = users(providers, &meta.name);
        if used_by.is_empty() {
            unreferenced.push(meta.name.clone());
        }
        secrets.push(SecretView::from_meta(&meta, used_by));
    }
    SecretListView {
        backend: store.kind(),
        secrets,
        unreferenced,
    }
}

/// The body of `PUT`, read so that no error can carry the value.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutBody {
    value: Option<SecretValue>,
    source: Option<SecretSource>,
}

/// What went wrong in a `PUT` body, by field, without what was sent.
fn body_error(error: &serde_json::Error) -> ApiError {
    if !error.is_data() {
        return ApiError::bad_field("body", "the body must be one JSON object");
    }
    let text = error.to_string();
    for invalid in [
        super::InvalidSecretValue::Empty,
        super::InvalidSecretValue::TooLong,
        super::InvalidSecretValue::ForbiddenByte,
    ] {
        if text.starts_with(&invalid.to_string()) {
            return ApiError::bad_field("value", invalid.to_string());
        }
    }
    if text.starts_with("unknown field") {
        return ApiError::bad_field("body", "only `value` and `source` are allowed");
    }
    if text.starts_with("unknown variant") {
        return ApiError::bad_field(
            "source",
            "source must be one of tty, stdin, file, import, host",
        );
    }
    ApiError::bad_field("body", "value must be a string and source a known source")
}

/// `PUT /v2/secrets/{name}` → 201 (new) or 200 (replaced). The new value
/// is used by the next gateway request (T05 §4.3). `audit` writes the
/// `secret.set` record before anything changes; its error is returned as
/// it is, and then nothing changed.
///
/// # Errors
/// 403 `host_managed` (the host app owns the keys) or `forbidden`, checked
/// before the body is read; 400 `bad_request` (`details.field`: `name`,
/// `value`, `source` or `body`); `audit`'s error; 503
/// `storage_unavailable` when the store cannot write.
pub fn put(
    store: &SecretStore,
    providers: &CompiledProviders,
    name: &str,
    body: &[u8],
    caller: Principal,
    now: DateTime<Utc>,
    audit: impl FnOnce(&AuditRecord) -> Result<(), ApiError>,
) -> Result<Reply<PutSecretResponse>, ApiError> {
    let name = parse_name(name)?;
    // Before the body: a caller that may not write gets 403, whatever it
    // sent, and its value is never parsed.
    store
        .may_write(caller)
        .map_err(|error| store_error(&error))?;
    let parsed: PutBody = serde_json::from_slice(body).map_err(|error| body_error(&error))?;
    let value = parsed
        .value
        .ok_or_else(|| ApiError::bad_field("value", "value is required"))?;
    let source = parsed
        .source
        .ok_or_else(|| ApiError::bad_field("source", "source is required"))?;
    let backend = store.kind();
    let record_name = name.clone();
    let outcome = store
        .put_audited(name.clone(), value, caller, source, now, |created| {
            audit(&AuditRecord {
                event: "secret.set",
                details: json!({
                    "name": record_name,
                    "created": created,
                    "source": source,
                    "backend": backend,
                    "set_by": caller,
                }),
            })
        })
        .map_err(audited_error)?;
    let used_by = users(providers, &name);
    Ok(Reply {
        status: if outcome.created { 201 } else { 200 },
        body: PutSecretResponse {
            secret: SecretView::from_meta(&outcome.meta, used_by),
            created: outcome.created,
        },
    })
}

/// `DELETE /v2/secrets/{name}` → 200. Requests already on their way keep
/// their header; later ones get `secret_missing`. `audit` writes the
/// `secret.deleted` record first, as for [`put`].
///
/// # Errors
/// 400 for a bad name, 404 `not_found` when nothing is stored under it, and
/// as for [`put`].
pub fn delete(
    store: &SecretStore,
    providers: &CompiledProviders,
    name: &str,
    caller: Principal,
    audit: impl FnOnce(&AuditRecord) -> Result<(), ApiError>,
) -> Result<Reply<DeleteSecretResponse>, ApiError> {
    let name = parse_name(name)?;
    let affected = users(providers, &name);
    let existed = store
        .delete_audited(&name, caller, || {
            audit(&AuditRecord {
                event: "secret.deleted",
                details: json!({"name": name, "providers_affected": affected}),
            })
        })
        .map_err(audited_error)?;
    if !existed {
        return Err(ApiError {
            status: 404,
            code: "not_found",
            message: format!("no secret named {name}"),
            details: None,
        });
    }
    Ok(Reply {
        status: 200,
        body: DeleteSecretResponse {
            deleted: name,
            providers_affected: affected,
        },
    })
}

fn parse_name(name: &str) -> Result<SecretName, ApiError> {
    SecretName::new(name).map_err(|_| {
        ApiError::bad_field(
            "name",
            "a secret name starts with a lowercase letter, then lowercase letters, digits and _, \
             at most 64",
        )
    })
}

fn audited_error(error: Audited<ApiError>) -> ApiError {
    match error {
        Audited::Audit(error) => error,
        Audited::Store(error) => store_error(&error),
    }
}

fn store_error(error: &SecretError) -> ApiError {
    match error {
        // Its own code (00 §4.4, F01): the CLI explains where keys go.
        SecretError::HostManaged => ApiError {
            status: 403,
            code: "host_managed",
            message: error.to_string(),
            details: None,
        },
        SecretError::NotPermitted { .. } => ApiError {
            status: 403,
            code: "forbidden",
            message: error.to_string(),
            details: None,
        },
        // The state volume cannot be written (a full disk, read-only):
        // 00 §4.4, T04 §4.12.
        SecretError::Io { .. } => ApiError {
            status: 503,
            code: "storage_unavailable",
            message: error.to_string(),
            details: None,
        },
        // Paths and causes only: no store error carries a value.
        _ => ApiError {
            status: 500,
            code: "internal_error",
            message: error.to_string(),
            details: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::config::BackendKind;
    use crate::registry::{BUILTIN_PROVIDERS, CompiledModels, compile_models};
    use crate::secrets::{FileBackend, SecretBackend, SecretIndex, SecretMeta};

    const KEY: &str = "sk-ant-ANDROMEDA-CANARY-0123456789";

    fn store() -> (tempfile::TempDir, SecretStore) {
        let temp = tempfile::TempDir::new().unwrap();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let (backend, _) = FileBackend::open(&temp.path().join("secrets")).unwrap();
        (temp, SecretStore::open(Box::new(backend)).unwrap())
    }

    /// A backend that logs each write in `events`, can fail them, and can
    /// play the host backend.
    struct Fake {
        kind: BackendKind,
        fail: bool,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    impl SecretBackend for Fake {
        fn kind(&self) -> BackendKind {
            self.kind
        }
        fn writable_by(&self, principal: Principal) -> bool {
            match self.kind {
                BackendKind::Host => principal == Principal::Host,
                _ => matches!(principal, Principal::Operator | Principal::Host),
            }
        }
        fn load_all(&self) -> Result<Vec<(SecretMeta, SecretValue)>, SecretError> {
            Ok(Vec::new())
        }
        fn put(&self, _: &SecretMeta, _: &SecretValue) -> Result<(), SecretError> {
            self.events.lock().unwrap().push("store");
            if self.fail {
                return Err(SecretError::io(
                    "write",
                    std::path::Path::new("/state/kernel/secrets"),
                    std::io::Error::other("no space left"),
                ));
            }
            Ok(())
        }
        fn update_meta(&self, _: &SecretMeta) -> Result<(), SecretError> {
            Ok(())
        }
        fn delete(&self, _: &SecretName) -> Result<bool, SecretError> {
            self.events.lock().unwrap().push("store");
            Ok(true)
        }
    }

    fn fake(kind: BackendKind, fail: bool) -> (SecretStore, Arc<Mutex<Vec<&'static str>>>) {
        let events = Arc::default();
        let backend = Fake {
            kind,
            fail,
            events: Arc::clone(&events),
        };
        (SecretStore::open(Box::new(backend)).unwrap(), events)
    }

    fn providers() -> CompiledModels {
        compile_models(BUILTIN_PROVIDERS, None, None, &SecretIndex::default())
            .unwrap()
            .0
    }

    fn now() -> DateTime<Utc> {
        "2026-12-06T08:00:00Z".parse().unwrap()
    }

    fn body(value: &str) -> Vec<u8> {
        format!(r#"{{"value":"{value}","source":"stdin"}}"#).into_bytes()
    }

    type Records = Arc<Mutex<Vec<AuditRecord>>>;

    /// An audit sink that keeps the records.
    fn sink() -> (Records, impl Fn(&AuditRecord) -> Result<(), ApiError>) {
        let records: Records = Arc::default();
        let kept = Arc::clone(&records);
        (records, move |record: &AuditRecord| {
            kept.lock().unwrap().push(record.clone());
            Ok(())
        })
    }

    fn storage_down(_: &AuditRecord) -> Result<(), ApiError> {
        Err(ApiError {
            status: 503,
            code: "storage_unavailable",
            message: "the audit log cannot be written".into(),
            details: None,
        })
    }

    #[test]
    fn a_new_key_is_201_and_a_replaced_one_200_with_their_records() {
        let (_temp, store) = store();
        let models = providers();
        let (records, audit) = sink();
        let first = put(
            &store,
            models.providers(),
            "anthropic_api_key",
            &body(KEY),
            Principal::Operator,
            now(),
            &audit,
        )
        .unwrap();
        assert_eq!(first.status, 201);
        assert!(first.body.created);
        assert_eq!(
            first.body.secret.providers,
            [ProviderId::new("anthropic").unwrap()]
        );
        assert_eq!(
            records.lock().unwrap().clone(),
            [AuditRecord {
                event: "secret.set",
                details: json!({"name": "anthropic_api_key", "created": true, "source": "stdin",
                                "backend": "file", "set_by": "operator"}),
            }]
        );
        let again = put(
            &store,
            models.providers(),
            "anthropic_api_key",
            &body("sk-ant-other-0123456789"),
            Principal::Operator,
            now(),
            &audit,
        )
        .unwrap();
        assert_eq!((again.status, again.body.created), (200, false));
        assert_eq!(records.lock().unwrap()[1].details["created"], json!(false));
        // The store has the new value at once.
        assert!(
            store
                .scan(b"sk-ant-other-0123456789")
                .contains(&SecretName::new("anthropic_api_key").unwrap())
        );

        let listed = list(&store, models.providers());
        assert_eq!(listed.secrets.len(), 1);
        assert_eq!(listed.unreferenced, Vec::<SecretName>::new());
        put(
            &store,
            models.providers(),
            "spare_key",
            &body("sk-spare-0123456789"),
            Principal::Operator,
            now(),
            &audit,
        )
        .unwrap();
        assert_eq!(
            list(&store, models.providers()).unreferenced,
            [SecretName::new("spare_key").unwrap()]
        );
    }

    /// Adversarial (#194 review): the audit record is written before the
    /// change, and when it cannot be written nothing changes, neither a new
    /// key nor a replacement nor a deletion.
    #[test]
    fn nothing_changes_without_its_audit_record() {
        let models = providers();
        let (store, events) = fake(BackendKind::File, false);
        let order = Arc::clone(&events);
        let audit_first = |_: &AuditRecord| {
            order.lock().unwrap().push("audit");
            Ok(())
        };
        put(
            &store,
            models.providers(),
            "anthropic_api_key",
            &body(KEY),
            Principal::Operator,
            now(),
            audit_first,
        )
        .unwrap();
        assert_eq!(events.lock().unwrap().clone(), ["audit", "store"]);

        let refused = put(
            &store,
            models.providers(),
            "anthropic_api_key",
            &body("sk-ant-new-0123456789"),
            Principal::Operator,
            now(),
            storage_down,
        )
        .unwrap_err();
        assert_eq!((refused.status, refused.code), (503, "storage_unavailable"));
        assert_eq!(events.lock().unwrap().len(), 2, "the store was not touched");
        assert!(
            !store.scan(KEY.as_bytes()).is_empty(),
            "the old key is still the one in use"
        );
        let refused = put(
            &store,
            models.providers(),
            "openai_api_key",
            &body("sk-oai-0123456789"),
            Principal::Operator,
            now(),
            storage_down,
        )
        .unwrap_err();
        assert_eq!(refused.status, 503);
        assert!(
            store
                .meta(&SecretName::new("openai_api_key").unwrap())
                .is_none()
        );
        let refused = delete(
            &store,
            models.providers(),
            "anthropic_api_key",
            Principal::Operator,
            storage_down,
        )
        .unwrap_err();
        assert_eq!(refused.status, 503);
        assert!(
            store
                .meta(&SecretName::new("anthropic_api_key").unwrap())
                .is_some()
        );
        assert_eq!(events.lock().unwrap().len(), 2);
    }

    /// #194 review: a write the state volume refuses is 503
    /// `storage_unavailable` (00 §4.4), and memory keeps the old state.
    #[test]
    fn a_failed_write_is_storage_unavailable() {
        let models = providers();
        let (store, _) = fake(BackendKind::File, true);
        let (records, audit) = sink();
        let error = put(
            &store,
            models.providers(),
            "anthropic_api_key",
            &body(KEY),
            Principal::Operator,
            now(),
            &audit,
        )
        .unwrap_err();
        assert_eq!((error.status, error.code), (503, "storage_unavailable"));
        assert!(!error.body().to_string().contains("CANARY"));
        assert!(
            store
                .meta(&SecretName::new("anthropic_api_key").unwrap())
                .is_none()
        );
        // Audit first: at most an extra record, never an unrecorded change.
        assert_eq!(records.lock().unwrap().len(), 1);
    }

    /// #194 review: on the host backend anyone but the host gets 403
    /// `host_managed` (its own code, 00 §4.4, F01), before the body is read:
    /// even a malformed body gets the 403, and no record is written.
    #[test]
    fn host_managed_keys_are_refused_before_the_body_is_read() {
        let models = providers();
        let (store, events) = fake(BackendKind::Host, false);
        let (records, audit) = sink();
        for request in [body(KEY), b"not json".to_vec()] {
            let error = put(
                &store,
                models.providers(),
                "anthropic_api_key",
                &request,
                Principal::Operator,
                now(),
                &audit,
            )
            .unwrap_err();
            assert_eq!(
                (error.status, error.code, error.details),
                (403, "host_managed", None)
            );
        }
        let error = delete(
            &store,
            models.providers(),
            "anthropic_api_key",
            Principal::Operator,
            &audit,
        )
        .unwrap_err();
        assert_eq!(error.code, "host_managed");
        assert_eq!(
            put(
                &store,
                models.providers(),
                "anthropic_api_key",
                &body(KEY),
                Principal::Host,
                now(),
                &audit
            )
            .unwrap()
            .status,
            201
        );
        assert_eq!(records.lock().unwrap().len(), 1);
        assert_eq!(events.lock().unwrap().clone(), ["store"]);
    }

    /// Adversarial (T05 §4.3): no error ever echoes the value, whatever is
    /// wrong with the request; the field is named instead.
    #[test]
    fn errors_name_the_field_and_never_echo_the_value() {
        let (_temp, store) = store();
        let models = providers();
        let (records, audit) = sink();
        for (name, request, field) in [
            ("Bad-Name", body(KEY), "name"),
            (
                "anthropic_api_key",
                format!(r#"{{"value":"{KEY} x","source":"stdin"}}"#).into_bytes(),
                "value",
            ),
            (
                "anthropic_api_key",
                format!(r#"{{"value":"{KEY}","source":"{KEY}"}}"#).into_bytes(),
                "source",
            ),
            (
                "anthropic_api_key",
                format!(r#"{{"value":"{KEY}","source":"stdin","note":"{KEY}"}}"#).into_bytes(),
                "body",
            ),
            (
                "anthropic_api_key",
                format!(r#"{{"{KEY}":1}}"#).into_bytes(),
                "body",
            ),
            (
                "anthropic_api_key",
                br#"{"source":"stdin"}"#.to_vec(),
                "value",
            ),
            (
                "anthropic_api_key",
                format!(r#"{{"value":"{KEY}"}}"#).into_bytes(),
                "source",
            ),
            (
                "anthropic_api_key",
                format!(r#"["{KEY}"]"#).into_bytes(),
                "body",
            ),
            (
                "anthropic_api_key",
                format!(r#"{{"value":"{KEY}""#).into_bytes(),
                "body",
            ),
            (
                "anthropic_api_key",
                br#"{"value":"","source":"stdin"}"#.to_vec(),
                "value",
            ),
        ] {
            let error = put(
                &store,
                models.providers(),
                name,
                &request,
                Principal::Operator,
                now(),
                &audit,
            )
            .unwrap_err();
            assert_eq!(
                (error.status, error.code),
                (400, "bad_request"),
                "{error:?}"
            );
            assert_eq!(error.details, Some(json!({"field": field})), "{error:?}");
            let shown = error.body().to_string();
            assert!(!shown.contains("CANARY"), "{shown}");
        }
        assert_eq!(store.list().len(), 0, "nothing was stored");
        assert_eq!(records.lock().unwrap().len(), 0, "nothing was audited");
    }

    #[test]
    fn only_writers_may_change_keys() {
        let (_temp, store) = store();
        let models = providers();
        let (records, audit) = sink();
        for caller in [
            Principal::Tool,
            Principal::Harness,
            Principal::Viewer,
            Principal::Kernel,
        ] {
            let error = put(
                &store,
                models.providers(),
                "anthropic_api_key",
                &body(KEY),
                caller,
                now(),
                &audit,
            )
            .unwrap_err();
            assert_eq!((error.status, error.code), (403, "forbidden"), "{caller:?}");
            assert_eq!(error.details, None);
            let error = delete(
                &store,
                models.providers(),
                "anthropic_api_key",
                caller,
                &audit,
            )
            .unwrap_err();
            assert_eq!(error.status, 403);
        }
        assert_eq!(records.lock().unwrap().len(), 0);
    }

    #[test]
    fn delete_reports_the_affected_providers() {
        let (_temp, store) = store();
        let models = providers();
        let (records, audit) = sink();
        put(
            &store,
            models.providers(),
            "openai_api_key",
            &body("sk-oai-0123456789"),
            Principal::Operator,
            now(),
            &audit,
        )
        .unwrap();
        let deleted = delete(
            &store,
            models.providers(),
            "openai_api_key",
            Principal::Operator,
            &audit,
        )
        .unwrap();
        assert_eq!(deleted.status, 200);
        assert_eq!(
            deleted.body.providers_affected,
            [ProviderId::new("openai").unwrap()]
        );
        assert_eq!(
            records.lock().unwrap()[1],
            AuditRecord {
                event: "secret.deleted",
                details: json!({"name": "openai_api_key", "providers_affected": ["openai"]}),
            }
        );
        let missing = delete(
            &store,
            models.providers(),
            "openai_api_key",
            Principal::Operator,
            &audit,
        )
        .unwrap_err();
        assert_eq!((missing.status, missing.code), (404, "not_found"));
        assert_eq!(
            records.lock().unwrap().len(),
            2,
            "nothing to delete, nothing audited"
        );
    }
}
