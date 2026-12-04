//! The in-memory secret store (T05 §4.2.1 “内存”).
//!
//! All values are read into memory once at startup. A write goes to the
//! backend first and replaces the in-memory entry only after it is durable,
//! so the next gateway request uses the new value without restarting LISA;
//! the replaced value is cleared when its last user drops it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use andromeda_core::{Principal, SecretName};
use chrono::{DateTime, Utc};

use super::{ProbeRecord, SecretBackend, SecretError, SecretMeta, SecretSource, SecretValue};
use crate::config::BackendKind;

/// The names of the stored secrets, without values.
///
/// This is what the model registry compiler sees (T05 §4.1 `compile_models`):
/// enough to warn about a provider whose key is missing, nothing more.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretIndex(BTreeSet<SecretName>);

impl SecretIndex {
    #[must_use]
    pub fn contains(&self, name: &SecretName) -> bool {
        self.0.contains(name)
    }

    pub fn names(&self) -> impl Iterator<Item = &SecretName> {
        self.0.iter()
    }
}

impl FromIterator<SecretName> for SecretIndex {
    fn from_iter<I: IntoIterator<Item = SecretName>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

/// Result of [`SecretStore::put`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutOutcome {
    pub created: bool,
    pub meta: SecretMeta,
}

struct Entry {
    meta: SecretMeta,
    value: Arc<SecretValue>,
}

/// Secrets held by the trust kernel.
pub struct SecretStore {
    backend: Box<dyn SecretBackend>,
    entries: RwLock<BTreeMap<SecretName, Entry>>,
    /// Serializes writers so the backend and the map change in the same order.
    writer: Mutex<()>,
}

impl std::fmt::Debug for SecretStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretStore")
            .field("backend", &self.backend.kind())
            .field("names", &self.index())
            .finish_non_exhaustive()
    }
}

impl SecretStore {
    /// Loads every secret from `backend`.
    ///
    /// # Errors
    /// Returns the backend's [`SecretError`] when the store is unreadable.
    pub fn open(backend: Box<dyn SecretBackend>) -> Result<Self, SecretError> {
        let entries = backend
            .load_all()?
            .into_iter()
            .map(|(meta, value)| {
                (
                    meta.name.clone(),
                    Entry {
                        meta,
                        value: Arc::new(value),
                    },
                )
            })
            .collect();
        Ok(Self {
            backend,
            entries: RwLock::new(entries),
            writer: Mutex::new(()),
        })
    }

    #[must_use]
    pub fn kind(&self) -> BackendKind {
        self.backend.kind()
    }

    #[must_use]
    pub fn index(&self) -> SecretIndex {
        self.read().keys().cloned().collect()
    }

    /// Metadata of every secret, sorted by name.
    #[must_use]
    pub fn list(&self) -> Vec<SecretMeta> {
        self.read()
            .values()
            .map(|entry| entry.meta.clone())
            .collect()
    }

    #[must_use]
    pub fn meta(&self, name: &SecretName) -> Option<SecretMeta> {
        self.read().get(name).map(|entry| entry.meta.clone())
    }

    /// Stores or replaces a secret on behalf of `set_by`.
    ///
    /// Replacing keeps `created_at` and clears `last_probe`, which described
    /// the previous value.
    ///
    /// # Errors
    /// Returns [`SecretError::HostManaged`] when the backend does not accept
    /// writes from `set_by`, or the backend's error when the write fails; the
    /// in-memory value is unchanged in both cases.
    pub fn put(
        &self,
        name: SecretName,
        value: SecretValue,
        set_by: Principal,
        source: SecretSource,
        now: DateTime<Utc>,
    ) -> Result<PutOutcome, SecretError> {
        if !self.backend.writable_by(set_by) {
            return Err(SecretError::HostManaged);
        }
        self.put_unchecked(name, value, set_by, source, now)
    }

    /// The kernel's own write path (startup import). Not reachable from an
    /// endpoint.
    pub(crate) fn put_unchecked(
        &self,
        name: SecretName,
        value: SecretValue,
        set_by: Principal,
        source: SecretSource,
        now: DateTime<Utc>,
    ) -> Result<PutOutcome, SecretError> {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let previous = self.meta(&name);
        let meta = match &previous {
            Some(old) => SecretMeta {
                updated_at: now,
                set_by,
                source,
                last_probe: None,
                ..old.clone()
            },
            None => SecretMeta::new(name.clone(), set_by, source, now),
        };
        self.backend.put(&meta, &value)?;
        self.write().insert(
            name,
            Entry {
                meta: meta.clone(),
                value: Arc::new(value),
            },
        );
        Ok(PutOutcome {
            created: previous.is_none(),
            meta,
        })
    }

    /// Deletes a secret on behalf of `by`; `Ok(false)` when it did not exist.
    ///
    /// Requests already holding the value are not affected (T05 §4.3).
    ///
    /// # Errors
    /// Returns [`SecretError::HostManaged`] when the backend does not accept
    /// writes from `by`, or the backend's error when the delete fails.
    pub fn delete(&self, name: &SecretName, by: Principal) -> Result<bool, SecretError> {
        if !self.backend.writable_by(by) {
            return Err(SecretError::HostManaged);
        }
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let existed = self.backend.delete(name)?;
        self.write().remove(name);
        Ok(existed)
    }

    /// Records a probe result; `Ok(false)` when the secret is gone.
    ///
    /// # Errors
    /// Returns the backend's error when the metadata cannot be written.
    pub fn record_probe(&self, name: &SecretName, probe: ProbeRecord) -> Result<bool, SecretError> {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(mut meta) = self.meta(name) else {
            return Ok(false);
        };
        meta.last_probe = Some(probe);
        self.backend.update_meta(&meta)?;
        if let Some(entry) = self.write().get_mut(name) {
            entry.meta = meta;
        }
        Ok(true)
    }

    /// The value, for the upstream authentication header and the scan.
    pub(crate) fn value(&self, name: &SecretName) -> Option<Arc<SecretValue>> {
        self.read().get(name).map(|entry| Arc::clone(&entry.value))
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<SecretName, Entry>> {
        self.entries.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, BTreeMap<SecretName, Entry>> {
        self.entries.write().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use tempfile::TempDir;

    use super::super::{FileBackend, ProbeErrorKind, ProbeErrorRecord};
    use super::*;

    fn store() -> (TempDir, SecretStore) {
        let temp = TempDir::new().unwrap();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let (backend, _) = FileBackend::open(&temp.path().join("secrets")).unwrap();
        let store = SecretStore::open(Box::new(backend)).unwrap();
        (temp, store)
    }

    fn at(text: &str) -> DateTime<Utc> {
        text.parse().unwrap()
    }

    fn name(text: &str) -> SecretName {
        SecretName::new(text).unwrap()
    }

    fn value(text: &str) -> SecretValue {
        SecretValue::new(text.as_bytes().to_vec()).unwrap()
    }

    #[test]
    fn a_write_is_visible_immediately_and_survives_reopening() {
        let (temp, store) = store();
        let outcome = store
            .put(
                name("anthropic_api_key"),
                value("sk-first-value"),
                Principal::Operator,
                SecretSource::Tty,
                at("2026-12-03T15:02:11Z"),
            )
            .unwrap();
        assert!(outcome.created);
        assert_eq!(
            store.value(&name("anthropic_api_key")).unwrap().expose(),
            b"sk-first-value"
        );

        let probe = ProbeRecord {
            at: at("2026-12-03T15:02:12Z"),
            provider: andromeda_core::ProviderId::new("anthropic").unwrap(),
            ok: false,
            http_status: Some(401),
            latency_ms: Some(80),
            error: Some(ProbeErrorRecord {
                kind: ProbeErrorKind::AuthFailed,
                message: "401".into(),
            }),
        };
        assert!(
            store
                .record_probe(&name("anthropic_api_key"), probe)
                .unwrap()
        );

        let replaced = store
            .put(
                name("anthropic_api_key"),
                value("sk-second-value"),
                Principal::Operator,
                SecretSource::Stdin,
                at("2026-12-04T09:00:00Z"),
            )
            .unwrap();
        assert!(!replaced.created);
        assert_eq!(replaced.meta.created_at, at("2026-12-03T15:02:11Z"));
        assert_eq!(replaced.meta.updated_at, at("2026-12-04T09:00:00Z"));
        assert_eq!(replaced.meta.source, SecretSource::Stdin);
        assert_eq!(
            replaced.meta.last_probe, None,
            "the probe described the old key"
        );
        assert_eq!(
            store.value(&name("anthropic_api_key")).unwrap().expose(),
            b"sk-second-value"
        );

        let (backend, _) = FileBackend::open(&temp.path().join("secrets")).unwrap();
        let reopened = SecretStore::open(Box::new(backend)).unwrap();
        assert_eq!(reopened.list(), vec![replaced.meta]);
        assert!(reopened.index().contains(&name("anthropic_api_key")));
    }

    #[test]
    fn principals_other_than_operator_and_host_cannot_write() {
        let (_temp, store) = store();
        for principal in [
            Principal::Harness,
            Principal::Tool,
            Principal::Viewer,
            Principal::Kernel,
        ] {
            assert!(matches!(
                store.put(
                    name("openai_api_key"),
                    value("sk-x"),
                    principal,
                    SecretSource::Tty,
                    at("2026-12-03T15:02:11Z"),
                ),
                Err(SecretError::HostManaged)
            ));
            assert!(matches!(
                store.delete(&name("openai_api_key"), principal),
                Err(SecretError::HostManaged)
            ));
        }
        assert_eq!(store.list().len(), 0);
    }

    #[test]
    fn delete_removes_from_memory_and_disk() {
        let (_temp, store) = store();
        store
            .put(
                name("xai_api_key"),
                value("xai-1"),
                Principal::Host,
                SecretSource::Host,
                at("2026-12-03T15:02:11Z"),
            )
            .unwrap();
        let held = store.value(&name("xai_api_key")).unwrap();
        assert!(
            store
                .delete(&name("xai_api_key"), Principal::Operator)
                .unwrap()
        );
        assert!(store.value(&name("xai_api_key")).is_none());
        assert!(
            !store
                .delete(&name("xai_api_key"), Principal::Operator)
                .unwrap()
        );
        // A request already holding the value keeps it until it is done.
        assert_eq!(held.expose(), b"xai-1");
        assert!(
            !store
                .record_probe(
                    &name("xai_api_key"),
                    ProbeRecord {
                        at: at("2026-12-03T15:02:12Z"),
                        provider: andromeda_core::ProviderId::new("xai").unwrap(),
                        ok: true,
                        http_status: Some(200),
                        latency_ms: Some(1),
                        error: None,
                    }
                )
                .unwrap()
        );
    }

    #[test]
    fn debug_lists_names_only() {
        let (_temp, store) = store();
        store
            .put(
                name("openai_api_key"),
                value("sk-andromeda-canary-77"),
                Principal::Operator,
                SecretSource::Tty,
                at("2026-12-03T15:02:11Z"),
            )
            .unwrap();
        let rendered = format!("{store:?}");
        assert!(rendered.contains("openai_api_key"), "{rendered}");
        assert!(!rendered.contains("canary"), "{rendered}");
    }
}
