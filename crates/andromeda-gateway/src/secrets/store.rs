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
    /// Returns [`SecretError::HostManaged`] (host backend) or
    /// [`SecretError::NotPermitted`] when the backend does not accept writes
    /// from `set_by`, or the backend's error when the write fails. In every
    /// error case the in-memory value is unchanged, and a failed replacement
    /// writes the previous value back so disk and memory agree.
    pub fn put(
        &self,
        name: SecretName,
        value: SecretValue,
        set_by: Principal,
        source: SecretSource,
        now: DateTime<Utc>,
    ) -> Result<PutOutcome, SecretError> {
        self.check_writer(set_by)?;
        self.put_unchecked(name, value, set_by, source, now)
    }

    /// Whether `principal` may change secrets in this store.
    ///
    /// # Errors
    /// [`SecretError::HostManaged`] on the host backend for anyone but the
    /// host, [`SecretError::NotPermitted`] elsewhere.
    pub fn may_write(&self, principal: Principal) -> Result<(), SecretError> {
        self.check_writer(principal)
    }

    /// [`SecretStore::put`] with its audit record written **first** (T04
    /// §4.12, T03 §4.10: never an effect without its record). `audit` runs
    /// under the store's writer lock, before anything changes, and is told
    /// whether the name is new; when it fails, nothing is written. A crash
    /// between the two leaves at most one record for a change that did not
    /// happen, never a change without one.
    ///
    /// # Errors
    /// [`Audited::Audit`] with `audit`'s error; [`Audited::Store`] as for
    /// [`SecretStore::put`].
    pub fn put_audited<E>(
        &self,
        name: SecretName,
        value: SecretValue,
        set_by: Principal,
        source: SecretSource,
        now: DateTime<Utc>,
        audit: impl FnOnce(bool) -> Result<(), E>,
    ) -> Result<PutOutcome, Audited<E>> {
        self.check_writer(set_by).map_err(Audited::Store)?;
        let writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        audit(self.meta(&name).is_none()).map_err(Audited::Audit)?;
        self.put_locked(&writer, name, value, set_by, source, now)
            .map_err(Audited::Store)
    }

    /// [`SecretStore::delete`] with its audit record written first, as for
    /// [`SecretStore::put_audited`]; nothing is audited for a name that is
    /// not stored.
    ///
    /// # Errors
    /// As [`SecretStore::put_audited`].
    pub fn delete_audited<E>(
        &self,
        name: &SecretName,
        by: Principal,
        audit: impl FnOnce() -> Result<(), E>,
    ) -> Result<bool, Audited<E>> {
        self.check_writer(by).map_err(Audited::Store)?;
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        if self.meta(name).is_none() {
            return Ok(false);
        }
        audit().map_err(Audited::Audit)?;
        let existed = self.backend.delete(name).map_err(Audited::Store)?;
        self.write().remove(name);
        Ok(existed)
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
        let writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        self.put_locked(&writer, name, value, set_by, source, now)
    }

    /// The write itself; the caller holds the writer lock (`_writer`).
    fn put_locked(
        &self,
        _writer: &std::sync::MutexGuard<'_, ()>,
        name: SecretName,
        value: SecretValue,
        set_by: Principal,
        source: SecretSource,
        now: DateTime<Utc>,
    ) -> Result<PutOutcome, SecretError> {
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
        if let Err(error) = self.backend.put(&meta, &value) {
            // The value file may already hold the new key while its metadata
            // write failed. Put the previous value back (best effort), so a
            // restart cannot silently switch keys without a `secret.set`.
            if let (Some(old_meta), Some(old_value)) = (&previous, self.value(&name)) {
                let _ = self.backend.put(old_meta, &old_value);
            }
            return Err(error);
        }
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
    /// Returns [`SecretError::HostManaged`] or [`SecretError::NotPermitted`]
    /// when the backend does not accept writes from `by`, or the backend's
    /// error when the delete fails.
    pub fn delete(&self, name: &SecretName, by: Principal) -> Result<bool, SecretError> {
        self.check_writer(by)?;
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let existed = self.backend.delete(name)?;
        self.write().remove(name);
        Ok(existed)
    }

    /// The names of the stored values that appear in `haystack`, literally,
    /// in standard base64, or in lowercase or uppercase hex (T05 §4.2.1, for
    /// T08 V7 and the gateway's error bodies). Values shorter than 8 bytes
    /// are not looked for: they would match by chance. Only names come
    /// back, never values.
    #[must_use]
    pub fn scan(&self, haystack: &[u8]) -> Vec<SecretName> {
        // Copies of the handles only: a long scan must not hold up a write.
        let values: Vec<(SecretName, Arc<SecretValue>)> = self
            .read()
            .iter()
            .map(|(name, entry)| (name.clone(), Arc::clone(&entry.value)))
            .collect();
        values
            .into_iter()
            .filter(|(_, value)| appears_in(haystack, value.expose()))
            .map(|(name, _)| name)
            .collect()
    }

    /// Records a probe result; `Ok(false)` when the secret is gone or was
    /// replaced since the probe started (`expected_updated_at` is the
    /// `updated_at` the prober read), so an old key's result never lands on a
    /// new key's metadata. Waits for another writer and for the disk: call
    /// it on the blocking pool.
    ///
    /// # Errors
    /// Returns the backend's error when the metadata cannot be written.
    pub fn record_probe(
        &self,
        name: &SecretName,
        probe: ProbeRecord,
        expected_updated_at: DateTime<Utc>,
    ) -> Result<bool, SecretError> {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(mut meta) = self.meta(name) else {
            return Ok(false);
        };
        if meta.updated_at != expected_updated_at {
            return Ok(false);
        }
        meta.last_probe = Some(probe);
        self.backend.update_meta(&meta)?;
        if let Some(entry) = self.write().get_mut(name) {
            entry.meta = meta;
        }
        Ok(true)
    }

    /// Whether any stored value appears in `bytes` (an upstream error body
    /// that echoes a key, T05 §4.6.5). Values shorter than 8 bytes are not
    /// looked for: they would match by chance.
    pub(crate) fn appears_in(&self, bytes: &[u8]) -> bool {
        let entries = self.read();
        entries.values().any(|entry| {
            let value = entry.value.expose();
            value.len() >= 8 && bytes.windows(value.len()).any(|window| window == value)
        })
    }

    /// The length of the longest stored value (0 with none), so a reader can
    /// keep enough to find a key that straddles its cut.
    pub(crate) fn longest_value(&self) -> usize {
        self.read()
            .values()
            .map(|entry| entry.value.expose().len())
            .max()
            .unwrap_or(0)
    }

    /// The value, for the upstream authentication header and the scan.
    pub(crate) fn value(&self, name: &SecretName) -> Option<Arc<SecretValue>> {
        self.read().get(name).map(|entry| Arc::clone(&entry.value))
    }

    fn check_writer(&self, principal: Principal) -> Result<(), SecretError> {
        if self.backend.writable_by(principal) {
            Ok(())
        } else if self.backend.kind() == BackendKind::Host {
            Err(SecretError::HostManaged)
        } else {
            Err(SecretError::NotPermitted {
                principal: principal_name(principal),
            })
        }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<SecretName, Entry>> {
        self.entries.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, BTreeMap<SecretName, Entry>> {
        self.entries.write().unwrap_or_else(PoisonError::into_inner)
    }
}

fn principal_name(principal: Principal) -> &'static str {
    match principal {
        Principal::Operator => "operator",
        Principal::Host => "host",
        Principal::Harness => "harness",
        Principal::Tool => "tool",
        Principal::Kernel => "kernel",
        Principal::Viewer => "viewer",
    }
}

/// Whether `value` appears in `haystack` the way [`SecretStore::scan`]
/// looks for stored values: literally, as hex (either case) or inside
/// base64, and only for values of 8 bytes or more. For secrets the kernel
/// keeps outside the store (`lisa_web_token`, T05 §9).
#[must_use]
pub fn appears_in(haystack: &[u8], value: &[u8]) -> bool {
    value.len() >= 8
        && encodings(value)
            .iter()
            .any(|needle| memchr::memmem::find(haystack, needle).is_some())
}

/// The forms of `value` that [`SecretStore::scan`] looks for: itself, hex in
/// both cases, and base64 at each of the three offsets a value can start at
/// inside a larger encoding (`base64("user:" + key)` starts it at byte 5).
/// For an offset, the characters that mix in the preceding bytes, and the
/// last group that mixes in following ones, are left out.
fn encodings(value: &[u8]) -> Vec<zeroize::Zeroizing<Vec<u8>>> {
    let hex = |upper: bool| {
        let digits: &[u8; 16] = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        value
            .iter()
            .flat_map(|byte| {
                [
                    digits[usize::from(byte >> 4)],
                    digits[usize::from(byte & 15)],
                ]
            })
            .collect::<Vec<u8>>()
    };
    let mut forms = vec![
        zeroize::Zeroizing::new(value.to_vec()),
        zeroize::Zeroizing::new(hex(false)),
        zeroize::Zeroizing::new(hex(true)),
    ];
    for offset in 0..3 {
        let mut shifted = zeroize::Zeroizing::new(vec![0_u8; offset]);
        shifted.extend_from_slice(value);
        let encoded = base64_whole_groups(&shifted);
        // 8 bits per prefix byte, 6 per character: ceil(8 * offset / 6).
        let skip = (8 * offset).div_ceil(6);
        forms.push(zeroize::Zeroizing::new(
            encoded[skip.min(encoded.len())..].to_vec(),
        ));
    }
    forms
}

/// Standard base64 of the whole three-byte groups of `bytes` (no padding).
fn base64_whole_groups(bytes: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(bytes.len() / 3 * 4));
    for chunk in bytes.as_chunks::<3>().0 {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        for shift in [18, 12, 6, 0] {
            out.push(ALPHABET[((n >> shift) & 63) as usize]);
        }
    }
    out
}

/// A failed audited change: the audit (nothing changed) or the store.
#[derive(Debug)]
pub enum Audited<E> {
    Audit(E),
    Store(SecretError),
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

    /// T05 §8: `scan` finds a stored value as itself, in base64 and in hex,
    /// and returns names only; short values are not looked for.
    #[test]
    fn scan_finds_values_in_their_common_encodings() {
        let (_temp, store) = store();
        for (key, secret) in [("anthropic_api_key", "sk-ant-0123456789"), ("pin", "1234")] {
            store
                .put(
                    name(key),
                    value(secret),
                    Principal::Operator,
                    SecretSource::Tty,
                    at("2026-12-03T15:02:11Z"),
                )
                .unwrap();
        }
        let found = [name("anthropic_api_key")];
        assert_eq!(store.scan(b"log: key=sk-ant-0123456789 rejected"), found);
        // base64("sk-ant-0123456789") = c2stYW50LTAxMjM0NTY3ODk=
        assert_eq!(store.scan(b"blob c2stYW50LTAxMjM0NTY3ODk= end"), found);
        assert_eq!(store.scan(b"736b2d616e742d30313233343536373839"), found);
        assert_eq!(store.scan(b"736B2D616E742D30313233343536373839"), found);
        assert!(store.scan(b"sk-ant-012345678").is_empty(), "one byte short");
        // #194 review: at every offset inside a larger base64 encoding, as in
        // Basic auth and a bearer header.
        for prefix in ["user:", "Bearer ", "", "x", "xy"] {
            let mut plain = prefix.as_bytes().to_vec();
            plain.extend_from_slice(b"sk-ant-0123456789 trailing");
            let encoded = super::base64_whole_groups(&plain);
            let mut line = b"Authorization: Basic ".to_vec();
            line.extend_from_slice(&encoded);
            assert_eq!(store.scan(&line), found, "{prefix:?}");
        }
        assert!(
            store.scan(b"1234 1234").is_empty(),
            "values under 8 bytes are skipped"
        );
    }

    /// T05 §4.6.5: an upstream error body that echoes a stored key is
    /// recognised; short values are not looked for.
    #[test]
    fn stored_values_are_found_in_bytes() {
        let (_temp, store) = store();
        for (key, secret) in [
            ("anthropic_api_key", "sk-ant-long-secret"),
            ("short", "abc"),
        ] {
            store
                .put(
                    name(key),
                    value(secret),
                    Principal::Operator,
                    SecretSource::Tty,
                    at("2026-12-03T15:02:11Z"),
                )
                .unwrap();
        }
        assert!(store.appears_in(br#"{"error":"invalid key sk-ant-long-secret"}"#));
        assert!(!store.appears_in(br#"{"error":"invalid key sk-ant-long-secre"}"#));
        assert!(
            !store.appears_in(b"abc abc"),
            "values under 8 bytes are skipped"
        );
        assert!(!store.appears_in(b""));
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
                .record_probe(
                    &name("anthropic_api_key"),
                    probe.clone(),
                    at("2026-12-03T15:02:11Z")
                )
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
        // A probe of the old key that finishes after the replacement is dropped.
        assert!(
            !store
                .record_probe(
                    &name("anthropic_api_key"),
                    probe,
                    at("2026-12-03T15:02:11Z")
                )
                .unwrap()
        );
        assert_eq!(
            store.meta(&name("anthropic_api_key")).unwrap().last_probe,
            None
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
                Err(SecretError::NotPermitted { .. })
            ));
            assert!(matches!(
                store.delete(&name("openai_api_key"), principal),
                Err(SecretError::NotPermitted { .. })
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
                    },
                    at("2026-12-03T15:02:11Z"),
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

    /// Review of #102: a replacement whose metadata write fails must leave
    /// the old key on disk too, not only in memory.
    #[test]
    fn a_failed_replacement_puts_the_old_value_back() {
        use std::os::unix::fs::PermissionsExt as _;
        let (temp, store) = store();
        store
            .put(
                name("openai_api_key"),
                value("sk-old"),
                Principal::Operator,
                SecretSource::Tty,
                at("2026-12-03T15:02:11Z"),
            )
            .unwrap();
        let meta_dir = temp.path().join("secrets/meta");
        std::fs::set_permissions(&meta_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::write(meta_dir.join("probe"), b"").is_ok() {
            // Running as root: permissions do not block writes; nothing to test.
            std::fs::remove_file(meta_dir.join("probe")).unwrap();
            std::fs::set_permissions(&meta_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            return;
        }
        let error = store.put(
            name("openai_api_key"),
            value("sk-new"),
            Principal::Operator,
            SecretSource::Tty,
            at("2026-12-04T09:00:00Z"),
        );
        std::fs::set_permissions(&meta_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(error.is_err());
        assert_eq!(
            store.value(&name("openai_api_key")).unwrap().expose(),
            b"sk-old"
        );
        let (backend, _) = FileBackend::open(&temp.path().join("secrets")).unwrap();
        let reopened = SecretStore::open(Box::new(backend)).unwrap();
        assert_eq!(
            reopened.value(&name("openai_api_key")).unwrap().expose(),
            b"sk-old",
            "a restart must not switch to the key whose write failed"
        );
    }

    /// Review of #102: a crash between the value and the metadata rename of
    /// a replacement must not leave the old probe result on the new key.
    #[test]
    fn a_crash_mid_replacement_never_keeps_a_stale_probe() {
        let (temp, store) = store();
        store
            .put(
                name("anthropic_api_key"),
                value("sk-old"),
                Principal::Operator,
                SecretSource::Tty,
                at("2026-12-03T15:02:11Z"),
            )
            .unwrap();
        let probe = ProbeRecord {
            at: at("2026-12-03T15:02:12Z"),
            provider: andromeda_core::ProviderId::new("anthropic").unwrap(),
            ok: true,
            http_status: Some(200),
            latency_ms: Some(5),
            error: None,
        };
        store
            .record_probe(
                &name("anthropic_api_key"),
                probe,
                at("2026-12-03T15:02:11Z"),
            )
            .unwrap();
        // Replay the backend's replacement steps one at a time, stopping
        // after the value rename (the crash point).
        let (backend, _) = FileBackend::open(&temp.path().join("secrets")).unwrap();
        let stripped = SecretMeta {
            last_probe: None,
            ..store.meta(&name("anthropic_api_key")).unwrap()
        };
        backend.update_meta(&stripped).unwrap();
        super::super::file::atomic_write(
            &temp.path().join("secrets/values"),
            &temp.path().join("secrets/values/anthropic_api_key"),
            b"sk-new",
        )
        .unwrap();
        let (backend, _) = FileBackend::open(&temp.path().join("secrets")).unwrap();
        let reopened = SecretStore::open(Box::new(backend)).unwrap();
        assert_eq!(
            reopened.value(&name("anthropic_api_key")).unwrap().expose(),
            b"sk-new"
        );
        assert_eq!(
            reopened
                .meta(&name("anthropic_api_key"))
                .unwrap()
                .last_probe,
            None
        );

        // And the real put strips the probe before touching the value.
        store
            .record_probe(
                &name("anthropic_api_key"),
                ProbeRecord {
                    at: at("2026-12-03T15:03:00Z"),
                    provider: andromeda_core::ProviderId::new("anthropic").unwrap(),
                    ok: true,
                    http_status: Some(200),
                    latency_ms: Some(5),
                    error: None,
                },
                at("2026-12-03T15:02:11Z"),
            )
            .unwrap();
        store
            .put(
                name("anthropic_api_key"),
                value("sk-third"),
                Principal::Operator,
                SecretSource::Tty,
                at("2026-12-05T00:00:00Z"),
            )
            .unwrap();
        assert_eq!(
            store.meta(&name("anthropic_api_key")).unwrap().last_probe,
            None
        );
    }

    #[test]
    fn the_host_backend_error_is_reserved_for_host_backends() {
        let (_temp, store) = store();
        let error = store
            .delete(&name("x_key"), Principal::Harness)
            .unwrap_err();
        assert!(
            matches!(
                error,
                SecretError::NotPermitted {
                    principal: "harness"
                }
            ),
            "{error}"
        );
        assert!(
            !error.to_string().contains("managed by the host app"),
            "{error}"
        );
    }
}
