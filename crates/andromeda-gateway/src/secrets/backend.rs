//! The storage abstraction behind [`super::SecretStore`] (T05 §4.2.2).

use andromeda_core::{Principal, SecretName};

use super::{SecretError, SecretMeta, SecretValue};
use crate::config::BackendKind;

/// Where secret values are kept.
///
/// Implementations are blocking; the daemon calls them from its blocking pool.
pub trait SecretBackend: Send + Sync {
    fn kind(&self) -> BackendKind;

    /// Whether `principal` may store or delete secrets in this backend.
    /// The `host` backend accepts only [`Principal::Host`] (T05 §4.2.2).
    fn writable_by(&self, principal: Principal) -> bool;

    /// Every stored secret. Called once at startup.
    ///
    /// # Errors
    /// Returns a [`SecretError`] when the store is unreadable or corrupt.
    fn load_all(&self) -> Result<Vec<(SecretMeta, SecretValue)>, SecretError>;

    /// Stores or replaces a secret durably before returning.
    ///
    /// # Errors
    /// Returns a [`SecretError`] when the write cannot be made durable.
    fn put(&self, meta: &SecretMeta, value: &SecretValue) -> Result<(), SecretError>;

    /// Replaces only the metadata (probe results).
    ///
    /// # Errors
    /// Returns a [`SecretError`] when the write cannot be made durable.
    fn update_meta(&self, meta: &SecretMeta) -> Result<(), SecretError>;

    /// Removes a secret; `Ok(false)` when it did not exist.
    ///
    /// # Errors
    /// Returns a [`SecretError`] when the removal cannot be made durable.
    fn delete(&self, name: &SecretName) -> Result<bool, SecretError>;
}
