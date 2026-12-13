//! The secret store (T05 §4.2).
//!
//! - [`SecretValue`]: the one type that holds a key; it cannot be printed or
//!   serialized.
//! - [`SecretMeta`]: everything about a secret except its value; list, probe
//!   and audit paths only ever touch this.
//! - [`SecretBackend`]: where values live. [`FileBackend`] is the Linux and
//!   FreeBSD backend; `host` and `android_keystore` arrive in M3/M4.
//! - [`SecretStore`]: the in-memory view the gateway and the control endpoints
//!   use, loaded once at startup and updated on every write.
//! - [`plan_import`]: the startup import of orchestrator-mounted files,
//!   planned so the daemon audits each secret before storing it.

pub mod api;
mod backend;
mod file;
mod import;
mod meta;
mod store;
mod value;

pub use backend::SecretBackend;
pub(crate) use file::atomic_write;
pub use file::{FileBackend, RecoveryReport};
pub use import::{ImportPlan, Pending, plan_import};
pub use meta::{ProbeErrorKind, ProbeErrorRecord, ProbeRecord, SecretMeta, SecretSource};
pub use store::{Audited, PutOutcome, SecretIndex, SecretStore, appears_in};
pub use value::{InvalidSecretValue, MAX_SECRET_BYTES, SecretValue};

use std::path::{Path, PathBuf};

use thiserror::Error;

/// A secret store operation failed.
///
/// Messages are for the operator and never contain a secret value.
#[derive(Debug, Error)]
pub enum SecretError {
    #[error("could not {action} {}: {source}", .path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "{} is mode {mode:04o}; the secret store must be readable only by the andromeda \
         account (directories 0700, files 0600). Fix it with: chmod {expected:04o} {}",
        .path.display(),
        .path.display()
    )]
    TooPermissive {
        path: PathBuf,
        mode: u32,
        expected: u32,
    },
    #[error(
        "{} is a {kind} where the secret store expects only its own regular files; the store \
         never follows links. Remove it and start andromedad again",
        .path.display()
    )]
    UnexpectedEntry { path: PathBuf, kind: &'static str },
    #[error(
        "metadata file {} is unreadable ({reason}). andromedad will not start with a corrupt \
         secret store: remove {} and the matching values/ file, start andromedad, then enter the \
         key again with \"andromeda keys add\"",
        .path.display(),
        .path.display()
    )]
    CorruptMeta { path: PathBuf, reason: String },
    #[error(
        "stored value of secret {name} is invalid ({reason}). andromedad will not start with a \
         corrupt secret store: remove values/{name} and meta/{name}.json, start andromedad, then \
         enter the key again with \"andromeda keys add\""
    )]
    CorruptValue {
        name: String,
        reason: InvalidSecretValue,
    },
    #[error("only an operator or the host app may change secrets, not the {principal} principal")]
    NotPermitted { principal: &'static str },
    #[error("secrets on this platform are managed by the host app and cannot be changed here")]
    HostManaged,
}

impl SecretError {
    pub(crate) fn io(action: &'static str, path: &Path, source: std::io::Error) -> Self {
        Self::Io {
            action,
            path: path.to_path_buf(),
            source,
        }
    }
}
