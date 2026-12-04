//! Gateway tokens (T05 §4.6.2).
//!
//! LISA authenticates to the gateway with a token in the place its SDKs put
//! an API key. Tokens are `agw_` + 64 lowercase hex characters (32 bytes of
//! CSPRNG output). Only their sha256 is stored, in
//! `kernel/secrets/gateway_tokens.json` (0600, atomic writes), so a restart of
//! `andromedad` keeps a running LISA's token valid while the plaintext exists
//! only in the issuer's hands and the LISA process environment.
//!
//! The token is rotated whenever LISA is (re)started; a heartbeat run gets a
//! token of its own with a time limit and a budget, revoked when it exits;
//! emergency stop revokes all of them.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use andromeda_core::Budget;
use andromeda_core::encoding::hex;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::secrets::{SecretError, atomic_write};

/// File name inside the secret store directory.
pub const TOKENS_FILE: &str = "gateway_tokens.json";
const TOKENS_SCHEMA: u32 = 1;
/// Every token starts with this, so canary tests and log scans can find one.
pub const TOKEN_PREFIX: &str = "agw_";
/// `agw_` + 64 hex characters.
pub const TOKEN_LEN: usize = 68;

/// Who a token was issued to (T05 §4.6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenLabel {
    /// The supervised `lisa serve --web` process.
    Lisa,
    /// One scheduled `lisa heartbeat run` / prompt run.
    Heartbeat,
}

impl TokenLabel {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lisa => "lisa",
            Self::Heartbeat => "heartbeat",
        }
    }
}

/// A freshly issued token. The only place its plaintext exists in the kernel.
///
/// No `Serialize`, no `Display`; `Debug` is redacted; the text is cleared on
/// drop.
pub struct IssuedToken {
    id: Uuid,
    label: TokenLabel,
    value: Zeroizing<String>,
    expires_at: Option<DateTime<Utc>>,
}

impl IssuedToken {
    #[must_use]
    pub fn id(&self) -> Uuid {
        self.id
    }

    #[must_use]
    pub fn label(&self) -> TokenLabel {
        self.label
    }

    #[must_use]
    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        self.expires_at
    }

    /// The plaintext, for the spawn request that starts LISA
    /// ([`crate::registry::LisaModelEnv::resolve`]). Never log it.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for IssuedToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IssuedToken")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("value", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// A verified caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenMatch {
    pub id: Uuid,
    pub label: TokenLabel,
    /// The token's own budget (a heartbeat run's `[budget]`), if any.
    pub budget: Option<Budget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenRecord {
    id: Uuid,
    /// sha256 of the token text, lowercase hex.
    sha256: String,
    label: TokenLabel,
    issued_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    /// The token's budget. Persisted so a heartbeat run keeps its limit
    /// across an `andromedad` restart; usage against it is in memory only.
    #[serde(default)]
    budget: Option<Budget>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokensFile {
    schema: u32,
    tokens: Vec<TokenRecord>,
}

/// Outcome of [`TokenStore::open`] worth logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokensLoad {
    /// No file yet (first start).
    Absent,
    Loaded {
        tokens: usize,
        expired_dropped: usize,
    },
    /// The file could not be parsed; treated as empty (T05 §4.12). LISA's
    /// requests fail with 401 until it restarts and gets a new token.
    Corrupt,
}

/// The issued tokens' hashes.
#[derive(Debug)]
pub struct TokenStore {
    dir: PathBuf,
    records: Mutex<Vec<TokenRecord>>,
}

impl TokenStore {
    /// Loads `dir/gateway_tokens.json`. `dir` is the secret store directory,
    /// which [`crate::secrets::FileBackend::open`] has already checked.
    ///
    /// # Errors
    /// Returns [`SecretError::Io`] when the file exists but cannot be read.
    pub fn open(dir: &Path, now: DateTime<Utc>) -> Result<(Self, TokensLoad), SecretError> {
        let path = dir.join(TOKENS_FILE);
        let (records, load) = match std::fs::read(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                (Vec::new(), TokensLoad::Absent)
            }
            Err(error) => return Err(SecretError::io("read", &path, error)),
            Ok(bytes) => match serde_json::from_slice::<TokensFile>(&bytes) {
                Ok(file) if file.schema == TOKENS_SCHEMA && file.tokens.iter().all(valid_hash) => {
                    let total = file.tokens.len();
                    let live: Vec<_> = file
                        .tokens
                        .into_iter()
                        .filter(|record| !expired(record, now))
                        .collect();
                    let load = TokensLoad::Loaded {
                        tokens: live.len(),
                        expired_dropped: total - live.len(),
                    };
                    (live, load)
                }
                _ => (Vec::new(), TokensLoad::Corrupt),
            },
        };
        let store = Self {
            dir: dir.to_path_buf(),
            records: Mutex::new(records),
        };
        if !matches!(load, TokensLoad::Absent) {
            // Rewrite so dropped and corrupt entries do not linger on disk.
            store.persist(&store.lock())?;
        }
        Ok((store, load))
    }

    /// Issues a new token. `ttl = None` lasts until revoked.
    ///
    /// # Errors
    /// Returns [`SecretError::Io`] when the hash cannot be persisted; no token
    /// is issued in that case.
    pub fn issue(
        &self,
        label: TokenLabel,
        ttl: Option<Duration>,
        budget: Option<Budget>,
        now: DateTime<Utc>,
    ) -> Result<IssuedToken, SecretError> {
        let value = generate();
        let expires_at =
            ttl.map(|ttl| now + chrono::Duration::from_std(ttl).unwrap_or(chrono::Duration::MAX));
        let record = TokenRecord {
            id: Uuid::new_v4(),
            sha256: digest(value.as_bytes()),
            label,
            issued_at: now,
            expires_at,
            budget,
        };
        let id = record.id;
        let mut records = self.lock();
        records.retain(|record| !expired(record, now));
        records.push(record);
        if let Err(error) = self.persist(&records) {
            records.pop();
            return Err(error);
        }
        Ok(IssuedToken {
            id,
            label,
            value,
            expires_at,
        })
    }

    /// Revokes every token with `label` (before LISA is restarted).
    ///
    /// # Errors
    /// Returns [`SecretError::Io`] when the change cannot be persisted; the
    /// tokens are revoked in memory regardless.
    pub fn revoke_label(&self, label: TokenLabel) -> Result<(), SecretError> {
        let mut records = self.lock();
        records.retain(|record| record.label != label);
        self.persist(&records)
    }

    /// Revokes one token (a heartbeat run has exited).
    ///
    /// # Errors
    /// As [`TokenStore::revoke_label`].
    pub fn revoke(&self, id: Uuid) -> Result<(), SecretError> {
        let mut records = self.lock();
        records.retain(|record| record.id != id);
        self.persist(&records)
    }

    /// Revokes every token (emergency stop).
    ///
    /// # Errors
    /// As [`TokenStore::revoke_label`].
    pub fn revoke_all(&self) -> Result<(), SecretError> {
        let mut records = self.lock();
        records.clear();
        self.persist(&records)
    }

    /// Checks a presented token.
    ///
    /// Anything that is not 68 bytes starting with `agw_` is refused before
    /// hashing (the length is public). The digest is compared against every
    /// live record in constant time.
    #[must_use]
    pub fn verify(&self, candidate: &[u8], now: DateTime<Utc>) -> Option<TokenMatch> {
        if candidate.len() != TOKEN_LEN || !candidate.starts_with(TOKEN_PREFIX.as_bytes()) {
            return None;
        }
        let presented = Sha256::digest(candidate);
        let records = self.lock();
        let mut found = None;
        for record in records.iter() {
            let Ok(stored) = hex::decode(&record.sha256) else {
                continue;
            };
            let equal: bool = stored.as_slice().ct_eq(presented.as_slice()).into();
            if equal && !expired(record, now) {
                found = Some(TokenMatch {
                    id: record.id,
                    label: record.label,
                    budget: record.budget.clone(),
                });
            }
        }
        found
    }

    /// Number of live tokens (for `doctor`).
    #[must_use]
    pub fn live(&self, now: DateTime<Utc>) -> usize {
        self.lock()
            .iter()
            .filter(|record| !expired(record, now))
            .count()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<TokenRecord>> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn persist(&self, records: &[TokenRecord]) -> Result<(), SecretError> {
        let file = TokensFile {
            schema: TOKENS_SCHEMA,
            tokens: records.to_vec(),
        };
        let path = self.dir.join(TOKENS_FILE);
        let bytes = serde_json::to_vec(&file).map_err(|error| SecretError::CorruptMeta {
            path: path.clone(),
            reason: error.to_string(),
        })?;
        atomic_write(&self.dir, &path, &bytes)
    }
}

fn expired(record: &TokenRecord, now: DateTime<Utc>) -> bool {
    record.expires_at.is_some_and(|at| at <= now)
}

fn valid_hash(record: &TokenRecord) -> bool {
    record.sha256.len() == 64
        && record
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(&Sha256::digest(bytes))
}

/// `agw_` + 32 bytes of CSPRNG output from `uuid`'s v4 generator (the same
/// source as `andromeda-daemon`'s token file, which avoids a third
/// `getrandom` major version in the lockfile).
fn generate() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(32));
    while bytes.len() < 32 {
        bytes.extend_from_slice(Uuid::new_v4().as_bytes());
    }
    bytes.truncate(32);
    let mut text = Zeroizing::new(String::with_capacity(TOKEN_LEN));
    text.push_str(TOKEN_PREFIX);
    text.push_str(&hex::encode(&bytes));
    text
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use tempfile::TempDir;

    use super::*;
    use crate::secrets::FileBackend;

    fn now() -> DateTime<Utc> {
        "2026-12-03T15:00:00Z".parse().unwrap()
    }

    fn store() -> (TempDir, PathBuf, TokenStore) {
        let temp = TempDir::new().unwrap();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = temp.path().join("secrets");
        FileBackend::open(&dir).unwrap();
        let (store, load) = TokenStore::open(&dir, now()).unwrap();
        assert_eq!(load, TokensLoad::Absent);
        (temp, dir, store)
    }

    #[test]
    fn tokens_have_the_documented_format_and_are_unique() {
        let (_temp, _dir, store) = store();
        let first = store.issue(TokenLabel::Lisa, None, None, now()).unwrap();
        let second = store.issue(TokenLabel::Lisa, None, None, now()).unwrap();
        for token in [&first, &second] {
            assert_eq!(token.value().len(), TOKEN_LEN);
            assert!(token.value().starts_with("agw_"));
            assert!(
                token.value()[4..]
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            );
        }
        assert_ne!(first.value(), second.value());
    }

    #[test]
    fn only_hashes_reach_the_disk_and_restarts_keep_tokens_valid() {
        let (_temp, dir, store) = store();
        let token = store.issue(TokenLabel::Lisa, None, None, now()).unwrap();
        let path = dir.join(TOKENS_FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(token.value()), "{text}");
        assert!(!text.contains(&token.value()[4..]), "{text}");
        assert!(text.contains(&digest(token.value().as_bytes())));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        FileBackend::open(&dir).expect("the token file passes the store's permission check");

        let (reopened, load) = TokenStore::open(&dir, now()).unwrap();
        assert_eq!(
            load,
            TokensLoad::Loaded {
                tokens: 1,
                expired_dropped: 0
            }
        );
        let matched = reopened.verify(token.value().as_bytes(), now()).unwrap();
        assert_eq!(matched.id, token.id());
        assert_eq!(matched.label, TokenLabel::Lisa);
    }

    #[test]
    fn verification_rejects_everything_else() {
        let (_temp, _dir, store) = store();
        let token = store.issue(TokenLabel::Lisa, None, None, now()).unwrap();
        let value = token.value().as_bytes();
        assert!(store.verify(value, now()).is_some());
        let mut flipped = value.to_vec();
        flipped[TOKEN_LEN - 1] = if flipped[TOKEN_LEN - 1] == b'0' {
            b'1'
        } else {
            b'0'
        };
        for bad in [
            &flipped[..],
            &value[..TOKEN_LEN - 1],
            b"",
            b"sk-ant-something",
            &[value, b"0"].concat()[..],
            &value.to_ascii_uppercase()[..],
        ] {
            assert!(store.verify(bad, now()).is_none(), "{bad:?}");
        }
        let other_prefix = [b"agx_", &value[4..]].concat();
        assert!(store.verify(&other_prefix, now()).is_none());
    }

    #[test]
    fn rotation_and_revocation() {
        let (_temp, dir, store) = store();
        let lisa = store.issue(TokenLabel::Lisa, None, None, now()).unwrap();
        let heartbeat = store
            .issue(
                TokenLabel::Heartbeat,
                Some(Duration::from_secs(1800)),
                Some(Budget {
                    requests: Some(50),
                    ..Budget::default()
                }),
                now(),
            )
            .unwrap();
        let matched = store.verify(heartbeat.value().as_bytes(), now()).unwrap();
        assert_eq!(matched.budget.unwrap().requests, Some(50));

        // Restarting LISA: the old token stops working, a new one works.
        store.revoke_label(TokenLabel::Lisa).unwrap();
        assert!(store.verify(lisa.value().as_bytes(), now()).is_none());
        assert!(store.verify(heartbeat.value().as_bytes(), now()).is_some());
        let lisa2 = store.issue(TokenLabel::Lisa, None, None, now()).unwrap();
        assert!(store.verify(lisa2.value().as_bytes(), now()).is_some());

        store.revoke(heartbeat.id()).unwrap();
        assert!(store.verify(heartbeat.value().as_bytes(), now()).is_none());

        store.revoke_all().unwrap();
        assert!(store.verify(lisa2.value().as_bytes(), now()).is_none());
        let (reopened, _) = TokenStore::open(&dir, now()).unwrap();
        assert_eq!(reopened.live(now()), 0, "revocations are persisted");
    }

    #[test]
    fn expired_tokens_fail_and_are_dropped() {
        let (_temp, dir, store) = store();
        let token = store
            .issue(
                TokenLabel::Heartbeat,
                Some(Duration::from_secs(60)),
                None,
                now(),
            )
            .unwrap();
        let later = now() + chrono::Duration::seconds(60);
        assert!(store.verify(token.value().as_bytes(), now()).is_some());
        assert!(store.verify(token.value().as_bytes(), later).is_none());
        let (_, load) = TokenStore::open(&dir, later).unwrap();
        assert_eq!(
            load,
            TokensLoad::Loaded {
                tokens: 0,
                expired_dropped: 1
            }
        );
    }

    #[test]
    fn a_corrupt_file_is_treated_as_empty() {
        let (_temp, dir, store) = store();
        let token = store.issue(TokenLabel::Lisa, None, None, now()).unwrap();
        let path = dir.join(TOKENS_FILE);
        std::fs::write(&path, b"{\"schema\":1,\"tokens\":[{\"broken\":true}]}").unwrap();
        let (reopened, load) = TokenStore::open(&dir, now()).unwrap();
        assert_eq!(load, TokensLoad::Corrupt);
        assert!(reopened.verify(token.value().as_bytes(), now()).is_none());
        let rewritten: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(rewritten, serde_json::json!({"schema": 1, "tokens": []}));
    }

    #[test]
    fn the_plaintext_never_appears_in_debug_output() {
        let (_temp, _dir, store) = store();
        let token = store.issue(TokenLabel::Lisa, None, None, now()).unwrap();
        let rendered = format!("{token:?} {store:?}");
        assert!(!rendered.contains(token.value()), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
    }
}

/// Compile-time guarantee that [`IssuedToken`] has no serialization or
/// display path (T05 §8).
#[allow(dead_code)]
mod no_output_paths {
    use super::IssuedToken;

    trait AmbiguousIfSerialize<A> {
        fn check() {}
    }
    impl<T: ?Sized> AmbiguousIfSerialize<()> for T {}
    struct IsSerialize;
    impl<T: ?Sized + serde::Serialize> AmbiguousIfSerialize<IsSerialize> for T {}

    trait AmbiguousIfDisplay<A> {
        fn check() {}
    }
    impl<T: ?Sized> AmbiguousIfDisplay<()> for T {}
    struct IsDisplay;
    impl<T: ?Sized + std::fmt::Display> AmbiguousIfDisplay<IsDisplay> for T {}

    const _: fn() = || {
        <IssuedToken as AmbiguousIfSerialize<_>>::check();
        <IssuedToken as AmbiguousIfDisplay<_>>::check();
    };
}
