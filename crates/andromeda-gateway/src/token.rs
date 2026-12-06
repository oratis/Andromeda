//! Gateway tokens (T05 §4.6.2).
//!
//! LISA authenticates to the gateway with a token in the place its SDKs put
//! an API key. Tokens are `agw_` + 64 lowercase hex characters (32 bytes from
//! the operating system's CSPRNG via `uuid` v4, i.e. 244 random bits: the
//! version and variant bits are fixed). Only their sha256 is stored, in
//! `kernel/secrets/gateway_tokens.json` (0600, atomic writes), so a restart of
//! `andromedad` keeps a running LISA's token valid while the plaintext exists
//! only in the issuer's hands and the LISA process environment.
//!
//! The token is rotated whenever LISA is (re)started; a heartbeat run gets a
//! token of its own with a time limit and a budget, revoked when it exits;
//! emergency stop revokes all of them. Each token records the uid that may
//! present it; the gateway compares it with the connection's peer uid (G4,
//! T05-7), so a token read out of LISA's environment is useless to `agent`.

use std::fmt;
use std::sync::{Mutex, PoisonError, RwLock};
use std::time::Duration;

use andromeda_core::Budget;
use andromeda_core::encoding::hex;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::secrets::{FileBackend, SecretError, atomic_write};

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
    /// One scheduled `lisa heartbeat run` / prompt run. Always has a TTL.
    Heartbeat,
    /// The gateway's own provider probe (T05 §4.11.3, T05-12). Never
    /// issued as a token: it only labels a probe's metered request.
    Probe,
}

impl TokenLabel {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lisa => "lisa",
            Self::Heartbeat => "heartbeat",
            Self::Probe => "probe",
        }
    }
}

/// A token operation that cannot be carried out.
#[derive(Debug, Error)]
pub enum TokenError {
    #[error("a heartbeat token needs a time limit (T05 §4.6.2)")]
    HeartbeatWithoutTtl,
    #[error("probe is the gateway's own label, never a token's (T05-12)")]
    ProbeIsNotIssued,
    #[error("a token lifetime of {0:?} cannot be represented")]
    TtlOutOfRange(Duration),
    #[error(transparent)]
    Store(#[from] SecretError),
}

/// A freshly issued token. The only place its plaintext exists in the kernel.
///
/// No `Serialize`, no `Display`; `Debug` is redacted; the text is cleared on
/// drop. Copies made by the caller (for example in the spawn request's
/// environment) are not covered by that guarantee.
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

/// A verified token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenMatch {
    pub id: Uuid,
    pub label: TokenLabel,
    /// The uid allowed to present this token; G4 compares it with the peer
    /// uid of the connection. `None` only on platforms without peer uids.
    pub uid: Option<u32>,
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
    /// The uid that may present the token (the `harness` account).
    #[serde(default)]
    uid: Option<u32>,
    issued_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    /// The token's budget. Persisted so a heartbeat run keeps its limit
    /// across an `andromedad` restart; usage against it is in memory only.
    #[serde(default)]
    budget: Option<Budget>,
}

/// A record with its digest decoded once.
#[derive(Debug, Clone)]
struct Live {
    record: TokenRecord,
    digest: [u8; 32],
}

impl Live {
    fn new(record: TokenRecord) -> Option<Self> {
        let bytes = hex::decode(&record.sha256).ok()?;
        let digest = <[u8; 32]>::try_from(bytes.as_slice()).ok()?;
        Some(Self { record, digest })
    }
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
///
/// Readers ([`TokenStore::verify`], on every gateway request) take a read
/// lock that writers hold only to swap the list in memory, after the new
/// list is on disk; writers serialize on a separate mutex.
#[derive(Debug)]
pub struct TokenStore {
    dir: std::path::PathBuf,
    live: RwLock<Vec<Live>>,
    writer: Mutex<()>,
}

impl TokenStore {
    /// Loads `gateway_tokens.json` from the secret store. Taking the opened
    /// [`FileBackend`] guarantees its directory checks (0700/0600, no links,
    /// no special files) have run.
    ///
    /// # Errors
    /// Returns [`SecretError::Io`] when the file exists but cannot be read
    /// or rewritten.
    pub fn open(
        backend: &FileBackend,
        now: DateTime<Utc>,
    ) -> Result<(Self, TokensLoad), SecretError> {
        let dir = backend.root().to_path_buf();
        let path = dir.join(TOKENS_FILE);
        let (live, load) = match std::fs::read(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                (Vec::new(), TokensLoad::Absent)
            }
            Err(error) => return Err(SecretError::io("read", &path, error)),
            Ok(bytes) => match serde_json::from_slice::<TokensFile>(&bytes) {
                Ok(file) if file.schema == TOKENS_SCHEMA => {
                    let total = file.tokens.len();
                    let decoded: Option<Vec<Live>> =
                        file.tokens.into_iter().map(Live::new).collect();
                    match decoded {
                        Some(all) => {
                            let live: Vec<_> = all
                                .into_iter()
                                .filter(|entry| !expired(&entry.record, now))
                                .collect();
                            let load = TokensLoad::Loaded {
                                tokens: live.len(),
                                expired_dropped: total - live.len(),
                            };
                            (live, load)
                        }
                        None => (Vec::new(), TokensLoad::Corrupt),
                    }
                }
                _ => (Vec::new(), TokensLoad::Corrupt),
            },
        };
        let store = Self {
            dir,
            live: RwLock::new(Vec::new()),
            writer: Mutex::new(()),
        };
        if !matches!(load, TokensLoad::Absent) {
            // Rewrite so dropped and corrupt entries do not linger on disk.
            store.persist(&live)?;
        }
        *store.write() = live;
        Ok((store, load))
    }

    /// Issues a new token that `uid` may present. `ttl = None` lasts until
    /// revoked and is refused for [`TokenLabel::Heartbeat`].
    ///
    /// # Errors
    /// Returns [`TokenError::HeartbeatWithoutTtl`], [`TokenError::ProbeIsNotIssued`], [`TokenError::TtlOutOfRange`]
    /// for a lifetime that overflows the clock, or [`TokenError::Store`] when
    /// the hash cannot be persisted; no token is issued in those cases.
    pub fn issue(
        &self,
        label: TokenLabel,
        uid: Option<u32>,
        ttl: Option<Duration>,
        budget: Option<Budget>,
        now: DateTime<Utc>,
    ) -> Result<IssuedToken, TokenError> {
        if label == TokenLabel::Heartbeat && ttl.is_none() {
            return Err(TokenError::HeartbeatWithoutTtl);
        }
        // Only the gateway's probes carry this label; a token with it could
        // pass for one.
        if label == TokenLabel::Probe {
            return Err(TokenError::ProbeIsNotIssued);
        }
        let expires_at = ttl
            .map(|ttl| {
                chrono::Duration::from_std(ttl)
                    .ok()
                    .and_then(|delta| now.checked_add_signed(delta))
                    .ok_or(TokenError::TtlOutOfRange(ttl))
            })
            .transpose()?;
        let value = generate();
        let digest: [u8; 32] = Sha256::digest(value.as_bytes()).into();
        let record = TokenRecord {
            id: Uuid::new_v4(),
            sha256: hex::encode(&digest),
            label,
            uid,
            issued_at: now,
            expires_at,
            budget,
        };
        let id = record.id;
        let entry = Live { record, digest };
        self.update(|live| {
            live.retain(|existing| !expired(&existing.record, now));
            live.push(entry);
        })?;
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
    /// Returns [`SecretError::Io`] when the change cannot be persisted. The
    /// tokens are revoked in memory regardless, but a restart would bring
    /// them back: the caller retries, and reports the failure if it persists.
    pub fn revoke_label(&self, label: TokenLabel) -> Result<(), SecretError> {
        self.revoke_where(|entry| entry.record.label == label)
    }

    /// Revokes one token (a heartbeat run has exited).
    ///
    /// # Errors
    /// As [`TokenStore::revoke_label`].
    pub fn revoke(&self, id: Uuid) -> Result<(), SecretError> {
        self.revoke_where(|entry| entry.record.id == id)
    }

    /// Revokes every token (emergency stop).
    ///
    /// # Errors
    /// As [`TokenStore::revoke_label`].
    pub fn revoke_all(&self) -> Result<(), SecretError> {
        self.revoke_where(|_| true)
    }

    /// Checks a presented token.
    ///
    /// Anything that is not 68 bytes starting with `agw_` is refused before
    /// hashing (the length is public). The digest is compared against every
    /// live record in constant time, without stopping at a match.
    #[must_use]
    pub fn verify(&self, candidate: &[u8], now: DateTime<Utc>) -> Option<TokenMatch> {
        if candidate.len() != TOKEN_LEN || !candidate.starts_with(TOKEN_PREFIX.as_bytes()) {
            return None;
        }
        let presented = Sha256::digest(candidate);
        let live = self.read();
        let mut found = None;
        for entry in live.iter() {
            let equal: bool = entry.digest.ct_eq(presented.as_slice()).into();
            if equal && !expired(&entry.record, now) {
                found = Some(TokenMatch {
                    id: entry.record.id,
                    label: entry.record.label,
                    uid: entry.record.uid,
                    budget: entry.record.budget.clone(),
                });
            }
        }
        found
    }

    /// Number of live tokens (for `doctor`).
    #[must_use]
    pub fn live(&self, now: DateTime<Utc>) -> usize {
        self.read()
            .iter()
            .filter(|entry| !expired(&entry.record, now))
            .count()
    }

    fn revoke_where(&self, revoked: impl Fn(&Live) -> bool) -> Result<(), SecretError> {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        // Revoke in memory first: a revocation must take effect even when
        // it cannot be persisted.
        self.write().retain(|entry| !revoked(entry));
        let remaining = self.read().clone();
        self.persist(&remaining)
    }

    /// Persists the changed list, then swaps it in. Verification is never
    /// blocked by the fsyncs.
    fn update(&self, change: impl FnOnce(&mut Vec<Live>)) -> Result<(), SecretError> {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = self.read().clone();
        change(&mut next);
        self.persist(&next)?;
        *self.write() = next;
        Ok(())
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Vec<Live>> {
        self.live.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Vec<Live>> {
        self.live.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn persist(&self, live: &[Live]) -> Result<(), SecretError> {
        let file = TokensFile {
            schema: TOKENS_SCHEMA,
            tokens: live.iter().map(|entry| entry.record.clone()).collect(),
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

/// `agw_` + 32 bytes from `uuid`'s v4 generator (the workspace's CSPRNG,
/// which avoids a third `getrandom` major version in the lockfile), hex
/// encoded straight into a zeroizing buffer.
fn generate() -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = Zeroizing::new(Vec::with_capacity(32));
    while bytes.len() < 32 {
        bytes.extend_from_slice(Uuid::new_v4().as_bytes());
    }
    bytes.truncate(32);
    let mut text = Zeroizing::new(String::with_capacity(TOKEN_LEN));
    text.push_str(TOKEN_PREFIX);
    for byte in bytes.iter() {
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    text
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

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;

    use tempfile::TempDir;

    use super::*;

    const LISA_UID: Option<u32> = Some(951);

    fn now() -> DateTime<Utc> {
        "2026-12-03T15:00:00Z".parse().unwrap()
    }

    fn backend() -> (TempDir, PathBuf, FileBackend) {
        let temp = TempDir::new().unwrap();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = temp.path().join("secrets");
        let (backend, _) = FileBackend::open(&dir).unwrap();
        (temp, dir, backend)
    }

    fn store() -> (TempDir, PathBuf, TokenStore) {
        let (temp, dir, backend) = backend();
        let (store, load) = TokenStore::open(&backend, now()).unwrap();
        assert_eq!(load, TokensLoad::Absent);
        (temp, dir, store)
    }

    fn reopen(dir: &std::path::Path, at: DateTime<Utc>) -> (TokenStore, TokensLoad) {
        let (backend, _) = FileBackend::open(dir).unwrap();
        TokenStore::open(&backend, at).unwrap()
    }

    fn lisa(store: &TokenStore) -> IssuedToken {
        store
            .issue(TokenLabel::Lisa, LISA_UID, None, None, now())
            .unwrap()
    }

    #[test]
    fn tokens_have_the_documented_format_and_are_unique() {
        let (_temp, _dir, store) = store();
        let first = lisa(&store);
        let second = lisa(&store);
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
        let token = lisa(&store);
        let path = dir.join(TOKENS_FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(token.value()), "{text}");
        assert!(!text.contains(&token.value()[4..]), "{text}");
        assert!(text.contains(&hex::encode(&Sha256::digest(token.value().as_bytes()))));
        assert!(text.contains("\"uid\":951"), "{text}");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let (reopened, load) = reopen(&dir, now());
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
        assert_eq!(matched.uid, LISA_UID);
    }

    #[test]
    fn verification_rejects_everything_else() {
        let (_temp, _dir, store) = store();
        let token = lisa(&store);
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
        let first = lisa(&store);
        let heartbeat = store
            .issue(
                TokenLabel::Heartbeat,
                LISA_UID,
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

        store.revoke_label(TokenLabel::Lisa).unwrap();
        assert!(store.verify(first.value().as_bytes(), now()).is_none());
        assert!(store.verify(heartbeat.value().as_bytes(), now()).is_some());
        let second = lisa(&store);
        assert!(store.verify(second.value().as_bytes(), now()).is_some());

        store.revoke(heartbeat.id()).unwrap();
        assert!(store.verify(heartbeat.value().as_bytes(), now()).is_none());

        store.revoke_all().unwrap();
        assert!(store.verify(second.value().as_bytes(), now()).is_none());
        let (reopened, _) = reopen(&dir, now());
        assert_eq!(reopened.live(now()), 0, "revocations are persisted");
    }

    #[test]
    fn expired_tokens_fail_and_are_dropped() {
        let (_temp, dir, store) = store();
        let token = store
            .issue(
                TokenLabel::Heartbeat,
                LISA_UID,
                Some(Duration::from_secs(60)),
                None,
                now(),
            )
            .unwrap();
        let later = now() + chrono::Duration::seconds(60);
        assert!(store.verify(token.value().as_bytes(), now()).is_some());
        assert!(store.verify(token.value().as_bytes(), later).is_none());
        let (_, load) = reopen(&dir, later);
        assert_eq!(
            load,
            TokensLoad::Loaded {
                tokens: 0,
                expired_dropped: 1
            }
        );
    }

    /// Review of #109: a huge TTL used to panic the daemon.
    #[test]
    fn unrepresentable_lifetimes_are_errors_not_panics() {
        let (_temp, _dir, store) = store();
        for ttl in [
            Duration::MAX,
            Duration::from_secs(400_000 * 365 * 24 * 3600),
        ] {
            assert!(matches!(
                store.issue(TokenLabel::Lisa, LISA_UID, Some(ttl), None, now()),
                Err(TokenError::TtlOutOfRange(_))
            ));
        }
        assert_eq!(store.live(now()), 0, "nothing was issued");
    }

    #[test]
    fn heartbeat_tokens_must_expire() {
        let (_temp, _dir, store) = store();
        assert!(matches!(
            store.issue(TokenLabel::Heartbeat, LISA_UID, None, None, now()),
            Err(TokenError::HeartbeatWithoutTtl)
        ));
    }

    /// Adversarial (T05-12): no token can carry the probe's label, so no
    /// client can pass its requests off as the gateway's probes.
    #[test]
    fn no_token_is_issued_as_a_probe() {
        let (_temp, _dir, store) = store();
        assert!(matches!(
            store.issue(
                TokenLabel::Probe,
                LISA_UID,
                Some(std::time::Duration::from_secs(60)),
                None,
                now()
            ),
            Err(TokenError::ProbeIsNotIssued)
        ));
        assert_eq!(store.live(now()), 0);
    }

    #[test]
    fn a_corrupt_file_is_treated_as_empty() {
        let (_temp, dir, store) = store();
        let token = lisa(&store);
        let path = dir.join(TOKENS_FILE);
        for corrupt in [
            &b"{\"schema\":1,\"tokens\":[{\"broken\":true}]}"[..],
            b"not json",
            b"{\"schema\":1,\"tokens\":[{\"id\":\"7979a783-3202-4c37-81e0-5504bb5f6049\",\"sha256\":\"zz\",\"label\":\"lisa\",\"issued_at\":\"2026-12-03T15:00:00Z\",\"expires_at\":null}]}",
        ] {
            std::fs::write(&path, corrupt).unwrap();
            let (reopened, load) = reopen(&dir, now());
            assert_eq!(load, TokensLoad::Corrupt);
            assert!(reopened.verify(token.value().as_bytes(), now()).is_none());
            let rewritten: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            assert_eq!(rewritten, serde_json::json!({"schema": 1, "tokens": []}));
        }
    }

    /// Review of #109: the token file is only read through a checked store.
    #[test]
    fn a_linked_or_loose_token_file_never_loads() {
        let (temp, dir, store) = store();
        lisa(&store);
        let path = dir.join(TOKENS_FILE);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            FileBackend::open(&dir),
            Err(SecretError::TooPermissive { .. })
        ));
        std::fs::remove_file(&path).unwrap();
        let elsewhere = temp.path().join("planted.json");
        std::fs::write(&elsewhere, b"{\"schema\":1,\"tokens\":[]}").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        assert!(matches!(
            FileBackend::open(&dir),
            Err(SecretError::UnexpectedEntry { .. })
        ));
    }

    /// Review of #109: a revocation that cannot be persisted still takes
    /// effect in memory.
    #[test]
    fn a_failed_revocation_still_revokes_in_memory() {
        let (_temp, dir, store) = store();
        let token = lisa(&store);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::write(dir.join("probe"), b"").is_ok() {
            std::fs::remove_file(dir.join("probe")).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            return; // running as root
        }
        let result = store.revoke_all();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.is_err());
        assert!(store.verify(token.value().as_bytes(), now()).is_none());
    }

    #[test]
    fn the_plaintext_never_appears_in_debug_output() {
        let (_temp, _dir, store) = store();
        let token = lisa(&store);
        let rendered = format!("{token:?} {store:?}");
        assert!(!rendered.contains(token.value()), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
    }
}
