//! Proxy credentials (T06 §4.9.3): one user name and password per spawn,
//! kept only in `andromedad`'s memory, handed to the process through
//! `HTTP(S)_PROXY`, and void once the process ends. Within one UID they are
//! not secret (`/proc/<pid>/environ`); they tell executions apart so each
//! gets its own allowlist and accounting.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use uuid::Uuid;

use crate::envbuild::ProxyUrl;
use crate::proto::SpawnId;

/// Most concurrent tunnels one credential may hold.
pub const MAX_TUNNELS: u32 = 64;
/// Most concurrent tunnels of all executions (`exec-*`) together, so a
/// few executions cannot exhaust `andromedad`'s descriptors (#158 review).
/// LISA's and the services' credentials are not counted or held to it:
/// executions must not starve them (#158 re-review).
pub const MAX_TUNNELS_TOTAL: u32 = 256;

/// Whose credential it is; the user name's prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialKind {
    /// `exec-<spawn_id>`: one execution.
    Exec,
    /// `svc-<spawn_id>`: a tool service.
    Service,
    /// `harness-<spawn_id>`: LISA.
    Harness,
    /// `apt-<spawn_id>`: one run of the root apt channel (T06 §4.4.3).
    Apt,
}

impl CredentialKind {
    const fn prefix(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Service => "svc",
            Self::Harness => "harness",
            Self::Apt => "apt",
        }
    }
}

/// What a credential may reach (T06 §4.9.3, "放行依据").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressGrant {
    /// `allowlist`: the hosts of the envelope's `Network` grants when the
    /// execution started (T02 §4.11), as T02 wrote them.
    Hosts(Vec<String>),
    /// `full`: any host; `deny_host` and the forbidden address ranges
    /// still apply.
    Any,
    /// Decided at every request from the current generation and envelopes
    /// (`harness-*`, `svc-*`, and operator `allowlist` executions).
    Live,
    /// The apt channel's grant: T02's `os_packages` entry (hosts, matched
    /// by the policy like [`Self::Hosts`], and ports, checked by the proxy
    /// itself before the policy is asked).
    HostsOnPorts { hosts: Vec<String>, ports: Vec<u16> },
}

impl EgressGrant {
    /// Whether `port` may be reached at all: only `HostsOnPorts` limits
    /// ports here; the others leave ports to the policy.
    #[must_use]
    pub fn port_allowed(&self, port: u16) -> bool {
        match self {
            Self::HostsOnPorts { ports, .. } => ports.contains(&port),
            Self::Hosts(_) | Self::Any | Self::Live => true,
        }
    }

    /// Whether `host` (as the proxy canonicalized it) may be reached:
    /// `HostsOnPorts` names its hosts exactly, ASCII case aside, and the
    /// proxy checks that itself, not only `andromedad`'s policy (#187
    /// review). The other grants leave hosts to the policy.
    #[must_use]
    pub fn host_allowed(&self, host: &str) -> bool {
        match self {
            Self::HostsOnPorts { hosts, .. } => hosts.iter().any(|h| h.eq_ignore_ascii_case(host)),
            Self::Hosts(_) | Self::Any | Self::Live => true,
        }
    }
}

/// Counters written to `exec.finished.egress`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressStats {
    pub connections: u64,
    pub bytes: u64,
    pub denied: u64,
}

/// Who an authenticated request belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    pub user: String,
    pub kind: CredentialKind,
    pub spawn_id: SpawnId,
    pub grant: EgressGrant,
}

struct Entry {
    password: String,
    holder: Holder,
    active: u32,
    stats: EgressStats,
    /// Bytes this credential may still carry (`Budget.egress_bytes`);
    /// `None` is unlimited.
    byte_limit: Option<u64>,
    /// Dropped with the entry: every open tunnel of the credential ends.
    alive: watch::Sender<()>,
}

/// Every live credential.
#[derive(Default)]
pub struct CredentialTable {
    entries: Mutex<HashMap<String, Entry>>,
    /// Open tunnels of executions, revoked credentials' included until
    /// the tunnel ends.
    exec_tunnels: std::sync::atomic::AtomicU32,
}

impl fmt::Debug for CredentialTable {
    // Never prints a password.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialTable")
            .field("credentials", &self.lock().len())
            .finish()
    }
}

/// 32 bytes, hex. The workspace's CSPRNG is `uuid`'s v4 generator, which
/// fills 122 of a UUID's 128 bits from the OS; three of them (366 random
/// bits) through SHA-256 give the 256 bits §4.9.3 states (#158 review: two
/// UUIDs gave 244).
fn password() -> String {
    let mut hasher = Sha256::new();
    for _ in 0..3 {
        hasher.update(Uuid::new_v4().as_bytes());
    }
    andromeda_core::encoding::hex::encode(&hasher.finalize())
}

/// Equal in time independent of where the inputs first differ.
fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = u8::from(a.len() != b.len());
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// A held tunnel slot; released on drop.
pub struct Lease<'a> {
    table: &'a CredentialTable,
    user: String,
    alive: watch::Receiver<()>,
    exec: bool,
}

impl Lease<'_> {
    /// Count bytes as they are carried, so a tunnel that ends in an error
    /// keeps what it carried (#158 review). `false` when the tunnel must
    /// end: the credential was revoked or its byte limit is used up.
    #[must_use]
    pub fn add_bytes(&self, bytes: u64) -> bool {
        match self.table.lock().get_mut(&self.user) {
            Some(entry) => {
                entry.stats.bytes = entry.stats.bytes.saturating_add(bytes);
                entry
                    .byte_limit
                    .is_none_or(|limit| entry.stats.bytes < limit)
            }
            None => false,
        }
    }

    /// Resolves when the credential is revoked.
    pub async fn revoked(&self) {
        let mut alive = self.alive.clone();
        while alive.changed().await.is_ok() {}
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if let Some(entry) = self.table.lock().get_mut(&self.user) {
            entry.active = entry.active.saturating_sub(1);
        }
        if self.exec {
            self.table
                .exec_tunnels
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

impl CredentialTable {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Issue the credential of `spawn_id` and return the proxy URL the
    /// process gets (`http://<user>:<password>@<listen>`).
    pub fn issue(
        &self,
        kind: CredentialKind,
        spawn_id: SpawnId,
        grant: EgressGrant,
        listen: SocketAddr,
    ) -> ProxyUrl {
        let user = format!("{}-{spawn_id}", kind.prefix());
        let password = password();
        let url = ProxyUrl(format!("http://{user}:{password}@{listen}"));
        self.lock().insert(
            user.clone(),
            Entry {
                password,
                holder: Holder {
                    user,
                    kind,
                    spawn_id,
                    grant,
                },
                active: 0,
                stats: EgressStats::default(),
                byte_limit: None,
                alive: watch::Sender::new(()),
            },
        );
        url
    }

    /// Limit the bytes the credential of `spawn_id` may carry, for the
    /// session's `Budget.egress_bytes` (§4.9.3): once reached, its tunnels
    /// end and new requests get `403` (`egress_budget`).
    pub fn set_byte_limit(&self, kind: CredentialKind, spawn_id: SpawnId, limit: Option<u64>) {
        let user = format!("{}-{spawn_id}", kind.prefix());
        if let Some(entry) = self.lock().get_mut(&user) {
            entry.byte_limit = limit;
        }
    }

    /// Whether the credential of `user` has used up its byte limit.
    #[must_use]
    pub fn over_budget(&self, user: &str) -> bool {
        self.lock().get(user).is_some_and(|entry| {
            entry
                .byte_limit
                .is_some_and(|limit| entry.stats.bytes >= limit)
        })
    }

    /// Void the credential of `spawn_id` and return its counters. Its open
    /// tunnels end too (#158 review: they used to run on after the process
    /// was gone, uncounted); bytes in flight at that moment, at most one
    /// buffer per direction, are not counted.
    pub fn revoke(&self, kind: CredentialKind, spawn_id: SpawnId) -> EgressStats {
        let user = format!("{}-{spawn_id}", kind.prefix());
        self.lock()
            .remove(&user)
            .map(|entry| entry.stats)
            .unwrap_or_default()
    }

    /// The holder of `user`:`password`, if they match a live credential.
    #[must_use]
    pub fn authenticate(&self, user: &str, password: &str) -> Option<Holder> {
        let entries = self.lock();
        let entry = entries.get(user)?;
        same(&entry.password, password).then(|| entry.holder.clone())
    }

    /// Take a tunnel slot, at most [`MAX_TUNNELS`] per credential and
    /// [`MAX_TUNNELS_TOTAL`] in all.
    #[must_use]
    pub fn lease(&self, user: &str) -> Option<Lease<'_>> {
        use std::sync::atomic::Ordering;
        let mut entries = self.lock();
        let entry = entries.get_mut(user)?;
        let exec = entry.holder.kind == CredentialKind::Exec;
        // Counted per open tunnel, not per live credential: a revoked
        // credential's tunnel still holds a descriptor until it ends.
        if entry.active >= MAX_TUNNELS
            || (exec && self.exec_tunnels.load(Ordering::SeqCst) >= MAX_TUNNELS_TOTAL)
        {
            return None;
        }
        if exec {
            self.exec_tunnels.fetch_add(1, Ordering::SeqCst);
        }
        entry.active += 1;
        entry.stats.connections += 1;
        Some(Lease {
            table: self,
            user: user.to_owned(),
            alive: entry.alive.subscribe(),
            exec,
        })
    }

    /// How many credentials are live.
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.lock().len()
    }

    /// The counters of a live credential.
    #[must_use]
    pub fn stats(&self, user: &str) -> Option<EgressStats> {
        self.lock().get(user).map(|entry| entry.stats)
    }

    /// Count a refused request.
    pub fn denied(&self, user: &str) {
        if let Some(entry) = self.lock().get_mut(user) {
            entry.stats.denied += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_authenticate_until_revoked() {
        let table = CredentialTable::default();
        let id = SpawnId::new();
        let listen: SocketAddr = "127.0.0.1:7780".parse().unwrap();
        let ProxyUrl(url) = table.issue(CredentialKind::Exec, id, EgressGrant::Any, listen);
        let rest = url.strip_prefix(&format!("http://exec-{id}:")).unwrap();
        let (password, at) = rest.split_once('@').unwrap();
        assert_eq!((password.len(), at), (64, "127.0.0.1:7780"));
        let user = format!("exec-{id}");
        assert!(table.authenticate(&user, password).is_some());
        let mut wrong = password.to_owned();
        let last = if wrong.ends_with('0') { "1" } else { "0" };
        wrong.replace_range(63.., last);
        assert!(table.authenticate(&user, &wrong).is_none());
        assert!(table.authenticate(&user, "").is_none());
        assert!(table.authenticate(&format!("svc-{id}"), password).is_none());
        let lease = table.lease(&user).unwrap();
        assert!(lease.add_bytes(10));
        table.denied(&user);
        drop(lease);
        assert_eq!(
            table.revoke(CredentialKind::Exec, id),
            EgressStats {
                connections: 1,
                bytes: 10,
                denied: 1
            }
        );
        assert!(table.authenticate(&user, password).is_none());
        assert!(!format!("{table:?}").contains(password));
    }

    #[test]
    fn a_credential_holds_at_most_64_tunnels() {
        let table = CredentialTable::default();
        let id = SpawnId::new();
        table.issue(
            CredentialKind::Harness,
            id,
            EgressGrant::Live,
            "127.0.0.1:7780".parse().unwrap(),
        );
        let user = format!("harness-{id}");
        let leases: Vec<_> = (0..MAX_TUNNELS)
            .map(|_| table.lease(&user).unwrap())
            .collect();
        assert!(table.lease(&user).is_none());
        drop(leases);
        assert!(table.lease(&user).is_some());
    }

    #[test]
    fn all_credentials_together_hold_at_most_256_tunnels() {
        let table = CredentialTable::default();
        let listen = "127.0.0.1:7780".parse().unwrap();
        let mut leases = Vec::new();
        let mut users = Vec::new();
        for _ in 0..(MAX_TUNNELS_TOTAL / MAX_TUNNELS) {
            let id = SpawnId::new();
            table.issue(CredentialKind::Exec, id, EgressGrant::Any, listen);
            users.push(format!("exec-{id}"));
        }
        for user in &users {
            leases.extend((0..MAX_TUNNELS).map(|_| table.lease(user).unwrap()));
        }
        let id = SpawnId::new();
        table.issue(CredentialKind::Exec, id, EgressGrant::Any, listen);
        assert!(table.lease(&format!("exec-{id}")).is_none());
        // LISA's and the services' credentials are not held to it.
        let harness = SpawnId::new();
        table.issue(CredentialKind::Harness, harness, EgressGrant::Live, listen);
        assert!(table.lease(&format!("harness-{harness}")).is_some());
        // A revoked credential's open tunnels still count until they end.
        let first: SpawnId = users[0].strip_prefix("exec-").unwrap().parse().unwrap();
        table.revoke(CredentialKind::Exec, first);
        assert!(table.lease(&format!("exec-{id}")).is_none());
        leases.pop();
        assert!(table.lease(&format!("exec-{id}")).is_some());
    }

    /// Bytes count as they flow and stop the tunnel at the byte limit; a
    /// revoked credential ends its tunnels.
    #[tokio::test]
    async fn byte_limits_and_revocation_end_tunnels() {
        let table = CredentialTable::default();
        let id = SpawnId::new();
        table.issue(
            CredentialKind::Exec,
            id,
            EgressGrant::Any,
            "127.0.0.1:7780".parse().unwrap(),
        );
        let user = format!("exec-{id}");
        table.set_byte_limit(CredentialKind::Exec, id, Some(100));
        let lease = table.lease(&user).unwrap();
        assert!(lease.add_bytes(60));
        assert!(!table.over_budget(&user));
        assert!(!lease.add_bytes(60));
        assert!(table.over_budget(&user));
        let revoked = tokio::time::timeout(std::time::Duration::from_millis(50), lease.revoked());
        assert!(revoked.await.is_err(), "not revoked yet");
        assert_eq!(table.revoke(CredentialKind::Exec, id).bytes, 120);
        tokio::time::timeout(std::time::Duration::from_secs(1), lease.revoked())
            .await
            .unwrap();
        assert!(!lease.add_bytes(1));
    }

    #[test]
    fn passwords_differ() {
        assert_ne!(password(), password());
        assert_eq!(password().len(), 64);
    }
}
