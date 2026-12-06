//! Principal identification from peer credentials (T04 §4.4).
//!
//! The control socket is mode 0666; its security comes entirely from this
//! table and the endpoint table. The row order is security-relevant: the tool
//! and harness accounts are matched before root and the operators group, so a
//! tool account wrongly added to the operators group is still a tool.

use andromeda_core::Principal;

use crate::accounts::ResolvedAccounts;

/// Credentials of the connecting process, taken once per connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
    /// The process's start time at accept ([`crate::origin::start_time`]):
    /// a later check of the PID is of the same process only if it matches.
    pub pid_start: Option<u64>,
}

impl From<tokio::net::unix::UCred> for PeerCred {
    fn from(cred: tokio::net::unix::UCred) -> Self {
        Self {
            uid: cred.uid(),
            gid: cred.gid(),
            pid: cred.pid(),
            pid_start: crate::origin::start_time(cred.pid()),
        }
    }
}

/// Which listener accepted the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerKind {
    Control,
    Viewer,
    Host,
    LegacyTcp,
}

impl ListenerKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Viewer => "viewer",
            Self::Host => "host",
            Self::LegacyTcp => "legacy_tcp",
        }
    }
}

/// Identification failed; the wire code is `principal_unknown` (401).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentifyError {
    #[error("the connection carries no peer credentials")]
    NoCredentials,
    #[error("uid {0} is not one of the configured principals")]
    UnknownUid(u32),
}

/// Map a connection to its principal. Token mode (row 2a, Android) is T04-15.
///
/// # Errors
/// [`IdentifyError`] when the peer is anonymous or not a known principal.
pub fn identify(
    listener: ListenerKind,
    cred: Option<&PeerCred>,
    accounts: &ResolvedAccounts,
) -> Result<Principal, IdentifyError> {
    match listener {
        ListenerKind::Viewer => return Ok(Principal::Viewer),
        ListenerKind::Host => return Ok(Principal::Host),
        ListenerKind::Control | ListenerKind::LegacyTcp => {}
    }
    let cred = cred.ok_or(IdentifyError::NoCredentials)?;
    let uid = cred.uid;
    if uid == accounts.tool {
        Ok(Principal::Tool)
    } else if uid == accounts.harness {
        Ok(Principal::Harness)
    } else if uid == accounts.kernel {
        Ok(Principal::Kernel)
    } else if uid == 0 || accounts.operators.contains(uid) {
        Ok(Principal::Operator)
    } else {
        Err(IdentifyError::UnknownUid(uid))
    }
}
