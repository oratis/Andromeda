//! G4 (T05 §4.6.2): the gateway token, where each family's SDK puts it, the
//! peer uid it is bound to, and the global limit on failed attempts.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use http::HeaderMap;

use super::refusal::Refusal;
use crate::registry::Family;
use crate::token::{TokenMatch, TokenStore};

/// Failed attempts per minute before each further failure is delayed.
const FAILURES_PER_MINUTE: usize = 20;
/// The delay of a failure over the limit.
pub const FAILURE_DELAY: Duration = Duration::from_secs(1);

/// The token a request presents, from every place its family allows. Two
/// places with different values, or a header given twice, is refused: the
/// gateway and the upstream must never disagree on who is calling.
///
/// # Errors
/// 401 `principal_unknown` when no token is presented or the places
/// disagree.
pub fn presented(
    family: Family,
    headers: &HeaderMap,
    query_key: Option<&str>,
) -> Result<String, Refusal> {
    let mut found: Vec<String> = Vec::new();
    let mut header = |name: &str, bearer: bool| -> Result<(), Refusal> {
        let mut values = headers.get_all(name).iter();
        let Some(value) = values.next() else {
            return Ok(());
        };
        if values.next().is_some() {
            return Err(Refusal::unauthorized(format!("{name} is given twice")));
        }
        let value = value
            .to_str()
            .map_err(|_| Refusal::unauthorized(format!("{name} is not ASCII")))?;
        let token = if bearer {
            // A non-Bearer authorization (Basic, …) is not a gateway token.
            match value.split_once(' ') {
                Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => token.trim(),
                _ => return Err(Refusal::unauthorized("authorization must be Bearer")),
            }
        } else {
            value.trim()
        };
        found.push(token.to_owned());
        Ok(())
    };
    match family {
        Family::Anthropic => {
            header("x-api-key", false)?;
            header("authorization", true)?;
        }
        Family::Openai => header("authorization", true)?,
        Family::Gemini => header("x-goog-api-key", false)?,
    }
    if family == Family::Gemini
        && let Some(key) = query_key
    {
        found.push(key.to_owned());
    }
    let Some(first) = found.first() else {
        return Err(Refusal::unauthorized("no gateway token"));
    };
    if found.iter().any(|other| other != first) {
        return Err(Refusal::unauthorized(
            "the request carries two different tokens",
        ));
    }
    Ok(first.clone())
}

/// How the uid of a connection's peer is known.
pub trait PeerUid: Send + Sync {
    /// The uid owning the client end of the TCP connection `remote` →
    /// `local`, or `None` when it cannot be found.
    fn peer_uid(&self, local: SocketAddr, remote: SocketAddr) -> Option<u32>;
}

/// Linux: the client socket's owner from `/proc/net/tcp` or
/// `/proc/net/tcp6`. The client end of a loopback connection is listed with
/// its own address as local and the gateway's as remote, and its `uid`
/// column is the uid that created it.
///
/// T05 §4.6.2 names `sock_diag`; this reads the same kernel table through
/// procfs, which needs no netlink code and no `unsafe`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcNetTcp;

impl PeerUid for ProcNetTcp {
    fn peer_uid(&self, local: SocketAddr, remote: SocketAddr) -> Option<u32> {
        peer_in_tables(|path| std::fs::read_to_string(path).ok(), local, remote)
    }
}

/// The peer's uid from the kernel's tables, read through `read`. An IPv4
/// client of an IPv4-mapped listener (`[::ffff:127.0.0.1]`) has an IPv4
/// socket, listed in `tcp` with plain IPv4 addresses; a client that is
/// itself IPv6 is in `tcp6`.
fn peer_in_tables(
    read: impl Fn(&str) -> Option<String>,
    local: SocketAddr,
    remote: SocketAddr,
) -> Option<u32> {
    let canonical =
        |address: SocketAddr| SocketAddr::new(address.ip().to_canonical(), address.port());
    let (plain_local, plain_remote) = (canonical(local), canonical(remote));
    if plain_local.is_ipv4()
        && plain_remote.is_ipv4()
        && let Some(uid) =
            read("/proc/net/tcp").and_then(|table| uid_in_table(&table, plain_local, plain_remote))
    {
        return Some(uid);
    }
    if local.is_ipv4() && remote.is_ipv4() {
        return None;
    }
    read("/proc/net/tcp6").and_then(|table| uid_in_table(&table, local, remote))
}

/// An address as the kernel prints it in `/proc/net/tcp*`: each 32-bit word
/// of the network-order address as a native-endian integer, then the port.
/// IPv4 addresses are written in IPv4 form when both ends are IPv4, else
/// IPv4-mapped (the `tcp6` table's form).
fn kernel_form(ip: IpAddr, port: u16, v4_table: bool) -> Option<String> {
    let words = |octets: &[u8]| {
        octets.chunks(4).fold(String::new(), |mut out, word| {
            let _ = write!(
                out,
                "{:08X}",
                u32::from_ne_bytes([word[0], word[1], word[2], word[3]])
            );
            out
        })
    };
    let address = match (ip, v4_table) {
        (IpAddr::V4(v4), true) => words(&v4.octets()),
        (IpAddr::V4(v4), false) => words(&v4.to_ipv6_mapped().octets()),
        (IpAddr::V6(v6), false) => words(&v6.octets()),
        (IpAddr::V6(_), true) => return None,
    };
    Some(format!("{address}:{port:04X}"))
}

/// The `uid` of the row whose local address is `remote` and whose remote
/// address is `local`.
fn uid_in_table(table: &str, local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    let v4 = local.is_ipv4() && remote.is_ipv4();
    let client = kernel_form(remote.ip(), remote.port(), v4)?;
    let server = kernel_form(local.ip(), local.port(), v4)?;
    let mut matches = table.lines().skip(1).filter_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.get(1)?.eq_ignore_ascii_case(&client)
            && fields.get(2)?.eq_ignore_ascii_case(&server))
        .then(|| fields.get(7)?.parse::<u32>().ok())
        .flatten()
    });
    let uid = matches.next()?;
    // Two live rows for one 4-tuple cannot happen; if they disagree, trust
    // neither.
    matches.all(|other| other == uid).then_some(uid)
}

/// What the gateway knows about the connection's peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peer {
    /// This platform has no peer uids (the posture report says so, T05
    /// §4.6.2): tokens are not bound.
    Unchecked,
    /// Looked up once when the connection was accepted; `None` when the
    /// lookup failed, which refuses every request on it.
    Uid(Option<u32>),
}

/// The one message for every token failure: an unknown, expired or
/// misbound token look the same, so a stolen token's validity is not
/// revealed (#180 review).
const NOT_ACCEPTED: &str = "the gateway token was not accepted";

/// Verifies `token` and its binding to the connection's peer uid (G4).
///
/// # Errors
/// 401 `principal_unknown` for an unknown or expired token, a peer uid that
/// differs from the token's, a token bound to no uid where peers are
/// checked, or a peer uid that could not be found.
pub fn authenticate(
    store: &TokenStore,
    token: &str,
    peer: Peer,
    now: DateTime<Utc>,
) -> Result<TokenMatch, Refusal> {
    let Some(found) = store.verify(token.as_bytes(), now) else {
        return Err(Refusal::unauthorized(NOT_ACCEPTED));
    };
    match (peer, found.uid) {
        (Peer::Unchecked, _) => Ok(found),
        (Peer::Uid(Some(uid)), Some(bound)) if uid == bound => Ok(found),
        // Another account, an unknown peer, or a token bound to nobody
        // (usable from any account where peers are checked).
        (Peer::Uid(_), _) => Err(Refusal::unauthorized(NOT_ACCEPTED)),
    }
}

/// Failed authentications across all ports: past 20 a minute, each further
/// failure is answered only after [`FAILURE_DELAY`] (T05 §4.6.2).
#[derive(Debug, Default)]
pub struct FailureLimiter(Mutex<VecDeque<Instant>>);

impl FailureLimiter {
    /// Records a failure at `now`; returns how long to wait before
    /// answering it.
    pub fn failed(&self, now: Instant) -> Duration {
        let mut window = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        while window
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= Duration::from_secs(60))
        {
            window.pop_front();
        }
        let over = window.len() >= FAILURES_PER_MINUTE;
        // Bounded: entries older than a minute are gone, and at most one per
        // failure is kept beyond the limit.
        if window.len() < FAILURES_PER_MINUTE * 8 {
            window.push_back(now);
        }
        if over { FAILURE_DELAY } else { Duration::ZERO }
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    const TOKEN: &str = "agw_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn each_family_reads_its_own_places() {
        let bearer = format!("Bearer {TOKEN}");
        assert_eq!(
            presented(Family::Anthropic, &headers(&[("x-api-key", TOKEN)]), None).unwrap(),
            TOKEN
        );
        assert_eq!(
            presented(
                Family::Anthropic,
                &headers(&[("authorization", &bearer)]),
                None
            )
            .unwrap(),
            TOKEN
        );
        assert_eq!(
            presented(
                Family::Openai,
                &headers(&[("authorization", &bearer)]),
                None
            )
            .unwrap(),
            TOKEN
        );
        assert_eq!(
            presented(Family::Gemini, &headers(&[("x-goog-api-key", TOKEN)]), None).unwrap(),
            TOKEN
        );
        assert_eq!(
            presented(Family::Gemini, &HeaderMap::new(), Some(TOKEN)).unwrap(),
            TOKEN
        );
        // A place another family uses is not read: OpenAI has no x-api-key.
        let refused = presented(Family::Openai, &headers(&[("x-api-key", TOKEN)]), None);
        assert_eq!(refused.unwrap_err().status, 401);
    }

    /// Adversarial: two places with different values, a header twice, or a
    /// non-Bearer authorization are refused.
    #[test]
    fn ambiguous_tokens_are_refused() {
        let other = format!("Bearer {}", TOKEN.replace('0', "1"));
        for (family, map, key) in [
            (
                Family::Anthropic,
                headers(&[("x-api-key", TOKEN), ("authorization", &other)]),
                None,
            ),
            (
                Family::Openai,
                headers(&[
                    ("authorization", &format!("Bearer {TOKEN}")),
                    ("authorization", &format!("Bearer {TOKEN}")),
                ]),
                None,
            ),
            (
                Family::Gemini,
                headers(&[("x-goog-api-key", TOKEN)]),
                Some("agw_other"),
            ),
            (
                Family::Openai,
                headers(&[("authorization", &format!("Basic {TOKEN}"))]),
                None,
            ),
            (Family::Anthropic, HeaderMap::new(), None),
        ] {
            let refusal = presented(family, &map, key).unwrap_err();
            assert_eq!((refusal.status, refusal.code), (401, "principal_unknown"));
        }
        // The same value in two places is one token.
        let same = headers(&[
            ("x-api-key", TOKEN),
            ("authorization", &format!("bearer {TOKEN}")),
        ]);
        assert_eq!(presented(Family::Anthropic, &same, None).unwrap(), TOKEN);
    }

    #[test]
    fn the_peer_uid_is_read_from_the_client_row() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:1E64 00000000:0000 0A 00000000:00000000 00:00000000 00000000   991        0 1 1 0000000000000000 100 0 0 10 0\n\
   1: 0100007F:1E64 0100007F:C350 01 00000000:00000000 00:00000000 00000000   991        0 2 1 0000000000000000 20 4 30 10 -1\n\
   2: 0100007F:C350 0100007F:1E64 01 00000000:00000000 00:00000000 00000000  1001        0 3 1 0000000000000000 20 4 30 10 -1\n";
        let local: SocketAddr = "127.0.0.1:7780".parse().unwrap();
        let remote: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        if cfg!(target_endian = "little") {
            assert_eq!(uid_in_table(table, local, remote), Some(1001));
        }
        let other: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        assert_eq!(uid_in_table(table, local, other), None);
    }

    /// #180 review: a `[::1]` listener is looked up in `tcp6`, as is a
    /// client whose own socket is IPv6 with an IPv4-mapped address.
    #[test]
    fn ipv6_and_mapped_peers_are_read_from_tcp6() {
        if !cfg!(target_endian = "little") {
            return;
        }
        let table = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000000000000000000001000000:C350 00000000000000000000000001000000:1E64 01 00000000:00000000 00:00000000 00000000  1002        0 1 1\n\
   1: 0000000000000000FFFF00000100007F:C351 0000000000000000FFFF00000100007F:1E64 01 00000000:00000000 00:00000000 00000000  1003        0 2 1\n";
        let local: SocketAddr = "[::1]:7780".parse().unwrap();
        let remote: SocketAddr = "[::1]:50000".parse().unwrap();
        assert_eq!(uid_in_table(table, local, remote), Some(1002));
        let local: SocketAddr = "[::ffff:127.0.0.1]:7780".parse().unwrap();
        let remote: SocketAddr = "[::ffff:127.0.0.1]:50001".parse().unwrap();
        assert_eq!(uid_in_table(table, local, remote), Some(1003));
    }

    /// #180 re-review: an IPv4 client of an IPv4-mapped listener has an
    /// IPv4 socket, listed in `tcp`; a plain IPv4 pair never reads `tcp6`.
    #[test]
    fn mapped_listeners_find_ipv4_clients_in_tcp() {
        if !cfg!(target_endian = "little") {
            return;
        }
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n\
   0: 0100007F:C352 0100007F:1E64 01 00000000:00000000 00:00000000 00000000  1004        0 3 1\n";
        let read = |path: &str| (path == "/proc/net/tcp").then(|| tcp.to_owned());
        let local: SocketAddr = "[::ffff:127.0.0.1]:7780".parse().unwrap();
        let remote: SocketAddr = "[::ffff:127.0.0.1]:50002".parse().unwrap();
        assert_eq!(peer_in_tables(read, local, remote), Some(1004));
        let none = |path: &str| (path == "/proc/net/tcp6").then(String::new);
        let v4: SocketAddr = "127.0.0.1:7780".parse().unwrap();
        assert_eq!(peer_in_tables(none, v4, v4), None);
    }

    fn store_with(uid: Option<u32>) -> (tempfile::TempDir, TokenStore, String) {
        let dir = tempfile::TempDir::new().unwrap();
        let (backend, _) = crate::FileBackend::open(&dir.path().join("s")).unwrap();
        let (store, _) = TokenStore::open(&backend, Utc::now()).unwrap();
        let token = store
            .issue(crate::TokenLabel::Lisa, uid, None, None, Utc::now())
            .unwrap()
            .value()
            .to_owned();
        (dir, store, token)
    }

    /// Adversarial (#180 review): where peers are checked, a token bound to
    /// no uid is refused (it would work from any account, `agent`
    /// included), as are another account and an unknown peer; every
    /// refusal reads the same.
    #[test]
    fn tokens_are_bound_to_their_account() {
        let (_dir, store, unbound) = store_with(None);
        let refused =
            authenticate(&store, &unbound, Peer::Uid(Some(1001)), Utc::now()).unwrap_err();
        assert_eq!(
            (refused.status, refused.message.as_str()),
            (401, NOT_ACCEPTED)
        );
        assert!(authenticate(&store, &unbound, Peer::Unchecked, Utc::now()).is_ok());
        let (_dir, store, bound) = store_with(Some(1001));
        assert!(authenticate(&store, &bound, Peer::Uid(Some(1001)), Utc::now()).is_ok());
        for peer in [Peer::Uid(Some(1002)), Peer::Uid(None)] {
            let refused = authenticate(&store, &bound, peer, Utc::now()).unwrap_err();
            assert_eq!(refused.message, NOT_ACCEPTED);
        }
        let unknown = authenticate(
            &store,
            &TOKEN.replace('0', "9"),
            Peer::Unchecked,
            Utc::now(),
        );
        assert_eq!(unknown.unwrap_err().message, NOT_ACCEPTED);
    }

    #[test]
    fn failures_past_twenty_a_minute_are_delayed() {
        let limiter = FailureLimiter::default();
        let start = Instant::now();
        for n in 0..FAILURES_PER_MINUTE {
            assert_eq!(
                limiter.failed(start + Duration::from_millis(n as u64)),
                Duration::ZERO
            );
        }
        assert_eq!(
            limiter.failed(start + Duration::from_secs(1)),
            FAILURE_DELAY
        );
        // A minute later the window has emptied.
        assert_eq!(
            limiter.failed(start + Duration::from_secs(62)),
            Duration::ZERO
        );
    }
}
