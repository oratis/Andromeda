//! Host parsing and suffix comparison for policy rules.

/// Splits a network target of the form `host` or `host:port` and normalizes
/// the host: ASCII-lowercased, one trailing dot stripped, surrounding
/// whitespace trimmed. A suffix after the last `':'` is treated as a port
/// only when it parses as a `u16`; bracketless IPv6 literals are not
/// supported by this textual form.
pub(crate) fn split_host_port(target: &str) -> (String, Option<u16>) {
    let trimmed = target.trim();
    let (host, port) = match trimmed.rsplit_once(':') {
        Some((host, port_text)) => match port_text.parse::<u16>() {
            Ok(port) => (host, Some(port)),
            Err(_) => (trimmed, None),
        },
        None => (trimmed, None),
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    (host.to_ascii_lowercase(), port)
}

/// A v1 `NetworkRequest` target, normalized as v2 normalizes hosts, or
/// `None` when it cannot be (T02-13): it is refused, since it would not
/// compare equal to the deny rule it names (threat model §6.4).
///
/// - `[addr]` or `[addr]:port`: an IPv6 literal, in canonical form
///   (`[0:0:0:0:0:0:0:1]` is `::1`, `[::ffff:169.254.169.254]` is
///   `169.254.169.254`).
/// - `host` or `host:port`: one trailing dot stripped, lowercased, and then
///   a hostname or IP address as T01 accepts one (`HostPattern::exact`):
///   ASCII letters, digits, `-` and `.` only, so no `@`, `%`, whitespace or
///   full-width forms, and no all-digit or `0x` last label, so no `127.1`,
///   `2852039166` or `0xa9fea9fe`. An IPv4 address in canonical form.
/// - Anything else (a port that is not a `u16`, `evil.com:443:1`, an
///   unbracketed IPv6 literal, a second trailing dot, empty): `None`.
pub(crate) fn normalized_target(target: &str) -> Option<(String, Option<u16>)> {
    let trimmed = target.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':')?.parse::<u16>().ok()?),
        };
        let ip: std::net::Ipv6Addr = inner.parse().ok()?;
        return Some((std::net::IpAddr::V6(ip).to_canonical().to_string(), port));
    }
    let (host, port) = split_host_port(trimmed);
    if host.is_empty() || host.contains(':') || host.ends_with('.') {
        return None;
    }
    andromeda_core::HostPattern::exact(&host).ok()?;
    Some((canonical_ip(&host).unwrap_or(host), port))
}

/// A deny or grant entry of a v1 policy set: as [`normalized_target`], and
/// a bare IPv6 address too (`::1`); else the plain textual form.
pub(crate) fn normalized_entry(entry: &str) -> (String, Option<u16>) {
    if let Some(ip) = canonical_ip(entry.trim()) {
        return (ip, None);
    }
    normalized_target(entry).unwrap_or_else(|| split_host_port(entry))
}

fn canonical_ip(host: &str) -> Option<String> {
    host.parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical().to_string())
}

/// Whether the normalized `host` is denied by the normalized entry
/// `denied`, as v2's `deny_host` decides: a name covers its subdomains; an
/// address matches itself, and a listed loopback address (or `localhost`)
/// covers the whole loopback range and the unspecified address, which all
/// reach local listeners.
pub(crate) fn denied_host_matches(host: &str, denied: &str) -> bool {
    use std::net::IpAddr;
    match (host.parse::<IpAddr>(), denied.parse::<IpAddr>()) {
        (Ok(h), Ok(d)) => h == d || (d.is_loopback() && (h.is_loopback() || h.is_unspecified())),
        (Ok(h), Err(_)) => denied == "localhost" && (h.is_loopback() || h.is_unspecified()),
        (Err(_), _) => host_is_or_is_subdomain_of(host, denied),
    }
}

/// Whether `host` equals `ancestor` or is a subdomain of it. Both sides must
/// already be normalized (see [`split_host_port`]). Used for the deny list
/// only: denying `evil.com` also denies `sub.evil.com`.
pub(crate) fn host_is_or_is_subdomain_of(host: &str, ancestor: &str) -> bool {
    if ancestor.is_empty() {
        return false;
    }
    host == ancestor
        || host
            .strip_suffix(ancestor)
            .is_some_and(|prefix| prefix.ends_with('.'))
}
