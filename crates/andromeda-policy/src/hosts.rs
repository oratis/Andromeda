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
