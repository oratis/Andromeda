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

/// [`split_host_port`] for a v1 `NetworkRequest` target, or `None` when the
/// target cannot be normalized (T02-13): a host that still contains `:`
/// after the port is split off (`evil.com:abc`, `evil.com:443:1`, an
/// unbracketed IPv6 literal), that ends in a dot after one trailing dot is
/// stripped (`evil.com..`), or that is empty. Such a target would not
/// compare equal to the deny rule it names, so it is refused instead.
/// IPv6 literals are written in brackets: `[::1]` or `[::1]:443`.
pub(crate) fn normalized_target(target: &str) -> Option<(String, Option<u16>)> {
    let trimmed = target.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':')?.parse::<u16>().ok()?),
        };
        let ok = !inner.is_empty()
            && inner.contains(':')
            && inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.');
        return ok.then(|| (inner.to_ascii_lowercase(), port));
    }
    let (host, port) = split_host_port(trimmed);
    (!host.is_empty() && !host.contains(':') && !host.ends_with('.')).then_some((host, port))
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
