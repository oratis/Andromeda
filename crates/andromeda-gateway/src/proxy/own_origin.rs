//! The gateway's own origin in absolute form (T05 §4.6.1, T11 §9 #13).
//!
//! LISA routes every `fetch` through the egress proxy once `HTTPS_PROXY` is
//! set: its bootstrap installs a global undici `ProxyAgent` that ignores
//! `NO_PROXY` (`src/proxy-bootstrap.ts`; `cli/pair.ts:95-98` says so). Its
//! model calls to the gateway, `http://127.0.0.1:7780/…`, then arrive on
//! this same listener in absolute form (`POST http://127.0.0.1:7780/…`),
//! with the proxy credential in `Proxy-Authorization`. They are the
//! gateway's requests, and are served as such (RFC 9112 §3.2.2: a server
//! accepts the absolute form): the target is reduced to origin form, the
//! proxy credential is dropped, the gateway token decides as for any
//! request, and no forwarding code is reachable (coordinator, 2026-12-13).
//!
//! - **Own origin**: scheme `http` and an authority that is exactly this
//!   listener's, `<bound address>:<port>` or `localhost:<port>`, with the
//!   port written out. No user information.
//! - **Refused** (403, not handed to the proxy): `CONNECT` to any loopback
//!   or unspecified address, `localhost` included, and an absolute-form
//!   request to one that is not this origin (another port, `[::1]` where
//!   the listener is not bound, `https`), so nothing loops back into a
//!   local service through the proxy.
//! - Anything else is unchanged: other absolute forms and `CONNECT` go to
//!   the egress proxy, origin form to the gateway.

use std::net::{IpAddr, SocketAddr};

use hyper::Uri;

/// This listener's own origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnOrigin {
    ip: IpAddr,
    port: u16,
}

/// What the first request line of a connection is.
#[derive(Debug, PartialEq, Eq)]
pub enum Class {
    /// The gateway's own origin in absolute form: this request line, in
    /// origin form, is what the gateway serves.
    Own(Vec<u8>),
    /// A loopback destination that is not this origin: refused here.
    Refused,
    /// Neither: the listener decides as before (hand-off or origin form).
    Other,
}

/// The host of an authority (brackets removed) and its port, when written.
/// `None` for an authority with user information or no host.
fn split(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        match after {
            "" => (host, None),
            _ => (host, Some(after.strip_prefix(':')?)),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    (!host.is_empty()).then_some((host, port))
}

/// Whether `host` names this machine: `localhost` (any case, with or
/// without the root dot), a loopback address (IPv4-mapped included) or an
/// unspecified one.
fn local_host(host: &str) -> bool {
    let bare = host.strip_suffix('.').unwrap_or(host);
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match bare.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_loopback() || ip.is_unspecified(),
        Ok(IpAddr::V6(ip)) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
        Err(_) => false,
    }
}

impl OwnOrigin {
    /// The origin of the listener bound at `local`.
    #[must_use]
    pub fn of(local: SocketAddr) -> Self {
        Self {
            ip: local.ip(),
            port: local.port(),
        }
    }

    /// Whether `authority` is exactly this listener's.
    #[must_use]
    pub fn is_own(&self, authority: &str) -> bool {
        let Some((host, Some(port))) = split(authority) else {
            return false;
        };
        port.parse::<u16>().ok() == Some(self.port)
            && (host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>() == Ok(self.ip))
    }

    /// What an absolute-form target (`scheme`, `authority`) asks for.
    fn absolute(&self, scheme: &str, authority: &str) -> Absolute {
        if scheme.eq_ignore_ascii_case("http") && self.is_own(authority) {
            return Absolute::Own;
        }
        // An authority that cannot be read is refused too: it is not the
        // gateway's, and the proxy is no place to guess.
        match split(authority) {
            Some((host, _)) if !local_host(host) => Absolute::Other,
            _ => Absolute::Refused,
        }
    }

    /// Classifies a connection's first request line (without its CRLF).
    #[must_use]
    pub fn classify(&self, line: &[u8]) -> Class {
        let Ok(text) = std::str::from_utf8(line) else {
            return Class::Other;
        };
        let mut parts = text.splitn(3, ' ');
        let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
            return Class::Other;
        };
        let version = parts.next();
        if method == "CONNECT" {
            return match split(target) {
                Some((host, _)) if !local_host(host) => Class::Other,
                _ => Class::Refused,
            };
        }
        let Some((scheme, rest)) = target.split_once("://") else {
            return Class::Other;
        };
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return Class::Other;
        }
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(end);
        match self.absolute(scheme, authority) {
            Absolute::Own => {
                let path = match path.split_once('#').map_or(path, |(p, _)| p) {
                    "" => "/".to_owned(),
                    p if p.starts_with('?') => format!("/{p}"),
                    p => p.to_owned(),
                };
                let mut origin = format!("{method} {path}");
                if let Some(version) = version {
                    origin.push(' ');
                    origin.push_str(version);
                }
                Class::Own(origin.into_bytes())
            }
            Absolute::Refused => Class::Refused,
            Absolute::Other => Class::Other,
        }
    }

    /// What a later request on a gateway connection (parsed by hyper) asks
    /// for: `None` for origin form, else whether its absolute form is this
    /// origin.
    #[must_use]
    pub fn request(&self, uri: &Uri) -> Option<Absolute> {
        let authority = uri.authority()?;
        let scheme = uri.scheme_str().unwrap_or("");
        Some(self.absolute(scheme, authority.as_str()))
    }
}

/// An absolute-form target, as [`OwnOrigin`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Absolute {
    /// This listener's own origin: the gateway serves it.
    Own,
    /// A loopback destination that is not this origin: refused.
    Refused,
    /// Somewhere else.
    Other,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own() -> OwnOrigin {
        OwnOrigin::of("127.0.0.1:7780".parse().unwrap())
    }

    fn own_line(line: &str) -> Option<String> {
        match own().classify(line.as_bytes()) {
            Class::Own(origin) => Some(String::from_utf8(origin).unwrap()),
            _ => None,
        }
    }

    /// LISA's model call through its proxy agent, and the spellings of the
    /// same origin, become origin form; the version is kept.
    #[test]
    fn the_own_origin_becomes_origin_form() {
        for (line, origin) in [
            (
                "POST http://127.0.0.1:7780/anthropic/v1/messages HTTP/1.1",
                "POST /anthropic/v1/messages HTTP/1.1",
            ),
            (
                "GET HTTP://LOCALHOST:7780/openai/models?x=1 HTTP/1.1",
                "GET /openai/models?x=1 HTTP/1.1",
            ),
            ("GET http://127.0.0.1:7780 HTTP/1.1", "GET / HTTP/1.1"),
            ("GET http://127.0.0.1:7780?q HTTP/1.1", "GET /?q HTTP/1.1"),
            (
                "GET http://127.0.0.1:7780/a#frag HTTP/1.1",
                "GET /a HTTP/1.1",
            ),
        ] {
            assert_eq!(own_line(line).as_deref(), Some(origin), "{line}");
        }
        let v6 = OwnOrigin::of("[::1]:7780".parse().unwrap());
        assert!(matches!(
            v6.classify(b"GET http://[::1]:7780/x HTTP/1.1"),
            Class::Own(_)
        ));
    }

    /// Adversarial: loopback that is not this origin is refused, never
    /// handed to the proxy: `CONNECT` to any local address (this origin
    /// included), another port, an implicit port, `https`, user
    /// information, `[::1]` where the listener is IPv4, mapped and
    /// unspecified addresses, `localhost.`.
    #[test]
    fn other_loopback_destinations_are_refused() {
        for line in [
            "CONNECT 127.0.0.1:7780 HTTP/1.1",
            "CONNECT localhost:443 HTTP/1.1",
            "CONNECT [::1]:22 HTTP/1.1",
            "CONNECT 127.0.0.2:80 HTTP/1.1",
            "GET http://127.0.0.1:7781/ HTTP/1.1",
            "GET http://127.0.0.1/ HTTP/1.1",
            "GET http://localhost:6379/ HTTP/1.1",
            "GET https://127.0.0.1:7780/ HTTP/1.1",
            "GET http://harness-x:pw@127.0.0.1:7780/ HTTP/1.1",
            "GET http://[::1]:7780/ HTTP/1.1",
            "GET http://[::ffff:127.0.0.1]:7780/ HTTP/1.1",
            "GET http://0.0.0.0:7780/ HTTP/1.1",
            "GET http://localhost.:7780/ HTTP/1.1",
            "GET http://:7780/ HTTP/1.1",
        ] {
            assert_eq!(own().classify(line.as_bytes()), Class::Refused, "{line}");
        }
    }

    /// Everything else is left to the listener as before.
    #[test]
    fn other_requests_are_unchanged() {
        for line in [
            "POST /anthropic/v1/messages HTTP/1.1",
            "CONNECT api.anthropic.com:443 HTTP/1.1",
            "GET http://example.com/ HTTP/1.1",
            "GET https://example.com:7780/ HTTP/1.1",
            "GET ftp://127.0.0.1/ HTTP/1.1",
            "GARBAGE",
        ] {
            assert_eq!(own().classify(line.as_bytes()), Class::Other, "{line}");
        }
    }

    /// A later request on a gateway connection, as hyper parses it.
    #[test]
    fn later_requests_are_read_the_same_way() {
        let uri = |text: &str| text.parse::<Uri>().unwrap();
        assert_eq!(own().request(&uri("/anthropic/v1/messages")), None);
        assert_eq!(
            own().request(&uri("http://127.0.0.1:7780/anthropic/v1/messages")),
            Some(Absolute::Own)
        );
        assert_eq!(
            own().request(&uri("http://127.0.0.1:9000/")),
            Some(Absolute::Refused)
        );
        assert_eq!(
            own().request(&uri("http://example.com/")),
            Some(Absolute::Other)
        );
    }
}
