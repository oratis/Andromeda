//! A deliberately small parser for provider `base_url`s.
//!
//! Only `http` and `https` with a host, an optional port and an optional
//! path are accepted. User info, query strings, fragments, percent escapes,
//! `..` and empty segments are rejected: the upstream's host, port and scheme
//! come only from the registry, and nothing about them may be ambiguous
//! (T05 §4.6.6 “主机固定”).

use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    Http,
    Https,
}

/// Host part of a base URL.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    /// A lowercase DNS name.
    Name(String),
    Ip(IpAddr),
}

impl fmt::Display for Host {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => formatter.write_str(name),
            Self::Ip(IpAddr::V4(v4)) => write!(formatter, "{v4}"),
            Self::Ip(IpAddr::V6(v6)) => write!(formatter, "[{v6}]"),
        }
    }
}

/// A parsed, normalized upstream root.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BaseUrl {
    pub scheme: Scheme,
    pub host: Host,
    pub port: u16,
    /// Empty, or `/seg/seg` without a trailing slash.
    pub path: String,
}

impl BaseUrl {
    /// # Errors
    /// Returns a description of the first problem found.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > 512 {
            return Err("longer than 512 characters".into());
        }
        if !text.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
            return Err("must be printable ASCII without spaces".into());
        }
        let (scheme, rest) = if let Some(rest) = text.strip_prefix("https://") {
            (Scheme::Https, rest)
        } else if let Some(rest) = text.strip_prefix("http://") {
            (Scheme::Http, rest)
        } else {
            return Err("must start with https:// or http://".into());
        };
        if text.contains(['?', '#', '%', '@', '\\']) {
            return Err("must not contain user info, a query, a fragment or escapes".into());
        }
        let (authority, path) = match rest.find('/') {
            Some(index) => rest.split_at(index),
            None => (rest, ""),
        };
        let path = path.strip_suffix('/').unwrap_or(path);
        // RFC 3986 pchar without pct-encoded and "@" (refused above).
        if !path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:".contains(&byte))
        {
            return Err("path may contain only RFC 3986 path characters".into());
        }
        if path
            .split('/')
            .skip(1)
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
        {
            return Err("path must not contain empty, \".\" or \"..\" segments".into());
        }
        let (host, port) = split_authority(authority)?;
        let port = match port {
            Some(port) => port,
            None => match scheme {
                Scheme::Https => 443,
                Scheme::Http => 80,
            },
        };
        Ok(Self {
            scheme,
            host,
            port,
            path: path.to_owned(),
        })
    }

    /// `host` or `host:port` when the port is not the scheme's default, as
    /// used for egress comparison and the upstream `Host` header.
    #[must_use]
    pub fn authority(&self) -> String {
        let default = match self.scheme {
            Scheme::Https => 443,
            Scheme::Http => 80,
        };
        if self.port == default {
            self.host.to_string()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

impl BaseUrl {
    /// `scheme://host[:port]`, without the path.
    #[must_use]
    pub fn origin(&self) -> String {
        let scheme = match self.scheme {
            Scheme::Https => "https",
            Scheme::Http => "http",
        };
        format!("{scheme}://{}", self.authority())
    }
}

impl fmt::Display for BaseUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}{}", self.origin(), self.path)
    }
}

fn split_authority(authority: &str) -> Result<(Host, Option<u16>), String> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (inside, after) = rest
            .split_once(']')
            .ok_or_else(|| "unterminated IPv6 literal".to_string())?;
        let ip: std::net::Ipv6Addr = inside
            .parse()
            .map_err(|_| format!("{inside:?} is not an IPv6 address"))?;
        let port = match after {
            "" => None,
            _ => Some(
                after
                    .strip_prefix(':')
                    .ok_or_else(|| "unexpected text after the IPv6 literal".to_string())?,
            ),
        };
        (Host::Ip(IpAddr::V6(ip)), port)
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        (parse_host(host)?, port)
    };
    let port = port
        .map(|port| {
            Some(port)
                .filter(|text| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
                .and_then(|text| text.parse::<u16>().ok())
                .filter(|number| *number != 0)
                .ok_or_else(|| format!("{port:?} is not a port"))
        })
        .transpose()?;
    Ok((host, port))
}

fn parse_host(host: &str) -> Result<Host, String> {
    if host.is_empty() {
        return Err("missing host".into());
    }
    if host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return host
            .parse()
            .map(|ip| Host::Ip(IpAddr::V4(ip)))
            .map_err(|_| format!("{host:?} is not an IPv4 address"));
    }
    let lower = host.to_ascii_lowercase();
    let trimmed = lower.strip_suffix('.').unwrap_or(&lower);
    // WHATWG "ends in a number": resolvers read 0x7f000001, 0x7f.0.0.1 or
    // 2130706433 as IPv4, so such names would dodge the IP-literal checks.
    let last = trimmed.rsplit('.').next().unwrap_or_default();
    if !last.is_empty()
        && (last.bytes().all(|byte| byte.is_ascii_digit())
            || (last.starts_with("0x") && last[2..].bytes().all(|byte| byte.is_ascii_hexdigit())))
    {
        return Err(format!(
            "{host:?} ends in a number; write an IP address in dotted decimal or use a name"
        ));
    }
    let valid = trimmed.len() <= 253
        && trimmed.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
    if valid {
        Ok(Host::Name(trimmed.to_owned()))
    } else {
        Err(format!("{host:?} is not a valid host name"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_urls_parse_and_normalize() {
        let url = BaseUrl::parse("https://api.openai.com/v1").unwrap();
        assert_eq!(url.scheme, Scheme::Https);
        assert_eq!(url.host, Host::Name("api.openai.com".into()));
        assert_eq!(url.port, 443);
        assert_eq!(url.path, "/v1");
        assert_eq!(url.to_string(), "https://api.openai.com/v1");

        let url = BaseUrl::parse("https://API.Anthropic.com/").unwrap();
        assert_eq!(url.to_string(), "https://api.anthropic.com");
        assert_eq!(url.authority(), "api.anthropic.com");

        let url = BaseUrl::parse("http://127.0.0.1:11434/v1").unwrap();
        assert_eq!(url.host, Host::Ip("127.0.0.1".parse().unwrap()));
        assert_eq!(url.authority(), "127.0.0.1:11434");

        let url = BaseUrl::parse("http://[::1]:8080/api/v1").unwrap();
        assert_eq!(url.authority(), "[::1]:8080");
        assert_eq!(url.path, "/api/v1");
    }

    #[test]
    fn ambiguous_urls_are_rejected() {
        for bad in [
            "ftp://example.com",
            "example.com",
            "https://user:pass@example.com",
            "https://example.com/v1?key=x",
            "https://example.com/v1#frag",
            "https://example.com/%2e%2e/v1",
            "https://example.com/a/../v1",
            "https://example.com//v1",
            "https://example.com/./v1",
            "https://exa mple.com",
            "https://example.com:0",
            "https://example.com:99999",
            "https://example.com:+443",
            "https://-bad.example.com",
            "https://ex_ample.com",
            "https://[::1",
            "https://[::1]x",
            "https://",
            "https://example.com\\v1",
            "https://999.1.1.1",
            "https://0x7f000001/v1",
            "https://0x7f.0.0.1/v1",
            "https://0xa9fea9fe/v1",
            "https://2130706433/v1",
            "https://127.1/v1",
            "https://api.example.123/v1",
            "https://api.example.0x1/v1",
            "https://example.com/v1/\"q\"",
            "https://example.com/v1/{x}",
            "https://example.com/v1|x",
        ] {
            assert!(BaseUrl::parse(bad).is_err(), "{bad}");
        }
    }
}
