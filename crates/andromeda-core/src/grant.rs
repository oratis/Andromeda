//! Network selectors for v2 grants.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::action::check_host;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "match", rename_all = "snake_case", deny_unknown_fields)]
enum WirePattern {
    Exact { host: String },
    Suffix { suffix: String },
}

/// An exact hostname or IP address, or a dot-prefixed DNS suffix.
///
/// Construction and deserialization apply the same validation. Neither
/// construction nor matching performs DNS resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "WirePattern")]
pub struct HostPattern(WirePattern);

#[derive(Debug, Copy, Clone, PartialEq, Eq, Error)]
#[error("invalid network grant hostname or suffix")]
pub struct InvalidHostPattern;

fn normalized_host(host: &str) -> Result<String, InvalidHostPattern> {
    check_host(host).map_err(|_| InvalidHostPattern)?;
    let bare = host.strip_suffix('.').unwrap_or(host);
    Ok(match bare.parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => bare.to_ascii_lowercase(),
    })
}

impl HostPattern {
    /// # Errors
    /// Returns an error for an invalid hostname, IP address, port or path.
    pub fn exact(host: &str) -> Result<Self, InvalidHostPattern> {
        let host = normalized_host(host)?;
        Ok(Self(WirePattern::Exact { host }))
    }

    /// # Errors
    /// A suffix must start with a dot followed by at least two DNS labels.
    /// IP addresses cannot be suffixes.
    pub fn suffix(suffix: &str) -> Result<Self, InvalidHostPattern> {
        let host = normalized_host(suffix.strip_prefix('.').ok_or(InvalidHostPattern)?)?;
        if !host.contains('.') || host.parse::<IpAddr>().is_ok() {
            return Err(InvalidHostPattern);
        }
        Ok(Self(WirePattern::Suffix {
            suffix: format!(".{host}"),
        }))
    }

    /// Match the host and port of one network request without inferring a
    /// default port. A grant without a port covers all requested ports.
    #[must_use]
    pub fn covers(
        &self,
        grant_port: Option<u16>,
        request_host: &str,
        request_port: Option<u16>,
    ) -> bool {
        if grant_port.is_some() && grant_port != request_port {
            return false;
        }
        let Ok(request_host) = normalized_host(request_host) else {
            return false;
        };
        match &self.0 {
            WirePattern::Exact { host } => *host == request_host,
            WirePattern::Suffix { suffix } => request_host.ends_with(suffix),
        }
    }
}

impl TryFrom<WirePattern> for HostPattern {
    type Error = InvalidHostPattern;

    fn try_from(value: WirePattern) -> Result<Self, Self::Error> {
        match value {
            WirePattern::Exact { host } => Self::exact(&host),
            WirePattern::Suffix { suffix } => Self::suffix(&suffix),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exact_hosts_match_by_dns_name_or_ip_value() {
        let hosts = [
            ("API.Example.Org.", "api.example.org", "api.EXAMPLE.org."),
            ("127.0.0.1", "127.0.0.1", "127.0.0.1"),
            ("2001:0DB8:0000::0001", "2001:db8::1", "2001:db8:0:0::1"),
        ];
        for (input, normalized, alternative) in hosts {
            let pattern = HostPattern::exact(input).unwrap();
            let wire = json!({"match":"exact", "host":normalized});
            assert_eq!(serde_json::to_value(&pattern).unwrap(), wire);
            assert_eq!(
                serde_json::from_value::<HostPattern>(wire).unwrap(),
                pattern
            );
            assert!(pattern.covers(None, alternative, None));
            assert!(pattern.covers(None, alternative, Some(443)));
            assert!(pattern.covers(Some(443), alternative, Some(443)));
            assert!(!pattern.covers(Some(443), alternative, None));
            assert!(!pattern.covers(Some(443), alternative, Some(80)));
            assert!(!pattern.covers(None, "nested.api.example.org", None));
        }
    }

    #[test]
    fn suffix_covers_strict_subdomains_only() {
        let pattern: HostPattern =
            serde_json::from_value(json!({"match":"suffix","suffix":".EXAMPLE.org."})).unwrap();
        assert_eq!(
            serde_json::to_value(&pattern).unwrap(),
            json!({"match":"suffix","suffix":".example.org"})
        );
        assert!(pattern.covers(Some(80), "api.Example.org.", Some(80)));
        assert!(pattern.covers(None, "one.two.example.org", None));
        for outside in [
            "example.org",
            "notexample.org",
            "example.org.invalid",
            "127.0.0.1",
        ] {
            assert!(!pattern.covers(None, outside, None));
        }
    }

    #[test]
    fn invalid_hosts_and_unknown_wire_fields_fail_closed() {
        let pattern = HostPattern::suffix(".example.org").unwrap();
        for bad in [
            "api.example.org:443",
            "https://api.example.org",
            "not/valid.example.org",
            "über.example.org",
            "127.1",
            "2130706433",
            "0x7f000001",
            "bad..example.org",
            "-bad.example.org",
            "example.org..",
            "",
        ] {
            assert!(HostPattern::exact(bad).is_err());
            assert!(!pattern.covers(None, bad, None));
            assert!(
                serde_json::from_value::<HostPattern>(json!({"match":"exact","host":bad})).is_err()
            );
        }
        for bad in [
            "example.org",
            ".",
            ".org",
            ".org.",
            ".127.0.0.1",
            ".2001:db8::1",
            "..example.org",
        ] {
            assert!(HostPattern::suffix(bad).is_err());
            assert!(
                serde_json::from_value::<HostPattern>(json!({"match":"suffix","suffix":bad}))
                    .is_err()
            );
        }
        for bad in [
            json!({"match":"any"}),
            json!({"match":"exact","host":"a","port":80}),
            json!({"match":"exact","suffix":".example.org"}),
            json!({"match":"suffix","suffix":".example.org","host":"a"}),
        ] {
            assert!(serde_json::from_value::<HostPattern>(bad).is_err());
        }
    }
}
