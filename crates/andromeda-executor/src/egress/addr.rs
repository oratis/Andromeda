//! Addresses the egress proxy never connects to (T06 §4.9.3): whatever a
//! host name resolves to, these are refused unless the grant itself names
//! that IP literal.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn forbidden_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local() // includes 169.254.169.254
        || ip.is_multicast()
        || ip.is_broadcast()
        || a == 0 // 0.0.0.0/8
        || (a == 100 && (64..128).contains(&b)) // shared address space (CGNAT)
}

fn forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return forbidden_v4(v4);
    }
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let segments = ip.segments();
    // IPv4-compatible (deprecated) `::a.b.c.d`.
    if segments[..6].iter().all(|s| *s == 0) {
        let [.., a, b, c, d] = ip.octets();
        return forbidden_v4(Ipv4Addr::new(a, b, c, d));
    }
    let first = segments[0];
    (first & 0xfe00) == 0xfc00 // ULA fc00::/7, includes fd00:ec2::254
        || (first & 0xffc0) == 0xfe80 // link-local fe80::/10
}

/// Loopback, link-local (and so the cloud metadata addresses), RFC 1918,
/// shared address space, ULA, multicast, broadcast and `0.0.0.0/8`;
/// IPv4-mapped and IPv4-compatible IPv6 addresses are judged by the
/// embedded IPv4 address.
#[must_use]
pub fn is_forbidden(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => forbidden_v4(v4),
        IpAddr::V6(v6) => forbidden_v6(v6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn private_and_special_ranges_are_forbidden() {
        for text in [
            "127.0.0.1",
            "127.255.0.9",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fd00:ec2::254",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "::10.0.0.1",
        ] {
            assert!(is_forbidden(ip(text)), "{text}");
        }
    }

    #[test]
    fn public_addresses_are_not() {
        for text in [
            "1.1.1.1",
            "93.184.216.34",
            "172.32.0.1",
            "100.128.0.1",
            "192.0.2.1",
            "2606:4700::1111",
            "::ffff:1.1.1.1",
        ] {
            assert!(!is_forbidden(ip(text)), "{text}");
        }
    }
}
