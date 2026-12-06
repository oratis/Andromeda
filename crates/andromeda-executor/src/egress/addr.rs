//! Addresses the egress proxy never connects to (T06 §4.9.3): whatever a
//! host name resolves to, anything that is not a public unicast address is
//! refused unless the grant itself names that IP literal, and the cloud
//! metadata addresses are refused even then.
//!
//! The predicate is T05's `is_public_unicast` and `is_metadata`
//! (`andromeda-gateway/src/registry/addr.rs`), copied so the executor does
//! not depend on the gateway; `tests/egress_addr_parity.rs` compiles the
//! gateway's file in and checks that the two agree on every range either
//! of them names (#158 review).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Cloud instance-metadata endpoints (T05's `METADATA_ADDRESSES`). They
/// hand out instance credentials, so no grant reaches them.
pub const METADATA_ADDRESSES: [&str; 6] = [
    "169.254.169.254", // AWS, Azure, GCP, OpenStack (IPv4)
    "169.254.170.2",   // AWS ECS task metadata
    "169.254.169.123", // AWS time sync (link-local, listed for completeness)
    "100.100.100.200", // Alibaba Cloud
    "fd00:ec2::254",   // AWS IPv6
    "fd20:ce::254",    // Google Cloud IPv6
];

/// Whether `ip` is a cloud metadata address (or its IPv4-mapped form).
#[must_use]
pub fn is_metadata(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    METADATA_ADDRESSES
        .iter()
        .any(|text| text.parse::<IpAddr>().is_ok_and(|listed| listed == ip))
}

/// Whether `ip` is a public unicast address: not loopback, RFC 1918,
/// link-local, ULA, CGNAT, `0/8`, multicast, broadcast, documentation,
/// benchmarking or reserved space, nor an IPv4-in-IPv6 form (mapped,
/// compatible, SIIT, NAT64, 6to4, Teredo) of any of them.
#[must_use]
pub fn is_public_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

/// What the proxy refuses unless a grant names the literal address.
#[must_use]
pub fn is_forbidden(ip: IpAddr) -> bool {
    !is_public_unicast(ip) || is_metadata(ip)
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0                                    // 0.0.0.0/8 "this network"
        || ip.is_loopback()                     // 127/8
        || ip.is_private()                      // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()                   // 169.254/16, incl. cloud metadata
        || (a == 100 && (64..=127).contains(&b)) // 100.64/10 CGNAT
        || (a == 192 && b == 0 && c == 0)       // 192.0.0/24 IETF assignments
        || (a == 192 && b == 0 && c == 2)       // 192.0.2/24 TEST-NET-1
        || (a == 198 && b == 51 && c == 100)    // TEST-NET-2
        || (a == 203 && b == 0 && c == 113)     // TEST-NET-3
        || (a == 198 && (b == 18 || b == 19))   // 198.18/15 benchmarking
        || a >= 224) // multicast 224/4, reserved 240/4, broadcast
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let segments = ip.segments();
    // Forms that embed an IPv4 address: judge by the embedded address.
    let embedded = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        Ipv4Addr::new(a, b, c, d)
    };
    if segments[..6] == [0; 6] {
        // ::/96 IPv4-compatible (deprecated), ::, ::1 — never public.
        return false;
    }
    if segments[..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return is_public_v4(embedded(segments[6], segments[7])); // NAT64
    }
    if segments[..3] == [0x0064, 0xff9b, 0x0001] {
        return false; // 64:ff9b:1::/48 local-use NAT64 (RFC 8215)
    }
    if segments[..6] == [0, 0, 0, 0, 0xffff, 0] {
        return false; // ::ffff:0:0/96 IPv4-translated (SIIT)
    }
    if segments[0] == 0x2002 {
        return is_public_v4(embedded(segments[1], segments[2])); // 6to4
    }
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_unique_local()               // fc00::/7
        || ip.is_unicast_link_local()         // fe80::/10
        || (segments[0] & 0xffc0) == 0xfec0   // fec0::/10 site-local (deprecated)
        || (segments[0] == 0x2001 && segments[1] == 0x0db8) // documentation
        || (segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0) // benchmarking
        || (segments[0] == 0x2001 && segments[1] == 0) // Teredo
        || segments[..4] == [0x0100, 0, 0, 0] // 100::/64 discard-only
        || (segments[0] & 0xfff0) == 0x3ff0) // 3fff::/20 documentation (RFC 9637)
}

/// Addresses the tests (here and the parity test) run through both
/// predicates: one or more inside every range either names, and public
/// neighbours.
pub const SAMPLES: &[&str] = &[
    "0.0.0.0",
    "0.1.2.3",
    "127.0.0.1",
    "127.255.255.254",
    "10.0.0.1",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "169.254.169.254",
    "169.254.0.1",
    "169.254.170.2",
    "100.64.0.1",
    "100.127.255.255",
    "100.100.100.200",
    "192.0.0.8",
    "192.0.2.1",
    "198.51.100.7",
    "203.0.113.9",
    "198.18.0.1",
    "198.19.255.255",
    "224.0.0.1",
    "239.255.255.255",
    "240.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "::10.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:127.0.0.1",
    "::ffff:93.184.216.34",
    "::ffff:0:10.0.0.5",
    "64:ff9b::a00:5",
    "64:ff9b::5db8:d822",
    "64:ff9b:1::1",
    "2002:a00:1::1",
    "2002:5db8:d822::1",
    "fc00::1",
    "fd00:ec2::254",
    "fd20:ce::254",
    "fe80::1",
    "fec0::1",
    "ff02::1",
    "2001:db8::1",
    "2001:2::1",
    "2001::1",
    "100::1",
    "3fff::1",
    "1.1.1.1",
    "8.8.8.8",
    "93.184.216.34",
    "100.63.255.255",
    "100.128.0.1",
    "172.15.255.255",
    "172.32.0.1",
    "192.0.1.1",
    "198.17.255.255",
    "198.20.0.1",
    "223.255.255.254",
    "2001:4860:4860::8888",
    "2606:4700:4700::1111",
    "2a00:1450::1",
    "2003::1",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// The #158 review, blocker 2: NAT64, 6to4 carrying a private address,
    /// SIIT, Teredo, site-local, 240/4, 198.18/15 and 192.0.0/24 were
    /// reachable; so was the metadata address through a literal grant.
    #[test]
    fn every_special_range_is_forbidden() {
        for text in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.0.8",
            "192.0.2.1",
            "198.51.100.7",
            "203.0.113.9",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::10.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:0:10.0.0.5",
            "64:ff9b::a00:5",
            "64:ff9b:1::1",
            "2002:a00:1::1",
            "fc00::1",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "2001:2::1",
            "2001::1",
            "100::1",
            "3fff::1",
        ] {
            assert!(is_forbidden(ip(text)), "{text}");
        }
    }

    #[test]
    fn public_unicast_addresses_pass() {
        for text in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "::ffff:93.184.216.34",
            "64:ff9b::5db8:d822",
            "2002:5db8:d822::1",
            "100.63.255.255",
            "100.128.0.1",
            "172.32.0.1",
            "198.20.0.1",
            "223.255.255.254",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
        ] {
            assert!(!is_forbidden(ip(text)), "{text}");
        }
    }

    #[test]
    fn metadata_addresses_are_forbidden_in_every_form() {
        for text in METADATA_ADDRESSES {
            assert!(is_metadata(ip(text)) && is_forbidden(ip(text)), "{text}");
        }
        assert!(is_metadata(ip("::ffff:169.254.169.254")));
        assert!(is_metadata(ip("::ffff:100.100.100.200")));
        assert!(!is_metadata(ip("100.100.100.201")));
    }

    #[test]
    fn the_samples_parse() {
        for text in SAMPLES {
            let _ = ip(text);
        }
    }
}
