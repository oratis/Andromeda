//! Address classes for upstream SSRF protection (T05 §4.6.6).
//!
//! The same predicates are applied twice: to IP literals in `base_url` when
//! the registry is compiled, and to every address the resolver returns before
//! a connection is made (T05-8), which is what defeats DNS rebinding.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Ports of local control surfaces a `local` provider must never point at
/// (LISA Web, the gateway itself, the v0.1 TCP listener, RFB). Same list as
/// T02's built-in `local_control_surfaces`.
pub const LOCAL_CONTROL_PORTS: [u16; 4] = [5757, 7780, 7777, 5900];

/// Whether `ip` may be reached by a `public` provider: a public unicast
/// address. Rejects loopback, RFC 1918, link-local, ULA, CGNAT, `0/8`,
/// multicast, broadcast, documentation and benchmarking ranges, reserved
/// space, and the IPv4-in-IPv6 forms of all of them.
#[must_use]
pub fn is_public_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

/// Cloud instance-metadata endpoints. Never reachable, whatever the
/// provider class: they hand out instance credentials.
pub const METADATA_ADDRESSES: [&str; 6] = [
    "169.254.169.254", // AWS, Azure, GCP, OpenStack (IPv4)
    "169.254.170.2",   // AWS ECS task metadata
    "169.254.169.123", // AWS time sync (link-local, listed for completeness)
    "100.100.100.200", // Alibaba Cloud
    "fd00:ec2::254",   // AWS IPv6
    "fd20:ce::254",    // Google Cloud IPv6
];

/// Whether `ip` is one of [`METADATA_ADDRESSES`] (or its IPv4-mapped form).
#[must_use]
pub fn is_metadata(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    METADATA_ADDRESSES
        .iter()
        .any(|text| text.parse::<IpAddr>().is_ok_and(|listed| listed == ip))
}

/// Whether `ip` may be reached by a `local` provider: loopback, RFC 1918 or
/// ULA, minus the cloud metadata addresses.
#[must_use]
pub fn is_local_allowed(ip: IpAddr) -> bool {
    if is_metadata(ip) {
        return false;
    }
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn every_special_range_is_not_public() {
        for text in [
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
            "100.64.0.1",
            "100.127.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "198.51.100.7",
            "203.0.113.9",
            "198.18.0.1",
            "198.19.255.255",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "2001:2::1",
            "2001:0:4136:e378::1",
            "::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
            "2002:7f00:1::1",
            "64:ff9b:1::a9fe:a9fe",
            "64:ff9b:1::808:808",
            "::ffff:0:a9fe:a9fe",
            "::ffff:0:808:808",
            "100::1",
            "3fff::1",
            "3fff:fff::1",
        ] {
            assert!(!is_public_unicast(ip(text)), "{text} must not be public");
        }
    }

    #[test]
    fn ipv4_mapped_forms_are_judged_by_the_embedded_address() {
        for text in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::ffff:192.0.2.1",
        ] {
            assert!(!is_public_unicast(ip(text)), "{text}");
        }
        assert!(is_public_unicast(ip("::ffff:8.8.8.8")));
    }

    #[test]
    fn ordinary_public_addresses_are_public() {
        for text in [
            "8.8.8.8",
            "1.1.1.1",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "198.17.255.255",
            "223.255.255.255",
            "2606:4700:4700::1111",
            "2a00:1450:4001::200e",
            "64:ff9b::808:808",
            "2002:808:808::1",
        ] {
            assert!(is_public_unicast(ip(text)), "{text} is public");
        }
    }

    #[test]
    fn local_providers_reach_loopback_and_private_space_only() {
        for text in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.10",
            "172.20.0.2",
            "::1",
            "fd00::5",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_local_allowed(ip(text)), "{text}");
        }
        for text in [
            "169.254.169.254",
            "169.254.170.2",
            "fd00:ec2::254",
            "fd20:ce::254",
            "::ffff:169.254.169.254",
            "100.100.100.200",
            "8.8.8.8",
            "0.0.0.0",
            "fe80::1",
            "224.0.0.1",
        ] {
            assert!(!is_local_allowed(ip(text)), "{text}");
        }
    }
}
