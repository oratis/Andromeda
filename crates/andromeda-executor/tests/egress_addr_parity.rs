//! The egress proxy's address predicate is T05's (#158 review, blocker 2):
//! the executor keeps its own copy so it does not depend on the gateway,
//! and this test keeps the two in step on every sample. The gateway's
//! module is compiled in from its source (it uses only `std`), so the
//! test adds no dependency either.

use std::net::IpAddr;

use andromeda_executor::egress::addr;

#[path = "../../andromeda-gateway/src/registry/addr.rs"]
#[allow(dead_code)]
mod gateway;

#[test]
fn the_proxy_and_the_gateway_agree_on_every_range() {
    for text in addr::SAMPLES {
        let ip: IpAddr = text.parse().unwrap();
        assert_eq!(
            addr::is_public_unicast(ip),
            gateway::is_public_unicast(ip),
            "{text}"
        );
        assert_eq!(addr::is_metadata(ip), gateway::is_metadata(ip), "{text}");
    }
    assert_eq!(addr::METADATA_ADDRESSES, gateway::METADATA_ADDRESSES);
}

/// The items' source, from the declaration to its closing line at column
/// 0, without the doc comments above it.
fn item<'a>(source: &'a str, start: &str) -> &'a str {
    let at = source
        .find(start)
        .unwrap_or_else(|| panic!("{start} is missing"));
    let rest = &source[at..];
    let end = ["\n}\n", "\n];\n"]
        .iter()
        .filter_map(|close| rest.find(close).map(|i| i + close.len()))
        .min()
        .unwrap_or_else(|| panic!("{start} has no end"));
    &rest[..end]
}

/// The #158 re-review, minor 1: samples catch neither a range the gateway
/// adds nor one changed here without a sample. The predicates' source text
/// must be the same in both files.
#[test]
fn the_predicates_are_the_same_text() {
    const OURS: &str = include_str!("../src/egress/addr.rs");
    const GATEWAY: &str = include_str!("../../andromeda-gateway/src/registry/addr.rs");
    for start in [
        "pub const METADATA_ADDRESSES",
        "pub fn is_metadata(",
        "pub fn is_public_unicast(",
        "fn is_public_v4(",
        "fn is_public_v6(",
    ] {
        assert_eq!(item(OURS, start), item(GATEWAY, start), "{start}");
    }
}
