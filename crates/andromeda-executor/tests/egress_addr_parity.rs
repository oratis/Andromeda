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
