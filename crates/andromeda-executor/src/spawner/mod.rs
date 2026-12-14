//! The privileged helper `andromeda-sandbox spawner` and its client
//! (T06 §4.3, §4.4). The client and the protocol plumbing are portable;
//! the helper itself is Linux-only.

pub mod accounts;
pub mod client;
pub mod codec;
pub mod config;

#[cfg(target_os = "linux")]
mod apt;
#[cfg(target_os = "linux")]
pub mod apt_worker;
#[cfg(target_os = "linux")]
pub(crate) mod caps;
#[cfg(target_os = "linux")]
pub mod cgroup;
#[cfg(target_os = "linux")]
pub mod pf;
#[cfg(target_os = "linux")]
pub mod process;
#[cfg(target_os = "linux")]
mod pty;
#[cfg(target_os = "linux")]
mod selftest;
#[cfg(target_os = "linux")]
pub mod server;

pub use client::{
    ClientError, ControlEvent, ProcessConnection, ProcessControl, ProcessEvent, SpawnerClient,
};

/// The model gateway and egress proxy port (00 §4.2).
pub const GATEWAY_PORT: u16 = 7780;

/// The TCP ports a run may connect to, when Landlock limits it (ABI ≥ 4;
/// T06 §4.9.2). Without the packet filter, a run that keeps IP sockets
/// (`gateway_only`, `allowlist`) reaches only the gateway and egress proxy
/// port, so LISA's owner port and every other loopback service are refused:
/// Q3's owner isolation for executor-started tools (the user's decision,
/// 2026-12-13, release item 36). `none` has no IP sockets at all (seccomp)
/// and `full` is refused without the filter (`ExecService::start`).
#[must_use]
pub fn connect_ports(
    landlock_net: bool,
    network: andromeda_core::NetworkNeed,
    packet_filter: bool,
) -> Option<Vec<u16>> {
    (landlock_net
        && matches!(
            network,
            andromeda_core::NetworkNeed::GatewayOnly | andromeda_core::NetworkNeed::Allowlist
        )
        && !packet_filter)
        .then(|| vec![GATEWAY_PORT])
}

#[cfg(test)]
mod q3_tests {
    /// Q3 (release item 36): without the packet filter, `gateway_only` and
    /// `allowlist` may connect only to 7780; with it, or for `none` and
    /// `full`, or a profile without `landlock_net`, no port rule.
    #[test]
    fn without_the_filter_ip_runs_connect_only_to_the_proxy_port() {
        use super::connect_ports;
        use andromeda_core::NetworkNeed as N;
        for need in [N::GatewayOnly, N::Allowlist] {
            assert_eq!(
                connect_ports(true, need, false),
                Some(vec![7780]),
                "{need:?}"
            );
            assert_eq!(connect_ports(true, need, true), None, "{need:?}");
            assert_eq!(connect_ports(false, need, false), None, "{need:?}");
        }
        for need in [N::None, N::Full] {
            assert_eq!(connect_ports(true, need, false), None, "{need:?}");
        }
    }
}
