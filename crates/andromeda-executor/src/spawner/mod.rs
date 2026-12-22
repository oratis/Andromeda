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
#[cfg(any(target_os = "linux", test))]
mod tail;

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
/// 2026-12-13, release item 36). Its IP sockets are TCP only (seccomp's
/// `deny_dgram_raw` tier, [`egress_tier`]): Landlock's TCP hooks see no
/// other transport. `none` connects nowhere (and has no IP sockets under
/// seccomp either); `full` is refused without the filter
/// ([`refused_network`]).
#[must_use]
pub fn connect_ports(
    landlock_net: bool,
    network: andromeda_core::NetworkNeed,
    packet_filter: bool,
) -> Option<Vec<u16>> {
    use andromeda_core::NetworkNeed as N;
    if !landlock_net || packet_filter {
        return None;
    }
    match network {
        N::GatewayOnly | N::Allowlist => Some(vec![GATEWAY_PORT]),
        N::None => Some(Vec::new()),
        N::Full => None,
    }
}

/// The seccomp tier for IP sockets (T06 §4.9.2). With the packet filter,
/// every need allows them (the filter governs them). Without it: `none`
/// has none; `gateway_only` keeps TCP only; `allowlist` keeps TCP only when
/// its profile limits connects (`landlock_net`, release item 36), so no
/// transport Landlock's TCP hooks do not see (UDP, SCTP, MPTCP, `AF_SMC`)
/// reaches past its port rule; otherwise, and for `full`, IP sockets stay.
#[must_use]
pub fn egress_tier(
    network: andromeda_core::NetworkNeed,
    packet_filter: bool,
    landlock_net: bool,
) -> crate::proto::InetRule {
    use crate::proto::InetRule;
    use andromeda_core::NetworkNeed as N;
    match (packet_filter, network) {
        (false, N::None) => InetRule::DenyAll,
        (false, N::GatewayOnly) => InetRule::DenyDgramRaw,
        (false, N::Allowlist) if landlock_net => InetRule::DenyDgramRaw,
        _ => InetRule::Allow,
    }
}

/// Why the helper refuses a spawn's network outright, if it does: `full`
/// without the packet filter would leave LISA's owner port open to the run
/// (Landlock cannot allow every port but one). `andromedad` refuses it
/// first (`ExecService::start`); the helper does too.
#[must_use]
pub fn refused_network(
    network: andromeda_core::NetworkNeed,
    packet_filter: bool,
) -> Option<&'static str> {
    (network == andromeda_core::NetworkNeed::Full && !packet_filter).then_some(
        "network full needs the egress packet filter (NET_ADMIN): LISA's owner port would be open",
    )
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
        // `none` connects nowhere under the rule (even without seccomp).
        assert_eq!(connect_ports(true, N::None, false), Some(Vec::new()));
        assert_eq!(connect_ports(true, N::None, true), None);
        assert_eq!(connect_ports(true, N::Full, false), None);
    }

    /// #452 review: with the port rule, `allowlist` keeps TCP only (no UDP,
    /// SCTP, MPTCP or `AF_SMC`), as `gateway_only` does; with the filter
    /// every need keeps IP sockets; without the rule `allowlist` keeps them.
    #[test]
    fn with_the_port_rule_ip_sockets_are_tcp_only() {
        use super::egress_tier;
        use crate::proto::InetRule as R;
        use andromeda_core::NetworkNeed as N;
        assert_eq!(egress_tier(N::Allowlist, false, true), R::DenyDgramRaw);
        assert_eq!(egress_tier(N::GatewayOnly, false, true), R::DenyDgramRaw);
        assert_eq!(egress_tier(N::GatewayOnly, false, false), R::DenyDgramRaw);
        assert_eq!(egress_tier(N::Allowlist, false, false), R::Allow);
        assert_eq!(egress_tier(N::None, false, true), R::DenyAll);
        assert_eq!(egress_tier(N::Full, false, true), R::Allow);
        for need in [N::None, N::GatewayOnly, N::Allowlist, N::Full] {
            assert_eq!(egress_tier(need, true, true), R::Allow, "{need:?}");
        }
    }

    /// The helper refuses `full` without the filter, as `andromedad` does.
    #[test]
    fn the_helper_refuses_full_without_the_filter() {
        use super::refused_network;
        use andromeda_core::NetworkNeed as N;
        assert!(refused_network(N::Full, false).is_some_and(|why| why.contains("NET_ADMIN")));
        assert_eq!(refused_network(N::Full, true), None);
        for need in [N::None, N::GatewayOnly, N::Allowlist] {
            assert_eq!(refused_network(need, false), None, "{need:?}");
        }
    }
}
