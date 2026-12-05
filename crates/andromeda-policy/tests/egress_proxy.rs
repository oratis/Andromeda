//! Egress decisions for the T06 proxy (T06 §4.9.3): `egress_hosts`,
//! `generation_egress_hosts` and `decide_egress`.
#![allow(clippy::needless_pass_by_value)] // JSON fixtures read better by value

mod common;

use std::net::IpAddr;

use andromeda_policy::{EgressDecision, decide_egress, egress_hosts, generation_egress_hosts};
use chrono::Duration;
use common::*;
use serde_json::json;

fn allowed(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

fn deny(rule: &str) -> EgressDecision {
    EgressDecision::Deny {
        rule: rule.to_owned(),
    }
}

const ALLOW: EgressDecision = EgressDecision::Allow { literal: None };

/// Ring 0 `deny_host` wins over every allowance, `full` included.
#[test]
fn deny_host_beats_any_allowance() {
    let rules = rules();
    let everything = allowed(&[
        "169.254.169.254:80",
        "metadata.google.internal:80",
        "localhost:7780",
    ]);
    for list in [None, Some(everything.as_slice())] {
        assert_eq!(
            decide_egress(&rules, list, "169.254.169.254", 80),
            deny("cloud_metadata")
        );
        assert_eq!(
            decide_egress(&rules, list, "Metadata.Google.Internal.", 80),
            deny("cloud_metadata")
        );
        assert_eq!(
            decide_egress(&rules, list, "localhost", 7780),
            deny("local_control_surfaces")
        );
        // Every spelling of loopback reaches the same listeners.
        assert_eq!(
            decide_egress(&rules, list, "127.0.0.2", 7780),
            deny("local_control_surfaces")
        );
        assert_eq!(
            decide_egress(&rules, list, "[::1]", 5757),
            deny("invalid_host")
        );
        assert_eq!(
            decide_egress(&rules, list, "::1", 5757),
            deny("local_control_surfaces")
        );
    }
    // A local port that is not a control surface is only a matter of grants.
    assert_eq!(decide_egress(&rules, None, "localhost", 8080), ALLOW);
}

#[test]
fn hosts_ports_and_suffixes_match_like_grants() {
    let rules = rules();
    let list = allowed(&["github.com:443", ".example.org", "plain.test"]);
    let list = Some(list.as_slice());
    assert_eq!(decide_egress(&rules, list, "GitHub.COM.", 443), ALLOW);
    assert_eq!(
        decide_egress(&rules, list, "github.com", 80),
        deny("not_granted")
    );
    assert_eq!(
        decide_egress(&rules, list, "api.github.com", 443),
        deny("not_granted")
    );
    assert_eq!(decide_egress(&rules, list, "api.example.org", 8443), ALLOW);
    assert_eq!(
        decide_egress(&rules, list, "example.org", 443),
        deny("not_granted")
    );
    assert_eq!(decide_egress(&rules, list, "plain.test", 9), ALLOW);
    assert_eq!(
        decide_egress(&rules, list, "evil.test", 443),
        deny("not_granted")
    );
    assert_eq!(
        decide_egress(&rules, Some(&[]), "github.com", 443),
        deny("not_granted")
    );
    for bad in ["", "a b", "x/y", "github.com:443"] {
        assert_eq!(
            decide_egress(&rules, list, bad, 443),
            deny("invalid_host"),
            "{bad:?}"
        );
    }
}

/// Only an entry that names an IP address may reach a forbidden range, and
/// the decision says so.
#[test]
fn an_ip_literal_entry_is_reported_as_such() {
    let rules = rules();
    let list = allowed(&["10.0.0.5:443", "[fd12::1]:8443", "fd12::2"]);
    let list = Some(list.as_slice());
    assert_eq!(
        decide_egress(&rules, list, "10.0.0.5", 443),
        EgressDecision::Allow {
            literal: Some("10.0.0.5".parse::<IpAddr>().unwrap())
        }
    );
    assert_eq!(
        decide_egress(&rules, list, "fd12::1", 8443),
        EgressDecision::Allow {
            literal: Some("fd12::1".parse::<IpAddr>().unwrap())
        }
    );
    assert_eq!(
        decide_egress(&rules, list, "fd12:0::2", 22),
        EgressDecision::Allow {
            literal: Some("fd12::2".parse::<IpAddr>().unwrap())
        }
    );
    assert_eq!(
        decide_egress(&rules, list, "10.0.0.6", 443),
        deny("not_granted")
    );
    // A name never carries a literal, even when granted.
    let names = allowed(&["internal.test:443"]);
    assert_eq!(
        decide_egress(&rules, Some(&names), "internal.test", 443),
        ALLOW
    );
}

#[test]
fn the_snapshot_holds_the_live_network_grants() {
    let mut f = fixture();
    f.env.grants.push(grant(
        40,
        json!({"type":"network","host":{"match":"suffix","suffix":".example.org"},"port":null}),
    ));
    f.env.grants.push(grant(
        41,
        json!({"type":"network","host":{"match":"exact","host":"fd12::1"},"port":8443}),
    ));
    let mut expired = grant(
        42,
        json!({"type":"network","host":{"match":"exact","host":"old.test"},"port":443}),
    );
    expired.expires_at = Some(now() - Duration::minutes(1));
    f.env.grants.push(expired);
    let hosts = egress_hosts(&f.env, now());
    assert_eq!(hosts, ["github.com:443", ".example.org", "[fd12::1]:8443"]);
    // The snapshot round-trips through the decision.
    let rules = rules();
    assert_eq!(
        decide_egress(&rules, Some(&hosts), "github.com", 443),
        ALLOW
    );
    assert_eq!(
        decide_egress(&rules, Some(&hosts), "x.example.org", 80),
        ALLOW
    );
    assert_eq!(
        decide_egress(&rules, Some(&hosts), "old.test", 443),
        deny("not_granted")
    );
}

#[test]
fn the_generation_list_has_the_unconfirmed_egress_entries() {
    let hosts = generation_egress_hosts(&rules());
    for expected in [
        "deb.debian.org:80",
        "deb.debian.org:443",
        "pypi.org:443",
        "github.com:443",
    ] {
        assert!(hosts.iter().any(|h| h == expected), "{expected}: {hosts:?}");
    }
    // An entry that needs confirmation is left out: nobody can confirm a
    // proxied connection.
    let confirmed = rules_with(
        "schema = 1\n[[egress]]\nid = \"asks\"\nhosts = [\"asks.test\"]\nconfirmation = \"always\"\n",
    );
    let hosts = generation_egress_hosts(&confirmed);
    assert!(
        !hosts.iter().any(|h| h.starts_with("asks.test")),
        "{hosts:?}"
    );
}
