//! Egress decisions for the T06 proxy (T06 §4.9.3): `egress_hosts`,
//! `generation_egress_hosts`, `harness_egress_hosts`, `decide_egress` and
//! `denied_address`.
#![allow(clippy::needless_pass_by_value)] // JSON fixtures read better by value

mod common;

use std::net::IpAddr;

use andromeda_core::{Grant, HostPattern, PostureKind, Principal, Usage};
use andromeda_policy::{
    EgressDecision, decide_egress, denied_address, egress_hosts, generation_egress_hosts,
    harness_egress_hosts,
};
use chrono::Duration;
use common::*;
use serde_json::{Value, json};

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
    let hosts = egress_hosts(&f.env, &f.ctx());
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

// Review blocker on #163: the snapshot is what a `NetworkRequest` in the same
// context could use without asking, never more.

fn network(n: u32, host: &str) -> Grant {
    grant(
        n,
        json!({"type":"network","host":{"match":"exact","host":host},"port":443}),
    )
}

fn with_source(mut g: Grant, source: Value) -> Grant {
    g.source = serde_json::from_value(source).unwrap();
    g
}

fn asking(mut g: Grant, policy: &str) -> Grant {
    g.confirmation = serde_json::from_value(json!(policy)).unwrap();
    g
}

fn snapshot(f: &Fixture) -> Vec<String> {
    egress_hosts(&f.env, &f.ctx())
}

/// (a) A personal session's `once_per_session` egress is not reachable
/// through an execution until it was confirmed, and (b) a grant that always
/// asks, such as every `Network` grant delegated to a subagent, never is.
#[test]
fn a_grant_that_would_ask_stays_out_of_the_snapshot() {
    let mut f = fixture();
    let once = asking(network(50, "once.test"), "once_per_session");
    let always = asking(network(51, "always.test"), "always");
    f.env.grants.push(once.clone());
    f.env.grants.push(always.clone());
    let hosts = snapshot(&f);
    assert!(
        !hosts.iter().any(|h| h.starts_with("once.test")),
        "{hosts:?}"
    );
    assert!(
        !hosts.iter().any(|h| h.starts_with("always.test")),
        "{hosts:?}"
    );
    f.confirmed
        .insert(grant_key(once.id, "network_request", "once.test:443"));
    f.confirmed
        .insert(grant_key(always.id, "network_request", "always.test:443"));
    let hosts = snapshot(&f);
    assert!(hosts.iter().any(|h| h == "once.test:443"), "{hosts:?}");
    assert!(
        !hosts.iter().any(|h| h.starts_with("always.test")),
        "{hosts:?}"
    );
}

/// (c) A tainted session must confirm a request covered by a grant a person
/// or an operator issued, so an execution cannot reach those hosts unasked.
#[test]
fn a_tainted_session_keeps_only_generation_hosts_in_the_snapshot() {
    let mut f = fixture();
    let approved = with_source(
        network(52, "approved.test"),
        json!({"from":"approval","approval":"7979a783-3202-4c37-81e0-000000000099"}),
    );
    let operator = with_source(network(53, "operator.test"), json!({"from":"operator"}));
    f.env.grants.push(approved);
    f.env.grants.push(operator);
    f.env.grants.push(network(54, "generation.test"));
    let clean = snapshot(&f);
    for host in [
        "approved.test:443",
        "operator.test:443",
        "generation.test:443",
    ] {
        assert!(clean.iter().any(|h| h == host), "{host}: {clean:?}");
    }
    f.taint
        .record(
            serde_json::from_value(
                json!({"kind":"web","reference":"https://x","call":null,"at":now()}),
            )
            .unwrap(),
        )
        .unwrap();
    let tainted = snapshot(&f);
    assert!(
        tainted.iter().any(|h| h == "generation.test:443"),
        "{tainted:?}"
    );
    assert!(
        !tainted
            .iter()
            .any(|h| h.starts_with("approved.test") || h.starts_with("operator.test")),
        "{tainted:?}"
    );
}

/// (d) Grants `evaluate` would not take: another principal, another session,
/// an envelope issued to someone else, an exhausted budget.
#[test]
fn grants_evaluate_would_not_take_stay_out_of_the_snapshot() {
    let mut f = fixture();
    let mut tool = network(55, "tool.test");
    tool.issued_to = Principal::Tool;
    let mut elsewhere = network(56, "elsewhere.test");
    elsewhere.session = Some("7979a783-3202-4c37-81e0-5504bb5f6050".parse().unwrap());
    let mut spent = network(57, "spent.test");
    spent.budget = Some(serde_json::from_value(json!({"uses":2})).unwrap());
    f.grant_usage.insert(
        spent.id,
        Usage {
            uses: 2,
            ..Usage::default()
        },
    );
    let mut fresh = network(58, "fresh.test");
    fresh.budget = spent.budget.clone();
    f.env.grants.extend([tool, elsewhere, spent, fresh]);
    let hosts = snapshot(&f);
    assert!(hosts.iter().any(|h| h == "fresh.test:443"), "{hosts:?}");
    for host in ["tool.test", "elsewhere.test", "spent.test"] {
        assert!(
            !hosts.iter().any(|h| h.starts_with(host)),
            "{host}: {hosts:?}"
        );
    }
    // An envelope issued to another principal grants nothing.
    f.env.issued_to = Principal::Tool;
    assert_eq!(snapshot(&f), Vec::<String>::new());
}

/// A granted name cannot reach an address a `deny_host` rule names: the
/// proxy checks every resolved address.
#[test]
fn a_resolved_address_is_checked_against_deny_host() {
    let rules = rules_with("schema=1\n[[deny_host]]\nid='blocked_ip'\nhosts=['203.0.113.7']\n");
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    assert_eq!(
        denied_address(&rules, ip("203.0.113.7"), 443).as_deref(),
        Some("blocked_ip")
    );
    // Every spelling of the address.
    assert_eq!(
        denied_address(&rules, ip("::ffff:203.0.113.7"), 443).as_deref(),
        Some("blocked_ip")
    );
    assert_eq!(
        denied_address(&rules, ip("127.0.0.1"), 7780).as_deref(),
        Some("local_control_surfaces")
    );
    assert_eq!(denied_address(&rules, ip("203.0.113.8"), 443), None);
}

/// The literal comes back as requested, so the proxy can compare it with the
/// address it resolved: an IPv4-mapped entry reaches its own address.
#[test]
fn an_ipv4_mapped_literal_comes_back_as_requested() {
    let rules = rules();
    let list = allowed(&["[::ffff:10.0.0.5]:443"]);
    assert_eq!(
        decide_egress(&rules, Some(&list), "::ffff:10.0.0.5", 443),
        EgressDecision::Allow {
            literal: Some("::ffff:10.0.0.5".parse::<IpAddr>().unwrap())
        }
    );
}

fn manifest() -> Vec<HostPattern> {
    vec![
        HostPattern::exact("api.telegram.org").unwrap(),
        HostPattern::suffix(".discord.gg").unwrap(),
    ]
}

/// Decision on T02 §9 #14 (#163): on a personal posture LISA's own proxied
/// traffic reaches without asking only the hosts its approved manifests
/// declare. The generation's `[[egress]]` hosts, which personal sessions
/// confirm once per session, stay out of the `harness-*` list.
#[test]
fn on_a_personal_posture_the_harness_reaches_only_its_manifest_hosts_unasked() {
    let rules = rules();
    let personal = harness_egress_hosts(&rules, PostureKind::Personal, &manifest());
    assert_eq!(personal, allowed(&["api.telegram.org", ".discord.gg"]));
    for (host, port) in [
        ("deb.debian.org", 443),
        ("pypi.org", 443),
        ("github.com", 443),
    ] {
        assert_eq!(
            decide_egress(&rules, Some(&personal), host, port),
            deny("not_granted"),
            "{host}"
        );
    }
    assert_eq!(
        decide_egress(&rules, Some(&personal), "api.telegram.org", 443),
        ALLOW
    );
    assert_eq!(
        decide_egress(&rules, Some(&personal), "cdn.discord.gg", 443),
        ALLOW
    );
    // Without a manifest nothing is reachable unasked (fail closed until
    // T08 reports the declared hosts).
    assert_eq!(
        harness_egress_hosts(&rules, PostureKind::Personal, &[]),
        Vec::<String>::new()
    );
    // `deny_host` still wins over a declared host.
    let local = [HostPattern::exact("127.0.0.1").unwrap()];
    let list = harness_egress_hosts(&rules, PostureKind::Personal, &local);
    assert!(matches!(
        decide_egress(&rules, Some(&list), "127.0.0.1", 7780),
        EgressDecision::Deny { .. }
    ));
}

/// On a disposable posture no template asks for `@egress`, so the harness
/// list also has the generation's unconfirmed `[[egress]]` entries.
#[test]
fn on_a_disposable_posture_the_harness_list_adds_the_generation_entries() {
    let rules = rules();
    let disposable = harness_egress_hosts(&rules, PostureKind::Disposable, &manifest());
    assert_eq!(
        &disposable[..2],
        &allowed(&["api.telegram.org", ".discord.gg"])[..]
    );
    for entry in generation_egress_hosts(&rules) {
        assert!(disposable.contains(&entry), "{entry}");
    }
    assert_eq!(
        decide_egress(&rules, Some(&disposable), "pypi.org", 443),
        ALLOW
    );
}

/// Review blocker (#191): the personal posture decides, not the templates.
/// A rule set whose personal templates no longer ask for `@egress` (set to
/// `never`, or `@egress` removed: both count as tightening) still keeps
/// every `[[egress]]` host out of the harness list.
#[test]
fn personal_templates_that_stop_asking_do_not_open_the_harness_list() {
    let templates = include_str!("../builtin/defaults/40-templates.toml");
    let never = templates.replace(
        "egress_confirmation = \"once_per_session\"",
        "egress_confirmation = \"never\"",
    );
    let removed = templates.replace("\"@egress\", ", "");
    assert_ne!(never, templates);
    assert_ne!(removed, templates);
    for text in [never, removed] {
        let rules = rules_with_templates(&text);
        let list = harness_egress_hosts(&rules, PostureKind::Personal, &manifest());
        assert_eq!(list, allowed(&["api.telegram.org", ".discord.gg"]));
        assert_eq!(
            decide_egress(&rules, Some(&list), "pypi.org", 443),
            deny("not_granted")
        );
    }
}

/// The factory rules with the templates file replaced.
fn rules_with_templates(templates: &str) -> andromeda_policy::RuleSet {
    use andromeda_policy::{PathVars, RuleSet, RuleSource};
    let vars = PathVars {
        andromeda_home: "/vol".into(),
        workspace: "/workspace".into(),
        lisa_home: "/vol/lisa".into(),
        aliases: vec![("/vol/workspace".into(), "/workspace".into())],
    };
    let sources = [
        RuleSource {
            name: "10",
            text: include_str!("../builtin/defaults/10-egress.toml"),
        },
        RuleSource {
            name: "20",
            text: include_str!("../builtin/defaults/20-packages.toml"),
        },
        RuleSource {
            name: "30",
            text: include_str!("../builtin/defaults/30-exec.toml"),
        },
        RuleSource {
            name: "40",
            text: templates,
        },
        RuleSource {
            name: "50",
            text: include_str!("../builtin/defaults/50-confirm.toml"),
        },
    ];
    RuleSet::compile(
        RuleSource {
            name: "builtin",
            text: include_str!("../builtin/builtin.toml"),
        },
        &sources,
        &vars,
    )
    .unwrap()
}
