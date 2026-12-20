//! Release item 56 (coordinator, 2026-12-20; ADR 0014): LISA's own
//! `NetworkRequest`s. LISA fetches through one `harness-*` proxy credential,
//! which reaches only the generation's part of its list (T06 §4.9.3), so a
//! harness `NetworkRequest` to a host that list does not hold is refused
//! (`no_grant`) and no approval is offered: approving could never let LISA
//! connect, and a session-wide approval would quietly open the host to that
//! session's executions. An execution's network is decided as before.
mod common;

use andromeda_core::{Effect, Principal};
use andromeda_policy::{ApprovalFacts, ApprovalStatus};
use common::*;
use serde_json::json;

fn operator_network(n: u32, host: &str) -> andromeda_core::Grant {
    let mut g = grant(
        n,
        json!({"type":"network","host":{"match":"exact","host":host},"port":443}),
    );
    g.source = serde_json::from_value(json!({"from":"operator"})).unwrap();
    g
}

#[test]
fn a_host_on_lisas_list_is_allowed_or_asked_as_before() {
    let f = fixture();
    // `github.com:443`: the factory's `source_hosting`, on LISA's list on a
    // disposable posture, and covered by the envelope's generation grant.
    let v = f.one(net("github.com", Some(443)));
    assert_eq!((v.effect, codes(&v)), (Effect::Allow, vec![]), "{v:?}");
    // `api.github.com:443`: on LISA's list, not in the envelope. The Ask is
    // one an approval can make good, so it stays an Ask, and approving it
    // allows the call.
    let v = f.one(net("api.github.com", Some(443)));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Ask, vec!["grant_required"]),
        "{v:?}"
    );
    let digest = v.approval.unwrap().1;
    let mut approved = fixture();
    approved.approval = Some(ApprovalFacts {
        id: OTHER.parse().unwrap(),
        digest,
        status: ApprovalStatus::Approved,
    });
    assert_eq!(
        approved.one(net("api.github.com", Some(443))).effect,
        Effect::Allow
    );
}

#[test]
fn a_host_off_lisas_list_is_refused_without_an_approval() {
    let f = fixture();
    for (host, port) in [
        ("example.com", Some(443)),
        ("html.duckduckgo.com", Some(443)),
        ("takoapi.com", None),
        // On the list only on 443.
        ("github.com", Some(80)),
        ("github.com", Some(8443)),
    ] {
        let v = f.one(net(host, port));
        assert_eq!(
            (v.effect, codes(&v)),
            (Effect::Deny, vec!["no_grant"]),
            "{host} {port:?}: {v:?}"
        );
        assert!(v.approval.is_none(), "{host}: {v:?}");
        assert!(v.reasons[0].message.contains("andromeda change propose"));
    }
    // The generation's `[[egress]]` allowing the host puts it on the list:
    // allowed without asking anyone (web_search once a change allows it).
    let mut f = fixture();
    f.rules = rules_with(
        "schema = 1\negress = [{ id = \"search\", hosts = [\"html.duckduckgo.com\"], ports = [443], confirmation = \"never\" }]\n",
    );
    f.env.grants.push(grant(
        90,
        json!({"type":"network","host":{"match":"exact","host":"html.duckduckgo.com"},"port":443}),
    ));
    assert_eq!(
        f.one(net("html.duckduckgo.com", Some(443))).effect,
        Effect::Allow
    );
}

/// The port as the proxy sees it (#492 review): the gate fills a URL's
/// scheme port with `default_port`, as the proxy does, so a request that
/// names none is checked on https's 443. A port-less request to
/// `github.com` (listed as `github.com:443`) is not refused: it asks (the
/// envelope's grant names port 443, and grants infer no default port), and
/// the proxy lets `github.com:443` through. An explicit other port is not
/// matched by a `:443` entry, in policy or at the proxy.
#[test]
fn a_port_less_request_is_checked_on_https_port() {
    use andromeda_core::PostureKind;
    use andromeda_policy::{EgressDecision, decide_egress, harness_egress_hosts};
    let f = fixture();
    let list = harness_egress_hosts(&f.rules, PostureKind::Disposable, &[]);
    assert!(list.contains(&"github.com:443".to_owned()), "{list:?}");

    let v = f.one(net("github.com", None));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Ask, vec!["grant_required"]),
        "{v:?}"
    );
    assert!(matches!(
        decide_egress(&f.rules, Some(&list), "github.com", 443),
        EgressDecision::Allow { .. }
    ));

    let v = f.one(net("github.com", Some(8443)));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Deny, vec!["no_grant"]),
        "{v:?}"
    );
    assert!(!matches!(
        decide_egress(&f.rules, Some(&list), "github.com", 8443),
        EgressDecision::Allow { .. }
    ));
}

/// Nothing but LISA's list lets its own request through: a grant from a
/// person (an operator's, or an earlier approval) for a host off the list is
/// not enough, nor is a tainted session's or a once-per-session grant's
/// question offered for it.
#[test]
fn only_lisas_list_lets_its_own_request_through() {
    let mut f = fixture();
    f.env.grants.push(operator_network(91, "example.com"));
    let v = f.one(net("example.com", Some(443)));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Deny, vec!["no_grant"]),
        "{v:?}"
    );

    let mut once: andromeda_core::Grant = serde_json::from_value(grant_value(
        92,
        json!({"type":"network","host":{"match":"exact","host":"example.com"},"port":443}),
        "once_per_session",
    ))
    .unwrap();
    once.source = serde_json::from_value(json!({"from":"operator"})).unwrap();
    let mut f = fixture();
    f.env.grants.push(once);
    let v = f.one(net("example.com", Some(443)));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Deny, vec!["no_grant"]),
        "{v:?}"
    );
    assert!(
        v.newly_confirmed.is_empty() && v.confirms.is_empty(),
        "{v:?}"
    );

    // A personal posture puts no `[[egress]]` host on LISA's list, so even
    // the envelope's generation grant for `github.com` does not let LISA's own
    // request through (T02 §9 item 14).
    let f = fixture().with_posture(posture_json("personal", "enforced", &[]));
    let v = f.one(net("github.com", Some(443)));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Deny, vec!["no_grant"]),
        "{v:?}"
    );
}

/// The kept half of the invariant: an approval is offered for LISA's own
/// request exactly when approving lets LISA connect. On LISA's list,
/// something that asks still asks, and approving it allows the call. No
/// permission mode asks for egress (`ask_mutating` covers writes,
/// executions and changes), so here a generation `[[confirm]]` rule asks for
/// every network request: `github.com:443` (on the list) asks, and is
/// allowed once approved; `example.com` (off it) is refused without a
/// question under the same rule.
#[test]
fn a_listed_host_that_asks_still_asks_and_is_approved() {
    let ask_each = "schema = 1\nconfirm = [{ id = \"every_fetch\", actions = [\"network_request\"], policy = \"always\" }]\n";
    let mut f = fixture();
    f.rules = rules_with(ask_each);
    let v = f.one(net("github.com", Some(443)));
    assert_eq!(v.effect, Effect::Ask, "{v:?}");
    assert!(codes(&v).contains(&"needs_confirmation"), "{v:?}");
    let digest = v.approval.unwrap().1;
    let mut approved = fixture();
    approved.rules = rules_with(ask_each);
    approved.approval = Some(ApprovalFacts {
        id: OTHER.parse().unwrap(),
        digest,
        status: ApprovalStatus::Approved,
    });
    assert_eq!(
        approved.one(net("github.com", Some(443))).effect,
        Effect::Allow
    );
    let v = f.one(net("example.com", Some(443)));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Deny, vec!["no_grant"]),
        "{v:?}"
    );
    assert!(v.approval.is_none(), "{v:?}");
}

/// A denial that came first keeps its own reason: `deny_host` and an
/// unenforceable posture are not turned into `no_grant`.
#[test]
fn an_earlier_denial_keeps_its_reason() {
    let f = fixture();
    assert_eq!(
        codes(&f.one(net("169.254.169.254", Some(80))))[0],
        "deny_rule"
    );
    let f = fixture().with_posture(posture_json("disposable", "none", &[]));
    assert!(codes(&f.one(net("example.com", Some(443)))).contains(&"posture_violation"));
}

/// Only LISA's own requests: an execution's network is decided as before.
/// Under cooperative egress, an execution with a person's network grant in
/// its envelope asks (`egress_not_enforced`), and approving it allows it.
#[test]
fn an_executions_network_still_asks_and_is_approved() {
    let mut f = fixture().with_posture(posture_json("disposable", "cooperative", &[]));
    f.env.grants.push(operator_network(93, "example.com"));
    let mut e = exec("curl", &["https://example.com"], "/workspace");
    e["network"] = json!("allowlist");
    let v = f.one(e.clone());
    assert_eq!(v.effect, Effect::Ask, "{v:?}");
    assert!(codes(&v).contains(&"egress_not_enforced"), "{v:?}");
    let digest = v.approval.unwrap().1;
    f.approval = Some(ApprovalFacts {
        id: OTHER.parse().unwrap(),
        digest,
        status: ApprovalStatus::Approved,
    });
    assert_eq!(f.one(e).effect, Effect::Allow);
}

/// Only the harness's requests are LISA's: the rule keys on the principal.
/// The same request under an envelope issued to the operator asks as before.
#[test]
fn the_rule_is_the_harness_principals() {
    let f = fixture();
    assert_eq!(f.principal, Principal::Harness);
    assert_eq!(codes(&f.one(net("example.com", Some(443)))), ["no_grant"]);
    let mut f = fixture();
    f.principal = Principal::Operator;
    f.env.issued_to = Principal::Operator;
    let v = f.one(net("example.com", Some(443)));
    assert_eq!(
        (v.effect, codes(&v)),
        (Effect::Ask, vec!["grant_required"]),
        "{v:?}"
    );
}
